"""Additive bounded reproduction authority for semantic nonzero exits.

This module is deliberately isolated from the historical reproduction-v1
surface.  It reuses the canonical V1 bundle container and the existing
``ReproductionRecord`` / ``ReproductionExecutionRecord`` wire models, but it
has its own command contract, issuer identity, sealed issuance, snapshot, and
eligibility gate.  Nothing in this module is accepted by ``ClosureRepository``;
that remains an explicit successor-migration decision.

The V2 command is bound twice: its digest occurs in the frozen reproducer
entry, and the verified bundle manifest names it in provenance.  A V1
``BundleCommand`` in that manifest is an exact execution carrier whose common
fields must project byte-for-byte to the V2 command.  V2 adds bounded channel
digests, role-addressed writable output placeholders, and exact output
metadata without changing the V1 bundle schema.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import ast
import hmac
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
from types import MappingProxyType
from typing import Any, ClassVar

from .bundle import (
    BundleCommand,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    current_platform_constraints,
    extract_reproduction_bundle,
    verify_reproduction_bundle,
)
from .campaign import BoundedLocalCampaignExecutor
from .canonical import (
    SCHEMA_VERSION,
    DigestValidationError,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError, IsolationError, SchemaError
from .interfaces import ExecutionRequest, ExecutionResult
from .models import (
    AcceptancePolicy,
    ClosureRouteSubject,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    StrictModel,
    ValidatorRegistry,
)
from .reproduction import canonical_reproduction_environment


_LOG_MAGIC = b"proofgraph-reproduction-log/2\x00"
_PROVENANCE_COMMAND_KEY = "reproduction_command_v2_digest"
_SEALED_EXTERNAL = "sealed_external"
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.-]{0,127}\Z")
_OUTPUT_PLACEHOLDER = re.compile(r"\A\{output:([a-z][a-z0-9_.-]{0,127})\}\Z")
_FIXED_ENVIRONMENT_KEYS = frozenset(
    {
        "HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PROOFGRAPH_OUTPUT_DIR",
        "PYTHONHASHSEED",
        "TZ",
    }
)
_ISSUANCE_FACTORY_TOKEN = object()
_SNAPSHOT_FACTORY_TOKEN = object()
_ISSUER_SOURCE_NAMES = (
    "__init__.py",
    "audit.py",
    "bundle.py",
    "campaign.py",
    "canonical.py",
    "closure.py",
    "domain_registry.py",
    "errors.py",
    "executor.py",
    "graph.py",
    "interfaces.py",
    "ledger.py",
    "manifest.py",
    "models.py",
    "onboarding.py",
    "policy.py",
    "reproduction.py",
    "reproduction_v2.py",
    "runtime.py",
    "sandbox.py",
    "sandbox_worker.py",
    "scheduler.py",
    "storage.py",
)


class ReproductionExecutionErrorV2(IntegrityError):
    """A V2 command or retained run cannot authorize reproduction evidence."""


def _trimmed(value: str, *, field: str) -> str:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise SchemaValidationError(f"{field} must be a nonempty trimmed safe string")
    return value


def _token(value: str, *, field: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise SchemaValidationError(f"{field} must be a canonical lowercase token")
    return value


def _relative_path(value: str, *, field: str, allow_dot: bool = False) -> str:
    if type(value) is not str:
        raise SchemaValidationError(f"{field} must be a string")
    if allow_dot and value == ".":
        return value
    if (
        not value
        or value != value.strip()
        or value.startswith("/")
        or value.endswith("/")
        or "\\" in value
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise SchemaValidationError(f"{field} must be a canonical relative POSIX path")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise SchemaValidationError(f"{field} must be a canonical relative POSIX path")
    if PurePosixPath(value).as_posix() != value:
        raise SchemaValidationError(f"{field} must be a canonical relative POSIX path")
    return value


def _absolute_path(value: str, *, field: str) -> str:
    if type(value) is not str or not value:
        raise ReproductionExecutionErrorV2(f"{field} must be a nonempty string")
    parsed = PurePosixPath(value)
    if (
        not parsed.is_absolute()
        or parsed.as_posix() != value
        or any(part in {".", ".."} for part in parsed.parts)
    ):
        raise ReproductionExecutionErrorV2(
            f"{field} must be a canonical absolute POSIX path"
        )
    return value


def _draft_or_digest(value: str, *, field: str) -> None:
    if value == "":
        return
    try:
        validate_digest(value)
    except DigestValidationError as exc:
        raise SchemaValidationError(f"{field} must be a canonical digest") from exc


def _media_type(value: str, *, field: str) -> str:
    _trimmed(value, field=field)
    if "/" not in value or any(character.isspace() for character in value):
        raise SchemaValidationError(f"{field} must be a type/subtype without whitespace")
    return value


def _path_prefix_collision(paths: tuple[str, ...]) -> str | None:
    selected = set(paths)
    for value in paths:
        parent = PurePosixPath(value).parent
        while parent.as_posix() != ".":
            if parent.as_posix() in selected:
                return parent.as_posix()
            parent = parent.parent
    return None


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproductionOutputSpecV2(StrictModel):
    """One exact regular output expected from a bounded V2 command."""

    schema_version: int = SCHEMA_VERSION
    role: str
    relative_path: str
    media_type: str
    size_bytes: int
    payload_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _token(self.role, field="ReproductionOutputSpecV2.role")
        _relative_path(
            self.relative_path, field="ReproductionOutputSpecV2.relative_path"
        )
        _media_type(self.media_type, field="ReproductionOutputSpecV2.media_type")
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise SchemaValidationError(
                "ReproductionOutputSpecV2.size_bytes must be a nonnegative integer"
            )
        try:
            validate_digest(self.payload_digest)
        except DigestValidationError as exc:
            raise SchemaValidationError(
                "ReproductionOutputSpecV2.payload_digest must be a canonical digest"
            ) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class BundleCommandV2(StrictModel):
    """A bounded semantic-exit command plus exact channel/output contract."""

    IDENTITY_FIELD: ClassVar[str] = "command_digest"

    schema_version: int = SCHEMA_VERSION
    command_digest: str = ""
    level: ReproductionLevel
    carrier_command_digest: str
    executable_alias: str
    executable_source: str
    executable_digest: str
    argv_template: tuple[str, ...]
    environment: Mapping[str, str]
    cwd: str
    expected_exit_code: int
    expected_exit_status: str
    expected_stdout_digest: str
    expected_stderr_digest: str
    outputs: tuple[ReproductionOutputSpecV2, ...]
    timeout_seconds: int
    memory_bytes: int
    process_limit: int
    max_stdout_bytes: int
    max_stderr_bytes: int
    max_output_file_bytes: int
    max_aggregate_output_bytes: int
    max_output_entries: int

    def __post_init__(self) -> None:
        super().__post_init__()
        _draft_or_digest(
            self.command_digest, field="BundleCommandV2.command_digest"
        )
        for field, value in (
            ("carrier_command_digest", self.carrier_command_digest),
            ("executable_digest", self.executable_digest),
            ("expected_stdout_digest", self.expected_stdout_digest),
            ("expected_stderr_digest", self.expected_stderr_digest),
        ):
            try:
                validate_digest(value)
            except DigestValidationError as exc:
                raise SchemaValidationError(
                    f"BundleCommandV2.{field} must be a canonical digest"
                ) from exc
        _token(self.executable_alias, field="BundleCommandV2.executable_alias")
        if self.executable_source != _SEALED_EXTERNAL:
            raise SchemaValidationError(
                "BundleCommandV2.executable_source must be sealed_external"
            )
        _relative_path(self.cwd, field="BundleCommandV2.cwd", allow_dot=True)
        if not self.argv_template:
            raise SchemaValidationError("BundleCommandV2.argv_template must not be empty")
        for index, argument in enumerate(self.argv_template):
            if type(argument) is not str or not argument or "\x00" in argument:
                raise SchemaValidationError(
                    f"BundleCommandV2.argv_template[{index}] must be a nonempty safe string"
                )
        if self.argv_template[0] != self.executable_alias:
            raise SchemaValidationError(
                "BundleCommandV2 argv[0] must equal executable_alias"
            )
        if type(self.expected_exit_code) is not int or not 0 <= self.expected_exit_code <= 255:
            raise SchemaValidationError(
                "BundleCommandV2.expected_exit_code must be an integer 0..255"
            )
        required_status = "succeeded" if self.expected_exit_code == 0 else "failed"
        if self.expected_exit_status != required_status:
            raise SchemaValidationError(
                "BundleCommandV2 expected exit code/status pair is inconsistent"
            )
        if type(self.timeout_seconds) is not int or self.timeout_seconds <= 0:
            raise SchemaValidationError(
                "BundleCommandV2.timeout_seconds must be a positive integer"
            )
        if type(self.memory_bytes) is not int or self.memory_bytes <= 0:
            raise SchemaValidationError(
                "BundleCommandV2.memory_bytes must be a positive integer"
            )
        if type(self.process_limit) is not int or self.process_limit != 1:
            raise SchemaValidationError(
                "BundleCommandV2.process_limit must be exactly one"
            )
        for field in (
            "max_stdout_bytes",
            "max_stderr_bytes",
            "max_output_file_bytes",
            "max_aggregate_output_bytes",
            "max_output_entries",
        ):
            value = getattr(self, field)
            if type(value) is not int or value <= 0:
                raise SchemaValidationError(
                    f"BundleCommandV2.{field} must be a positive integer"
                )
        if self.max_output_file_bytes > self.max_aggregate_output_bytes:
            raise SchemaValidationError(
                "BundleCommandV2 per-file cap exceeds aggregate output cap"
            )
        try:
            normalized_environment = BoundedLocalCampaignExecutor._validate_environment(
                self.environment
            )
        except (SchemaError, TypeError, ValueError) as exc:
            raise SchemaValidationError(
                "BundleCommandV2.environment is invalid"
            ) from exc
        overlap = _FIXED_ENVIRONMENT_KEYS.intersection(normalized_environment)
        if overlap:
            raise SchemaValidationError(
                "BundleCommandV2.environment overrides fixed bindings: "
                + ", ".join(sorted(overlap))
            )
        if tuple(self.environment) != tuple(sorted(self.environment)):
            raise SchemaValidationError(
                "BundleCommandV2.environment must be ordered canonically"
            )

        roles = tuple(output.role for output in self.outputs)
        paths = tuple(output.relative_path for output in self.outputs)
        if not roles or roles != tuple(sorted(roles)) or len(roles) != len(set(roles)):
            raise SchemaValidationError(
                "BundleCommandV2.outputs must have unique roles in canonical order"
            )
        if len(paths) != len(set(paths)):
            raise SchemaValidationError(
                "BundleCommandV2.outputs must have unique relative paths"
            )
        collision = _path_prefix_collision(paths)
        if collision is not None:
            raise SchemaValidationError(
                f"BundleCommandV2 output path is also a parent: {collision!r}"
            )
        if any(output.size_bytes > self.max_output_file_bytes for output in self.outputs):
            raise SchemaValidationError(
                "BundleCommandV2 declared output exceeds its per-file cap"
            )
        if sum(output.size_bytes for output in self.outputs) > self.max_aggregate_output_bytes:
            raise SchemaValidationError(
                "BundleCommandV2 declared outputs exceed their aggregate cap"
            )
        declared_entries = set(paths)
        for path in paths:
            parent = PurePosixPath(path).parent
            while parent.as_posix() != ".":
                declared_entries.add(parent.as_posix())
                parent = parent.parent
        if len(declared_entries) > self.max_output_entries:
            raise SchemaValidationError(
                "BundleCommandV2 declared output tree exceeds its entry cap"
            )

        placeholders: list[str] = []
        for argument in self.argv_template[1:]:
            match = _OUTPUT_PLACEHOLDER.fullmatch(argument)
            if match is not None:
                placeholders.append(match.group(1))
            elif "{" in argument or "}" in argument:
                raise SchemaValidationError(
                    "BundleCommandV2 argv contains an unknown placeholder"
                )
        if tuple(sorted(placeholders)) != roles or len(placeholders) != len(set(placeholders)):
            raise SchemaValidationError(
                "BundleCommandV2 output placeholders must cover every output role exactly once"
            )

    @classmethod
    def create(
        cls,
        *,
        level: ReproductionLevel,
        carrier_command_digest: str,
        executable_alias: str,
        executable_digest: str,
        argv_template: tuple[str, ...],
        environment: Mapping[str, str],
        expected_exit_code: int,
        expected_stdout_digest: str,
        expected_stderr_digest: str,
        outputs: tuple[ReproductionOutputSpecV2, ...],
        cwd: str = ".",
        executable_source: str = _SEALED_EXTERNAL,
        timeout_seconds: int = 300,
        memory_bytes: int = 1_073_741_824,
        process_limit: int = 1,
        max_stdout_bytes: int = 1_048_576,
        max_stderr_bytes: int = 1_048_576,
        max_output_file_bytes: int = 67_108_864,
        max_aggregate_output_bytes: int = 268_435_456,
        max_output_entries: int = 4096,
    ) -> "BundleCommandV2":
        return cls(
            level=level,
            carrier_command_digest=carrier_command_digest,
            executable_alias=executable_alias,
            executable_source=executable_source,
            executable_digest=executable_digest,
            argv_template=argv_template,
            environment=environment,
            cwd=cwd,
            expected_exit_code=expected_exit_code,
            expected_exit_status=("succeeded" if expected_exit_code == 0 else "failed"),
            expected_stdout_digest=expected_stdout_digest,
            expected_stderr_digest=expected_stderr_digest,
            outputs=outputs,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=process_limit,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            max_output_file_bytes=max_output_file_bytes,
            max_aggregate_output_bytes=max_aggregate_output_bytes,
            max_output_entries=max_output_entries,
        ).with_digest()


def _local_import_dependencies(
    payload: bytes,
    *,
    source_name: str,
    module_index: Mapping[str, str],
) -> frozenset[str]:
    try:
        tree = ast.parse(payload, filename=source_name)
    except (SyntaxError, ValueError) as exc:
        raise ReproductionExecutionErrorV2(
            f"V2 issuer source cannot be parsed: {source_name}"
        ) from exc
    current_module = (
        "proofgraph"
        if source_name == "__init__.py"
        else f"proofgraph.{Path(source_name).stem}"
    )
    package_parts = (
        ["proofgraph"]
        if source_name == "__init__.py"
        else current_module.split(".")[:-1]
    )
    found: set[str] = set()

    def add(module: str) -> None:
        if module in module_index:
            found.add(module)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                add(alias.name)
            continue
        if isinstance(node, ast.ImportFrom):
            if node.level:
                keep = len(package_parts) - (node.level - 1)
                if keep < 0:
                    raise ReproductionExecutionErrorV2(
                        f"relative import escapes proofgraph package: {source_name}"
                    )
                prefix = package_parts[:keep]
                target = ".".join((*prefix, *((node.module or "").split("."))))
            else:
                target = node.module or ""
            target = target.strip(".")
            add(target)
            for alias in node.names:
                if alias.name != "*":
                    add(f"{target}.{alias.name}" if target else alias.name)
            continue
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "import_module"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and type(node.args[0].value) is str
        ):
            add(node.args[0].value)
    return frozenset(found)


def _require_closed_local_imports_v2(
    source_names: tuple[str, ...] = _ISSUER_SOURCE_NAMES,
    *,
    module_root: Path | None = None,
) -> None:
    """Fail when any transitive core import is outside the V2 issuer closure."""

    if (
        type(source_names) is not tuple
        or not source_names
        or tuple(sorted(source_names)) != source_names
        or len(source_names) != len(set(source_names))
    ):
        raise ReproductionExecutionErrorV2(
            "V2 issuer source inventory must be one sorted unique tuple"
        )
    required_roots = {"__init__.py", "reproduction_v2.py"}
    if not required_roots <= set(source_names):
        raise ReproductionExecutionErrorV2(
            "V2 issuer source inventory omits __init__.py or reproduction_v2.py"
        )
    selected_root = (
        Path(__file__).resolve().parent if module_root is None else module_root
    )
    if type(selected_root) is not type(Path()) or selected_root.is_symlink():
        raise ReproductionExecutionErrorV2("V2 issuer module root is unsafe")
    try:
        selected_root = selected_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ReproductionExecutionErrorV2(
            "V2 issuer module root does not resolve"
        ) from exc
    if not selected_root.is_dir():
        raise ReproductionExecutionErrorV2("V2 issuer module root is not a directory")
    module_index: dict[str, str] = {}
    for path in sorted(selected_root.glob("*.py")):
        if path.is_symlink() or not path.is_file():
            raise ReproductionExecutionErrorV2(
                f"unsafe local ProofGraph module: {path.name}"
            )
        module = "proofgraph" if path.name == "__init__.py" else f"proofgraph.{path.stem}"
        module_index[module] = path.name
    allowed = set(source_names)
    pending = list(source_names)
    visited: set[str] = set()
    missing: dict[str, set[str]] = {}
    while pending:
        source_name = pending.pop()
        if source_name in visited:
            continue
        visited.add(source_name)
        selected = selected_root / source_name
        if selected.is_symlink() or not selected.is_file():
            raise ReproductionExecutionErrorV2(
                f"V2 issuer source is missing or unsafe: {source_name}"
            )
        for module in _local_import_dependencies(
            selected.read_bytes(),
            source_name=source_name,
            module_index=module_index,
        ):
            dependency = module_index[module]
            if dependency not in allowed:
                missing.setdefault(dependency, set()).add(source_name)
            elif dependency not in visited:
                pending.append(dependency)
    if missing:
        details = "; ".join(
            f"{dependency} imported by {','.join(sorted(importers))}"
            for dependency, importers in sorted(missing.items())
        )
        raise ReproductionExecutionErrorV2(
            f"V2 issuer has unlocked local imports: {details}"
        )


def reproduction_v2_runner_implementation_digest() -> str:
    """Identify the exact additive issuer implementation closure."""

    module_root = Path(__file__).resolve().parent
    _require_closed_local_imports_v2()
    source_digests = {
        name: sha256_digest((module_root / name).read_bytes())
        for name in _ISSUER_SOURCE_NAMES
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "authority": "proofgraph.reproduction/2",
                "source_digests": source_digests,
            }
        )
    )


def _canonical_frame(
    *,
    channel: str,
    payload: bytes,
    role: str | None = None,
    path: str | None = None,
    media_type: str | None = None,
) -> bytes:
    header: dict[str, Any] = {
        "channel": channel,
        "payload_digest": sha256_digest(payload),
        "size_bytes": len(payload),
    }
    if role is not None:
        header["role"] = role
    if path is not None:
        header["path"] = path
    if media_type is not None:
        header["media_type"] = media_type
    encoded = canonical_json_bytes(header)
    return (
        len(encoded).to_bytes(8, "big")
        + encoded
        + len(payload).to_bytes(8, "big")
        + payload
    )


def _validate_output_evidence(
    specs: tuple[ReproductionOutputSpecV2, ...],
    output_items: tuple[tuple[str, bytes], ...],
) -> tuple[tuple[ReproductionOutputSpecV2, bytes], ...]:
    if type(specs) is not tuple or type(output_items) is not tuple:
        raise ReproductionExecutionErrorV2("V2 output evidence must be exact tuples")
    if any(type(spec) is not ReproductionOutputSpecV2 for spec in specs):
        raise ReproductionExecutionErrorV2("V2 output spec has the wrong exact type")
    roles = tuple(spec.role for spec in specs)
    observed: list[tuple[str, bytes]] = []
    for index, item in enumerate(output_items):
        if type(item) is not tuple or len(item) != 2:
            raise ReproductionExecutionErrorV2(
                f"V2 output evidence item {index} is malformed"
            )
        role, payload = item
        if type(role) is not str or type(payload) is not bytes:
            raise ReproductionExecutionErrorV2(
                f"V2 output evidence item {index} has invalid types"
            )
        observed.append((role, payload))
    if tuple(role for role, _payload in observed) != roles:
        raise ReproductionExecutionErrorV2(
            "V2 output evidence roles differ from the command"
        )
    result: list[tuple[ReproductionOutputSpecV2, bytes]] = []
    for spec, (_role, payload) in zip(specs, observed, strict=True):
        if len(payload) != spec.size_bytes or not hmac.compare_digest(
            sha256_digest(payload), spec.payload_digest
        ):
            raise ReproductionExecutionErrorV2(
                f"V2 output payload differs for role {spec.role!r}"
            )
        result.append((spec, payload))
    return tuple(result)


def canonical_reproduction_output_manifest_v2(
    specs: tuple[ReproductionOutputSpecV2, ...],
    output_items: tuple[tuple[str, bytes], ...],
) -> bytes:
    """Bind each output role, path, media type, exact size, and byte digest."""

    checked = _validate_output_evidence(specs, output_items)
    return canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": "ReproductionOutputManifestV2",
            "outputs": [spec.to_dict() for spec, _payload in checked],
        }
    )


def canonical_reproduction_log_v2(
    *,
    command: BundleCommandV2,
    exit_code: int,
    exit_status: str,
    result: bool | str,
    stdout: bytes,
    stderr: bytes,
    output_items: tuple[tuple[str, bytes], ...],
) -> bytes:
    """Return the framed V2 log preserving raw semantic-exit facts."""

    if type(command) is not BundleCommandV2:
        raise ReproductionExecutionErrorV2("V2 log command has the wrong exact type")
    command.require_valid_digest()
    if type(exit_code) is not int or not 0 <= exit_code <= 255:
        raise ReproductionExecutionErrorV2("V2 log exit code is invalid")
    if exit_status not in {"succeeded", "failed"}:
        raise ReproductionExecutionErrorV2("V2 log exit status is invalid")
    if type(result) not in {bool, str}:
        raise ReproductionExecutionErrorV2("V2 log result is invalid")
    if type(stdout) is not bytes or type(stderr) is not bytes:
        raise ReproductionExecutionErrorV2("V2 log channels must be exact bytes")
    checked = _validate_output_evidence(command.outputs, output_items)
    execution = canonical_json_bytes(
        {
            "command_digest": command.command_digest,
            "exit_code": exit_code,
            "exit_status": exit_status,
            "result": result,
            "schema_version": SCHEMA_VERSION,
        }
    )
    frames = [
        _canonical_frame(channel="execution", payload=execution),
        _canonical_frame(channel="stdout", payload=stdout),
        _canonical_frame(channel="stderr", payload=stderr),
    ]
    frames.extend(
        _canonical_frame(
            channel="output",
            role=spec.role,
            path=spec.relative_path,
            media_type=spec.media_type,
            payload=payload,
        )
        for spec, payload in checked
    )
    return _LOG_MAGIC + b"".join(frames)


def _require_exact_digest_model(value: object, expected_type: type[Any]) -> None:
    if type(value) is not expected_type:
        raise ReproductionExecutionErrorV2(
            f"expected exact {expected_type.__name__}, got {type(value).__name__}"
        )
    try:
        value.require_valid_digest()
        reparsed = expected_type.from_dict(value.to_dict())
    except Exception as exc:
        raise ReproductionExecutionErrorV2(
            f"{expected_type.__name__} is not one canonical digest-bearing record"
        ) from exc
    if reparsed != value:
        raise ReproductionExecutionErrorV2(
            f"{expected_type.__name__} differs after exact schema round-trip"
        )


def _require_exact_entry(entry: ReproducerEntry) -> None:
    if type(entry) is not ReproducerEntry:
        raise ReproductionExecutionErrorV2("reproducer entry has the wrong exact type")
    try:
        reparsed = ReproducerEntry.from_dict(entry.to_dict())
    except Exception as exc:
        raise ReproductionExecutionErrorV2("reproducer entry is invalid") from exc
    if reparsed != entry:
        raise ReproductionExecutionErrorV2("reproducer entry is not canonical")


def _verified_archive(
    bundle: bytes | VerifiedReproductionBundle,
) -> VerifiedReproductionBundle:
    if type(bundle) is bytes:
        archive_bytes = bundle
    elif type(bundle) is VerifiedReproductionBundle:
        archive_bytes = bundle.archive_bytes
    else:
        raise ReproductionExecutionErrorV2(
            "bundle must be exact bytes or an exact VerifiedReproductionBundle"
        )
    try:
        verified = verify_reproduction_bundle(archive_bytes)
    except Exception as exc:
        raise ReproductionExecutionErrorV2(
            "bundle failed exact-byte verification"
        ) from exc
    if type(bundle) is VerifiedReproductionBundle and verified != bundle:
        raise ReproductionExecutionErrorV2(
            "verified bundle object differs from its bytes"
        )
    return verified


def _require_compatible_platform(manifest: ReproductionBundleManifest) -> None:
    actual = current_platform_constraints()
    for key, expected in manifest.required_platform.items():
        if actual[key] != expected:
            raise IsolationError(
                f"bundle requires platform {key}={expected!r}, observed {actual[key]!r}"
            )


def _carrier_projection(command: BundleCommandV2, carrier: BundleCommand) -> None:
    expected = {
        "level": command.level,
        "argv": command.argv_template,
        "executable_digest": command.executable_digest,
        "cwd": command.cwd,
        "expected_exit_code": command.expected_exit_code,
        "timeout_seconds": command.timeout_seconds,
        "memory_bytes": command.memory_bytes,
        "process_limit": command.process_limit,
    }
    for field, value in expected.items():
        if getattr(carrier, field) != value:
            raise ReproductionExecutionErrorV2(
                f"V1 bundle carrier differs from BundleCommandV2.{field}"
            )


def _require_context(
    *,
    verified: VerifiedReproductionBundle,
    command: BundleCommandV2,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
) -> BundleCommand:
    _require_exact_digest_model(command, BundleCommandV2)
    _require_exact_digest_model(route_subject, ClosureRouteSubject)
    _require_exact_digest_model(policy, AcceptancePolicy)
    _require_exact_digest_model(registry, ValidatorRegistry)
    _require_exact_entry(entry)
    try:
        manifest_digest = validate_digest(problem_manifest_digest)
    except Exception as exc:
        raise ReproductionExecutionErrorV2(
            "problem manifest identity is invalid"
        ) from exc
    if route_subject.problem_manifest_digest != manifest_digest:
        raise ReproductionExecutionErrorV2(
            "route subject is bound to a different ProblemManifest"
        )
    if route_subject.acceptance_policy_digest != policy.digest:
        raise ReproductionExecutionErrorV2("route subject is bound to another policy")
    if policy.validator_registry_digest != registry.digest:
        raise ReproductionExecutionErrorV2("policy is bound to another registry")
    matches = tuple(candidate for candidate in registry.reproducer_entries if candidate == entry)
    if len(matches) != 1:
        raise ReproductionExecutionErrorV2(
            "selected reproducer must occur exactly once in the frozen registry"
        )
    if entry.level is not command.level:
        raise ReproductionExecutionErrorV2("reproducer level differs from V2 command")
    if entry.implementation_digest != reproduction_v2_runner_implementation_digest():
        raise ReproductionExecutionErrorV2(
            "reproducer implementation digest differs from the exact V2 issuer closure"
        )
    if entry.allowed_command_digests.count(command.command_digest) != 1:
        raise ReproductionExecutionErrorV2(
            "V2 command does not occur exactly once in the reproducer allowlist"
        )
    manifest = verified.manifest
    if (
        manifest.subject_digest != route_subject.digest
        or manifest.problem_manifest_digest != manifest_digest
        or manifest.acceptance_policy_digest != policy.digest
        or manifest.toolchain_digest != entry.toolchain_digest
    ):
        raise ReproductionExecutionErrorV2(
            "bundle semantic, policy, or toolchain context differs"
        )
    if manifest.provenance.get(_PROVENANCE_COMMAND_KEY) != command.command_digest:
        raise ReproductionExecutionErrorV2(
            "bundle provenance does not bind the exact V2 command"
        )
    carriers = tuple(
        candidate
        for candidate in manifest.commands
        if candidate.command_digest == command.carrier_command_digest
    )
    if len(carriers) != 1:
        raise ReproductionExecutionErrorV2(
            "V2 carrier digest does not identify exactly one bundle command"
        )
    carrier = carriers[0]
    level_commands = tuple(
        candidate for candidate in manifest.commands if candidate.level is command.level
    )
    if level_commands != (carrier,):
        raise ReproductionExecutionErrorV2(
            "bundle must contain exactly one command at the selected V2 level"
        )
    carrier.require_valid_digest()
    _carrier_projection(command, carrier)
    return carrier


def _require_empty_output_directory(path: Path) -> None:
    if path.name in {"", ".", ".."}:
        raise ReproductionExecutionErrorV2("output directory must be a narrow path")
    if path.exists() or path.is_symlink():
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ReproductionExecutionErrorV2(
                "cannot inspect output directory"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise ReproductionExecutionErrorV2(
                "output directory must be absent or a real empty directory"
            )
        if any(path.iterdir()):
            raise ReproductionExecutionErrorV2(
                "authoritative V2 output directory must start empty"
            )


def _expected_directories(outputs: tuple[ReproductionOutputSpecV2, ...]) -> set[str]:
    result = {"."}
    for output in outputs:
        parent = PurePosixPath(output.relative_path).parent
        while parent.as_posix() != ".":
            result.add(parent.as_posix())
            parent = parent.parent
    return result


def _read_exact_output(path: Path, spec: ReproductionOutputSpecV2) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        preliminary = path.lstat()
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ReproductionExecutionErrorV2(
            f"cannot safely open output role {spec.role!r}"
        ) from exc
    try:
        before = os.fstat(descriptor)
        if (
            stat.S_ISLNK(preliminary.st_mode)
            or not stat.S_ISREG(preliminary.st_mode)
            or not stat.S_ISREG(before.st_mode)
            or preliminary.st_dev != before.st_dev
            or preliminary.st_ino != before.st_ino
            or before.st_size != spec.size_bytes
        ):
            raise ReproductionExecutionErrorV2(
                f"output role {spec.role!r} is not the exact declared regular file"
            )
        chunks: list[bytes] = []
        remaining = spec.size_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or len(payload) != spec.size_bytes
            or not hmac.compare_digest(sha256_digest(payload), spec.payload_digest)
        ):
            raise ReproductionExecutionErrorV2(
                f"output role {spec.role!r} bytes or metadata drifted"
            )
        return payload
    finally:
        os.close(descriptor)


def _capture_exact_outputs(
    *,
    command: BundleCommandV2,
    result: ExecutionResult,
    output_directory: Path,
) -> tuple[tuple[str, bytes], ...]:
    try:
        root_metadata = output_directory.lstat()
        resolved_root = output_directory.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ReproductionExecutionErrorV2(
            "V2 output root is missing after execution"
        ) from exc
    if stat.S_ISLNK(root_metadata.st_mode) or not stat.S_ISDIR(root_metadata.st_mode):
        raise ReproductionExecutionErrorV2("V2 output root is not a real directory")

    actual_files: set[str] = set()
    actual_directories: set[str] = {"."}
    try:
        for current, child_dirs, child_files in os.walk(
            resolved_root, followlinks=False
        ):
            current_path = Path(current)
            for name in tuple(child_dirs):
                child = current_path / name
                metadata = child.lstat()
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                    raise ReproductionExecutionErrorV2(
                        "V2 output contains a symlink or non-directory component"
                    )
                actual_directories.add(child.relative_to(resolved_root).as_posix())
            for name in child_files:
                child = current_path / name
                metadata = child.lstat()
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                    raise ReproductionExecutionErrorV2(
                        "V2 output contains a symlink or special file"
                    )
                actual_files.add(child.relative_to(resolved_root).as_posix())
    except OSError as exc:
        raise ReproductionExecutionErrorV2("cannot inspect V2 output tree") from exc

    expected_files = {output.relative_path for output in command.outputs}
    expected_directories = _expected_directories(command.outputs)
    if actual_files != expected_files or actual_directories != expected_directories:
        raise ReproductionExecutionErrorV2(
            "V2 output tree has missing, extra, or unexpected directory entries"
        )

    reported: list[str] = []
    for path in result.output_paths:
        if type(path) is not type(Path()):
            raise ReproductionExecutionErrorV2(
                "executor reported a non-Path V2 output"
            )
        try:
            resolved = path.resolve(strict=True)
            relative = resolved.relative_to(resolved_root).as_posix()
        except (OSError, RuntimeError, ValueError) as exc:
            raise ReproductionExecutionErrorV2(
                "executor reported an output outside the V2 output root"
            ) from exc
        reported.append(relative)
    if tuple(sorted(reported)) != tuple(sorted(expected_files)) or len(reported) != len(
        set(reported)
    ):
        raise ReproductionExecutionErrorV2(
            "executor output report differs from the exact V2 inventory"
        )

    captured: list[tuple[str, bytes]] = []
    for spec in command.outputs:
        selected = resolved_root.joinpath(*spec.relative_path.split("/"))
        captured.append((spec.role, _read_exact_output(selected, spec)))
    return tuple(captured)


def _materialize_argv(
    command: BundleCommandV2, output_directory: Path
) -> tuple[str, ...]:
    output_by_role = {output.role: output for output in command.outputs}
    result: list[str] = []
    for argument in command.argv_template:
        match = _OUTPUT_PLACEHOLDER.fullmatch(argument)
        if match is None:
            result.append(argument)
            continue
        spec = output_by_role[match.group(1)]
        result.append(
            output_directory.joinpath(*spec.relative_path.split("/")).as_posix()
        )
    return tuple(result)


def _expected_executor_fields(command: BundleCommandV2) -> dict[str, Any]:
    return {
        "mode": "production",
        "executor_authority_digest": BoundedLocalCampaignExecutor.authority_digest(),
        "executor_interface_version": BoundedLocalCampaignExecutor.interface_version,
        "isolation_backend": BoundedLocalCampaignExecutor.isolation_backend,
        "max_stdout_bytes": command.max_stdout_bytes,
        "max_stderr_bytes": command.max_stderr_bytes,
        "max_output_file_bytes": command.max_output_file_bytes,
        "max_aggregate_output_bytes": command.max_aggregate_output_bytes,
        "max_output_entries": command.max_output_entries,
    }


def _require_exact_executor(
    executor: BoundedLocalCampaignExecutor, command: BundleCommandV2
) -> tuple[Path, bytes]:
    if type(executor) is not BoundedLocalCampaignExecutor:
        raise ReproductionExecutionErrorV2(
            "authoritative V2 reproduction requires the exact bounded executor"
        )
    try:
        executor.require_sealed_configuration()
        policy = executor.execution_policy
        observed = {
            field: getattr(policy, field) for field in _expected_executor_fields(command)
        }
        if observed != _expected_executor_fields(command):
            raise ReproductionExecutionErrorV2(
                "bounded executor policy differs from BundleCommandV2"
            )
        executor.require_external_executable_bindings(
            sealed_bindings={command.executable_alias: command.executable_digest},
            ambient_aliases=(),
        )
        resolved, observed_digest = executor.resolved_executable_identity(
            command.executable_alias
        )
        payload = resolved.read_bytes()
    except ReproductionExecutionErrorV2:
        raise
    except Exception as exc:
        raise ReproductionExecutionErrorV2(
            "bounded executor or sealed executable binding is invalid"
        ) from exc
    if (
        resolved.is_symlink()
        or not resolved.is_file()
        or observed_digest != command.executable_digest
        or not hmac.compare_digest(sha256_digest(payload), command.executable_digest)
    ):
        raise ReproductionExecutionErrorV2("sealed executable bytes differ")
    return resolved, payload


@dataclass(frozen=True, slots=True, init=False)
class ReproductionIssuanceV2:
    """Factory-sealed existing records plus immutable V2 run evidence."""

    reproduction_record: ReproductionRecord
    execution_record: ReproductionExecutionRecord
    archive_bytes: bytes
    command: BundleCommandV2
    route_subject: ClosureRouteSubject
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ReproducerEntry
    carrier_command: BundleCommand
    resolved_executable_path: str
    executable_bytes: bytes
    output_directory: str
    environment_bytes: bytes
    stdout: bytes
    stderr: bytes
    output_items: tuple[tuple[str, bytes], ...]
    raw_exit_code: int
    raw_exit_status: str
    timed_out: bool
    isolation_backend: str
    log_bytes: bytes
    _seal: object

    def __init__(
        self,
        *,
        _factory_token: object,
        reproduction_record: ReproductionRecord,
        execution_record: ReproductionExecutionRecord,
        archive_bytes: bytes,
        command: BundleCommandV2,
        route_subject: ClosureRouteSubject,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
        carrier_command: BundleCommand,
        resolved_executable_path: str,
        executable_bytes: bytes,
        output_directory: str,
        environment_bytes: bytes,
        stdout: bytes,
        stderr: bytes,
        output_items: tuple[tuple[str, bytes], ...],
        raw_exit_code: int,
        raw_exit_status: str,
        timed_out: bool,
        isolation_backend: str,
        log_bytes: bytes,
    ) -> None:
        if _factory_token is not _ISSUANCE_FACTORY_TOKEN:
            raise TypeError(
                "ReproductionIssuanceV2 can only be created by a verified bounded run"
            )
        for name, value in locals().items():
            if name not in {"self", "_factory_token"}:
                object.__setattr__(self, name, value)
        object.__setattr__(self, "_seal", _ISSUANCE_FACTORY_TOKEN)

    def snapshot(self) -> "ReproductionExecutionSnapshotV2":
        return ReproductionExecutionSnapshotV2.from_issuances((self,))


def run_and_issue_reproduction_v2(
    *,
    bundle: bytes | VerifiedReproductionBundle,
    command: BundleCommandV2,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
    output_directory: Path | str,
    timestamp: str,
    executor: BoundedLocalCampaignExecutor,
) -> ReproductionIssuanceV2:
    """Run one exact bounded command and issue records only on total equality."""

    verified = _verified_archive(bundle)
    carrier = _require_context(
        verified=verified,
        command=command,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    _require_compatible_platform(verified.manifest)
    output_path = Path(output_directory)
    _require_empty_output_directory(output_path)
    planned_output = output_path.resolve(strict=False)
    _absolute_path(planned_output.as_posix(), field="planned output directory")
    resolved_executable, executable_bytes = _require_exact_executor(executor, command)
    environment_bytes = canonical_reproduction_environment(
        supplied_environment=dict(command.environment),
        output_directory=planned_output.as_posix(),
    )

    with tempfile.TemporaryDirectory(prefix="proofgraph-reproduction-v2-") as raw:
        extraction_root = Path(raw) / "contents"
        extract_reproduction_bundle(verified, extraction_root)
        cwd = (
            extraction_root
            if command.cwd == "."
            else extraction_root.joinpath(*command.cwd.split("/"))
        )
        metadata = cwd.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise ReproductionExecutionErrorV2(
                "V2 command cwd is not a real extracted directory"
            )
        root_resolved = extraction_root.resolve(strict=True)
        output_resolved_before = planned_output
        if (
            output_resolved_before == root_resolved
            or output_resolved_before in root_resolved.parents
            or root_resolved in output_resolved_before.parents
        ):
            raise IsolationError(
                "bundle input tree and V2 writable output directory must be disjoint"
            )
        argv = _materialize_argv(command, output_resolved_before)
        request = ExecutionRequest(
            attempt_id=f"reproduce-v2-{command.command_digest.removeprefix('sha256:')}",
            node_spec_digest=command.command_digest,
            command=argv,
            input_paths=(extraction_root,),
            output_directory=output_path,
            working_directory=cwd,
            environment=dict(command.environment),
            timeout_seconds=float(command.timeout_seconds),
            memory_bytes=command.memory_bytes,
            process_limit=command.process_limit,
            network_policy="disabled",
        )
        result = executor.execute(request)
        if type(result) is not ExecutionResult:
            raise ReproductionExecutionErrorV2(
                "bounded executor returned a non-core execution result"
            )
        if (
            result.timed_out is not False
            or type(result.exit_code) is not int
            or result.exit_code != command.expected_exit_code
            or result.exit_status != command.expected_exit_status
            or result.isolation_backend != BoundedLocalCampaignExecutor.isolation_backend
        ):
            raise ReproductionExecutionErrorV2(
                "raw V2 timeout, exit, status, or isolation facts differ"
            )
        if type(result.stdout) is not bytes or type(result.stderr) is not bytes:
            raise ReproductionExecutionErrorV2("V2 process channels are not exact bytes")
        if type(result.output_paths) is not tuple:
            raise ReproductionExecutionErrorV2(
                "V2 executor output inventory must be an exact tuple"
            )
        if (
            len(result.stdout) > command.max_stdout_bytes
            or len(result.stderr) > command.max_stderr_bytes
            or not hmac.compare_digest(
                sha256_digest(result.stdout), command.expected_stdout_digest
            )
            or not hmac.compare_digest(
                sha256_digest(result.stderr), command.expected_stderr_digest
            )
        ):
            raise ReproductionExecutionErrorV2(
                "V2 stdout/stderr bytes differ from the command contract"
            )
        resolved_after, executable_after = _require_exact_executor(executor, command)
        if resolved_after != resolved_executable or not hmac.compare_digest(
            executable_after, executable_bytes
        ):
            raise ReproductionExecutionErrorV2(
                "sealed executable changed during V2 execution"
            )
        try:
            resolved_output = output_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ReproductionExecutionErrorV2(
                "V2 output directory did not materialize"
            ) from exc
        if resolved_output != output_resolved_before:
            raise ReproductionExecutionErrorV2(
                "V2 output directory resolution changed during execution"
            )
        output_items = _capture_exact_outputs(
            command=command, result=result, output_directory=resolved_output
        )

    log_bytes = canonical_reproduction_log_v2(
        command=command,
        exit_code=command.expected_exit_code,
        exit_status=command.expected_exit_status,
        result="passed",
        stdout=result.stdout,
        stderr=result.stderr,
        output_items=output_items,
    )
    output_manifest_bytes = canonical_reproduction_output_manifest_v2(
        command.outputs, output_items
    )
    output_digests = tuple(
        spec.payload_digest for spec in command.outputs
    )
    if len(output_digests) != len(set(output_digests)):
        raise ReproductionExecutionErrorV2(
            "existing execution receipt requires unique V2 output payload digests"
        )
    reproduction = ReproductionRecord(
        subject_digest=route_subject.digest,
        acceptance_policy_digest=policy.digest,
        level=entry.level,
        result="passed",
        bundle_digest=verified.bundle_digest,
        runner_digest=entry.runner_digest,
        command_digest=command.command_digest,
        log_digest=sha256_digest(log_bytes),
        exit_code=command.expected_exit_code,
        environment_digest=sha256_digest(environment_bytes),
        toolchain_digest=entry.toolchain_digest,
        timestamp=timestamp,
    ).with_digest()
    receipt = ReproductionExecutionRecord(
        reproduction_record_digest=reproduction.digest,
        route_subject_digest=route_subject.digest,
        problem_manifest_digest=problem_manifest_digest,
        bundle_digest=verified.bundle_digest,
        level=entry.level,
        command_digest=command.command_digest,
        executable_digest=command.executable_digest,
        resolved_executable_path=resolved_executable.as_posix(),
        runner_digest=entry.runner_digest,
        runner_implementation_digest=entry.implementation_digest,
        toolchain_digest=entry.toolchain_digest,
        acceptance_policy_digest=policy.digest,
        exit_code=command.expected_exit_code,
        exit_status=command.expected_exit_status,
        result="passed",
        stdout_digest=sha256_digest(result.stdout),
        stderr_digest=sha256_digest(result.stderr),
        output_blob_digests=output_digests,
        output_manifest_digest=sha256_digest(output_manifest_bytes),
        log_digest=reproduction.log_digest,
        environment_digest=reproduction.environment_digest,
        executor_authority_digest=BoundedLocalCampaignExecutor.authority_digest(),
        issuer_authority_digest=reproduction_v2_runner_implementation_digest(),
        executor_interface_version=BoundedLocalCampaignExecutor.interface_version,
        isolation_backend=BoundedLocalCampaignExecutor.isolation_backend,
        timestamp=timestamp,
    ).with_digest()
    issuance = ReproductionIssuanceV2(
        _factory_token=_ISSUANCE_FACTORY_TOKEN,
        reproduction_record=reproduction,
        execution_record=receipt,
        archive_bytes=verified.archive_bytes,
        command=command,
        route_subject=route_subject,
        policy=policy,
        registry=registry,
        entry=entry,
        carrier_command=carrier,
        resolved_executable_path=resolved_executable.as_posix(),
        executable_bytes=executable_bytes,
        output_directory=resolved_output.as_posix(),
        environment_bytes=environment_bytes,
        stdout=result.stdout,
        stderr=result.stderr,
        output_items=output_items,
        raw_exit_code=command.expected_exit_code,
        raw_exit_status=command.expected_exit_status,
        timed_out=False,
        isolation_backend=result.isolation_backend,
        log_bytes=log_bytes,
    )
    _verify_issuance(issuance)
    return issuance


def _verify_issuance(
    issuance: ReproductionIssuanceV2,
    *,
    expected_record: ReproductionRecord | None = None,
    expected_route_subject: ClosureRouteSubject | None = None,
    expected_problem_manifest_digest: str | None = None,
    expected_bundle: bytes | VerifiedReproductionBundle | None = None,
    expected_command: BundleCommandV2 | None = None,
    expected_policy: AcceptancePolicy | None = None,
    expected_registry: ValidatorRegistry | None = None,
    expected_entry: ReproducerEntry | None = None,
) -> ReproductionExecutionRecord:
    if (
        type(issuance) is not ReproductionIssuanceV2
        or issuance._seal is not _ISSUANCE_FACTORY_TOKEN
    ):
        raise ReproductionExecutionErrorV2(
            "snapshot entry was not issued by the trusted V2 factory"
        )
    reproduction = issuance.reproduction_record
    receipt = issuance.execution_record
    _require_exact_digest_model(reproduction, ReproductionRecord)
    _require_exact_digest_model(receipt, ReproductionExecutionRecord)
    verified = _verified_archive(issuance.archive_bytes)
    carrier = _require_context(
        verified=verified,
        command=issuance.command,
        route_subject=issuance.route_subject,
        problem_manifest_digest=receipt.problem_manifest_digest,
        policy=issuance.policy,
        registry=issuance.registry,
        entry=issuance.entry,
    )
    if type(issuance.carrier_command) is not BundleCommand or issuance.carrier_command != carrier:
        raise ReproductionExecutionErrorV2("issuance retained the wrong V1 carrier")
    if expected_record is not None:
        _require_exact_digest_model(expected_record, ReproductionRecord)
        if reproduction != expected_record:
            raise ReproductionExecutionErrorV2("snapshot retained a different record")
    if expected_route_subject is not None:
        _require_exact_digest_model(expected_route_subject, ClosureRouteSubject)
        if issuance.route_subject != expected_route_subject:
            raise ReproductionExecutionErrorV2("snapshot retained a different route")
    if expected_problem_manifest_digest is not None:
        try:
            expected_manifest = validate_digest(expected_problem_manifest_digest)
        except Exception as exc:
            raise ReproductionExecutionErrorV2(
                "expected ProblemManifest digest is invalid"
            ) from exc
        if receipt.problem_manifest_digest != expected_manifest:
            raise ReproductionExecutionErrorV2(
                "snapshot retained a different ProblemManifest"
            )
    if expected_bundle is not None and _verified_archive(expected_bundle) != verified:
        raise ReproductionExecutionErrorV2("snapshot retained different bundle bytes")
    if expected_command is not None:
        _require_exact_digest_model(expected_command, BundleCommandV2)
        if issuance.command != expected_command:
            raise ReproductionExecutionErrorV2("snapshot retained a different V2 command")
    if expected_policy is not None:
        _require_exact_digest_model(expected_policy, AcceptancePolicy)
        if issuance.policy != expected_policy:
            raise ReproductionExecutionErrorV2("snapshot retained a different policy")
    if expected_registry is not None:
        _require_exact_digest_model(expected_registry, ValidatorRegistry)
        if issuance.registry != expected_registry:
            raise ReproductionExecutionErrorV2("snapshot retained a different registry")
    if expected_entry is not None:
        _require_exact_entry(expected_entry)
        if issuance.entry != expected_entry:
            raise ReproductionExecutionErrorV2("snapshot retained a different reproducer")

    executable_path = _absolute_path(
        issuance.resolved_executable_path, field="resolved executable path"
    )
    if type(issuance.executable_bytes) is not bytes or (
        executable_path != receipt.resolved_executable_path
        or sha256_digest(issuance.executable_bytes) != issuance.command.executable_digest
        or receipt.executable_digest != issuance.command.executable_digest
    ):
        raise ReproductionExecutionErrorV2("snapshot executable identity is inconsistent")
    expected_environment = canonical_reproduction_environment(
        supplied_environment=dict(issuance.command.environment),
        output_directory=issuance.output_directory,
    )
    if type(issuance.environment_bytes) is not bytes or not hmac.compare_digest(
        expected_environment, issuance.environment_bytes
    ):
        raise ReproductionExecutionErrorV2("snapshot environment bytes are inconsistent")
    if type(issuance.stdout) is not bytes or type(issuance.stderr) is not bytes:
        raise ReproductionExecutionErrorV2("snapshot channels are not exact bytes")
    if (
        sha256_digest(issuance.stdout) != issuance.command.expected_stdout_digest
        or sha256_digest(issuance.stderr) != issuance.command.expected_stderr_digest
        or type(issuance.raw_exit_code) is not int
        or issuance.raw_exit_code != issuance.command.expected_exit_code
        or type(issuance.raw_exit_status) is not str
        or issuance.raw_exit_status != issuance.command.expected_exit_status
        or type(issuance.timed_out) is not bool
        or issuance.timed_out is not False
        or issuance.isolation_backend != BoundedLocalCampaignExecutor.isolation_backend
    ):
        raise ReproductionExecutionErrorV2("snapshot raw execution facts differ")
    checked_outputs = _validate_output_evidence(
        issuance.command.outputs, issuance.output_items
    )
    output_digests = tuple(spec.payload_digest for spec, _payload in checked_outputs)
    expected_log = canonical_reproduction_log_v2(
        command=issuance.command,
        exit_code=issuance.raw_exit_code,
        exit_status=issuance.raw_exit_status,
        result="passed",
        stdout=issuance.stdout,
        stderr=issuance.stderr,
        output_items=issuance.output_items,
    )
    if type(issuance.log_bytes) is not bytes or not hmac.compare_digest(
        expected_log, issuance.log_bytes
    ):
        raise ReproductionExecutionErrorV2("snapshot V2 log bytes are inconsistent")
    output_manifest_digest = sha256_digest(
        canonical_reproduction_output_manifest_v2(
            issuance.command.outputs, issuance.output_items
        )
    )
    expected_reproduction = {
        "subject_digest": issuance.route_subject.digest,
        "acceptance_policy_digest": issuance.policy.digest,
        "level": issuance.entry.level,
        "result": "passed",
        "bundle_digest": verified.bundle_digest,
        "runner_digest": issuance.entry.runner_digest,
        "command_digest": issuance.command.command_digest,
        "log_digest": sha256_digest(issuance.log_bytes),
        "exit_code": issuance.command.expected_exit_code,
        "environment_digest": sha256_digest(issuance.environment_bytes),
        "toolchain_digest": issuance.entry.toolchain_digest,
        "timestamp": receipt.timestamp,
    }
    for field, value in expected_reproduction.items():
        if getattr(reproduction, field) != value:
            raise ReproductionExecutionErrorV2(
                f"ReproductionRecord.{field} differs from V2 evidence"
            )
    expected_receipt = {
        "reproduction_record_digest": reproduction.digest,
        "route_subject_digest": issuance.route_subject.digest,
        "problem_manifest_digest": issuance.route_subject.problem_manifest_digest,
        "bundle_digest": verified.bundle_digest,
        "level": issuance.entry.level,
        "command_digest": issuance.command.command_digest,
        "executable_digest": issuance.command.executable_digest,
        "resolved_executable_path": issuance.resolved_executable_path,
        "runner_digest": issuance.entry.runner_digest,
        "runner_implementation_digest": issuance.entry.implementation_digest,
        "toolchain_digest": issuance.entry.toolchain_digest,
        "acceptance_policy_digest": issuance.policy.digest,
        "exit_code": issuance.command.expected_exit_code,
        "exit_status": issuance.command.expected_exit_status,
        "result": "passed",
        "stdout_digest": sha256_digest(issuance.stdout),
        "stderr_digest": sha256_digest(issuance.stderr),
        "output_blob_digests": output_digests,
        "output_manifest_digest": output_manifest_digest,
        "log_digest": sha256_digest(issuance.log_bytes),
        "environment_digest": sha256_digest(issuance.environment_bytes),
        "executor_authority_digest": BoundedLocalCampaignExecutor.authority_digest(),
        "issuer_authority_digest": reproduction_v2_runner_implementation_digest(),
        "executor_interface_version": BoundedLocalCampaignExecutor.interface_version,
        "isolation_backend": BoundedLocalCampaignExecutor.isolation_backend,
        "timestamp": reproduction.timestamp,
    }
    for field, value in expected_receipt.items():
        if getattr(receipt, field) != value:
            raise ReproductionExecutionErrorV2(
                f"ReproductionExecutionRecord.{field} differs from V2 evidence"
            )
    return receipt


@dataclass(frozen=True, slots=True, init=False)
class ReproductionExecutionSnapshotV2:
    """Deep-verifying V2 resolver; deliberately not closure-authorizing."""

    _issuances_by_record: Mapping[str, ReproductionIssuanceV2]

    def __init__(
        self,
        *,
        _factory_token: object,
        issuances_by_record: Mapping[str, ReproductionIssuanceV2],
    ) -> None:
        if _factory_token is not _SNAPSHOT_FACTORY_TOKEN:
            raise TypeError(
                "ReproductionExecutionSnapshotV2 requires verified issuances"
            )
        object.__setattr__(
            self,
            "_issuances_by_record",
            MappingProxyType(dict(issuances_by_record)),
        )

    @classmethod
    def from_issuances(
        cls, issuances: Iterable[ReproductionIssuanceV2]
    ) -> "ReproductionExecutionSnapshotV2":
        if isinstance(issuances, (str, bytes, Mapping)):
            raise TypeError("V2 issuances must be an iterable")
        try:
            materialized = tuple(issuances)
        except TypeError as exc:
            raise TypeError("V2 issuances must be iterable") from exc
        indexed: dict[str, ReproductionIssuanceV2] = {}
        for issuance in materialized:
            receipt = _verify_issuance(issuance)
            key = receipt.reproduction_record_digest
            if key in indexed:
                raise ReproductionExecutionErrorV2(
                    "a V2 reproduction record must have exactly one receipt"
                )
            indexed[key] = issuance
        return cls(
            _factory_token=_SNAPSHOT_FACTORY_TOKEN,
            issuances_by_record=indexed,
        )

    def receipts_for(
        self, reproduction_record_digest: str
    ) -> tuple[ReproductionExecutionRecord, ...]:
        try:
            digest = validate_digest(reproduction_record_digest)
        except Exception as exc:
            raise ReproductionExecutionErrorV2(
                "invalid V2 ReproductionRecord digest"
            ) from exc
        issuance = self._issuances_by_record.get(digest)
        if issuance is None:
            return ()
        return (_verify_issuance(issuance),)

    def lookup(self, reproduction_record_digest: str) -> ReproductionExecutionRecord:
        receipts = self.receipts_for(reproduction_record_digest)
        if len(receipts) != 1:
            raise ReproductionExecutionErrorV2(
                "V2 reproduction record does not resolve to exactly one receipt"
            )
        return receipts[0]

    def require_execution(
        self,
        record: ReproductionRecord,
        *,
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        bundle: VerifiedReproductionBundle,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
        command: BundleCommandV2 | None = None,
    ) -> ReproductionExecutionRecord:
        _require_exact_digest_model(record, ReproductionRecord)
        try:
            issuance = self._issuances_by_record[record.digest]
        except KeyError as exc:
            raise ReproductionExecutionErrorV2(
                "V2 reproduction record has no execution receipt"
            ) from exc
        return _verify_issuance(
            issuance,
            expected_record=record,
            expected_route_subject=route_subject,
            expected_problem_manifest_digest=problem_manifest_digest,
            expected_bundle=bundle,
            expected_command=command,
            expected_policy=policy,
            expected_registry=registry,
            expected_entry=entry,
        )

    @classmethod
    def replay_and_resolve(
        cls,
        expected_record: ReproductionRecord,
        expected_receipt: ReproductionExecutionRecord,
        *,
        bundle: bytes | VerifiedReproductionBundle,
        command: BundleCommandV2,
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
        output_directory: Path | str,
        executor: BoundedLocalCampaignExecutor,
    ) -> "ReproductionExecutionSnapshotV2":
        return replay_and_resolve_v2(
            expected_record,
            expected_receipt,
            bundle=bundle,
            command=command,
            route_subject=route_subject,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=entry,
            output_directory=output_directory,
            executor=executor,
        )


def replay_and_resolve_v2(
    expected_record: ReproductionRecord,
    expected_receipt: ReproductionExecutionRecord,
    *,
    bundle: bytes | VerifiedReproductionBundle,
    command: BundleCommandV2,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
    output_directory: Path | str,
    executor: BoundedLocalCampaignExecutor,
) -> ReproductionExecutionSnapshotV2:
    """Freshly rerun V2 evidence and require byte-identical persisted records."""

    _require_exact_digest_model(expected_record, ReproductionRecord)
    _require_exact_digest_model(expected_receipt, ReproductionExecutionRecord)
    if expected_receipt.reproduction_record_digest != expected_record.digest:
        raise ReproductionExecutionErrorV2(
            "persisted V2 receipt names a different ReproductionRecord"
        )
    issuance = run_and_issue_reproduction_v2(
        bundle=bundle,
        command=command,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
        output_directory=output_directory,
        timestamp=expected_record.timestamp,
        executor=executor,
    )
    if issuance.reproduction_record != expected_record:
        raise ReproductionExecutionErrorV2(
            "fresh V2 replay differs from persisted ReproductionRecord"
        )
    if issuance.execution_record != expected_receipt:
        raise ReproductionExecutionErrorV2(
            "fresh V2 replay differs from persisted execution receipt"
        )
    snapshot = ReproductionExecutionSnapshotV2.from_issuances((issuance,))
    snapshot.require_execution(
        expected_record,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        bundle=_verified_archive(bundle),
        command=command,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    return snapshot


def require_reproduction_v2_eligible(
    record: ReproductionRecord,
    *,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    bundle: VerifiedReproductionBundle,
    command: BundleCommandV2,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    execution_resolver: ReproductionExecutionSnapshotV2,
) -> ReproducerEntry:
    """Apply the isolated V2 gate without granting ClosureRepository authority."""

    _require_exact_digest_model(record, ReproductionRecord)
    if type(bundle) is not VerifiedReproductionBundle:
        raise ReproductionExecutionErrorV2(
            "V2 eligibility requires an exact VerifiedReproductionBundle"
        )
    verified = _verified_archive(bundle)
    matches = tuple(
        entry
        for entry in registry.reproducer_entries
        if entry.level is record.level
        and entry.runner_digest == record.runner_digest
        and entry.toolchain_digest == record.toolchain_digest
        and entry.allowed_command_digests.count(record.command_digest) == 1
    )
    if len(matches) != 1:
        raise ReproductionExecutionErrorV2(
            "V2 record does not resolve to exactly one frozen reproducer"
        )
    entry = matches[0]
    _require_context(
        verified=verified,
        command=command,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    expected = {
        "subject_digest": route_subject.digest,
        "acceptance_policy_digest": policy.digest,
        "level": command.level,
        "result": "passed",
        "bundle_digest": verified.bundle_digest,
        "runner_digest": entry.runner_digest,
        "command_digest": command.command_digest,
        "exit_code": command.expected_exit_code,
        "toolchain_digest": entry.toolchain_digest,
    }
    for field, value in expected.items():
        if getattr(record, field) != value:
            raise ReproductionExecutionErrorV2(
                f"V2 ReproductionRecord.{field} is ineligible"
            )
    if type(execution_resolver) is not ReproductionExecutionSnapshotV2:
        raise ReproductionExecutionErrorV2(
            "V2 eligibility requires the exact immutable V2 snapshot"
        )
    receipt = execution_resolver.require_execution(
        record,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        bundle=verified,
        command=command,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    if type(receipt) is not ReproductionExecutionRecord:
        raise ReproductionExecutionErrorV2(
            "V2 resolver returned a non-core execution receipt"
        )
    return entry


__all__ = [
    "BundleCommandV2",
    "ReproductionExecutionErrorV2",
    "ReproductionExecutionSnapshotV2",
    "ReproductionIssuanceV2",
    "ReproductionOutputSpecV2",
    "canonical_reproduction_log_v2",
    "canonical_reproduction_output_manifest_v2",
    "replay_and_resolve_v2",
    "reproduction_v2_runner_implementation_digest",
    "require_reproduction_v2_eligible",
    "run_and_issue_reproduction_v2",
]
