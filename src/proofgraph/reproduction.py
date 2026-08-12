"""Trusted-core authority for issuing reproduction evidence.

The public bundle runner is useful for replay, but an ``ExecutionResult`` is
not itself mathematical evidence.  This module is the narrow authority that
turns one exact :class:`~proofgraph.executor.LocalExecutor` run into the stable
``ReproductionRecord`` v1 plus a digest-bearing execution receipt.

The authority boundary is the trusted ProofGraph core process and its source
tree.  Python object identity is not a cryptographic signature: arbitrary code
running inside that process can inspect private module state or manufacture
objects.  Hostile generators and domain packages must therefore remain on the
sandboxed side of this boundary.  Within the intended boundary, snapshots are
factory-sealed, immutable, and structurally reverify every retained byte.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import hmac
from pathlib import Path, PurePosixPath
import stat
from types import MappingProxyType
from typing import Any

from .bundle import (
    BundleCommand,
    ReproductionBundleManifest,
    ReproductionCommandRun,
    VerifiedReproductionBundle,
    run_reproduction_command_with_evidence,
    verify_reproduction_bundle,
)
from .canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError, SchemaError
from .executor import LocalExecutor
from .interfaces import ExecutionResult
from .models import (
    AcceptancePolicy,
    ClosureRouteSubject,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionRecord,
    ValidatorRegistry,
)


_LOG_MAGIC = b"proofgraph-reproduction-log/1\x00"
_OUTPUT_DIRECTORY_PLACEHOLDER = "/proofgraph/output"
_ISSUANCE_FACTORY_TOKEN = object()
_SNAPSHOT_FACTORY_TOKEN = object()


class ReproductionExecutionError(IntegrityError):
    """A run or retained snapshot cannot authorize reproduction evidence."""


def reproduction_runner_implementation_digest() -> str:
    """Digest the source closure implementing reproduction issuance.

    The executor and operating-system sandbox have their own authority digest;
    this identity covers the command/archive and issuance logic that surrounds
    that executor.
    """

    module_root = Path(__file__).resolve().parent
    source_digests = {
        name: sha256_digest((module_root / name).read_bytes())
        for name in (
            "bundle.py",
            "canonical.py",
            "models.py",
            "reproduction.py",
        )
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "authority": "proofgraph.reproduction/1",
                "source_digests": source_digests,
            }
        )
    )


def _canonical_frame(
    *, channel: str, path: str | None, payload: bytes
) -> bytes:
    header: dict[str, Any] = {
        "channel": channel,
        "payload_digest": sha256_digest(payload),
        "size_bytes": len(payload),
    }
    if path is not None:
        header["path"] = path
    encoded_header = canonical_json_bytes(header)
    return (
        len(encoded_header).to_bytes(8, byteorder="big", signed=False)
        + encoded_header
        + len(payload).to_bytes(8, byteorder="big", signed=False)
        + payload
    )


def canonical_reproduction_log(
    *,
    exit_code: int,
    exit_status: str,
    result: bool | str,
    stdout: bytes,
    stderr: bytes,
    output_items: tuple[tuple[str, bytes], ...],
) -> bytes:
    """Return the canonical binary framed log for one reproduction.

    The byte format is ``magic || frames``.  Every frame is an unsigned
    eight-byte big-endian header length, canonical-JSON header bytes, an
    unsigned eight-byte big-endian payload length, and the unmodified payload.
    Frames occur in this exact order: execution, stdout, stderr, then outputs
    sorted by canonical relative path.  Headers bind channel, path where
    applicable, payload length, and SHA-256 digest.
    """

    if type(exit_code) is not int or not 0 <= exit_code <= 255:
        raise ReproductionExecutionError("log exit_code must be an integer 0..255")
    if exit_status not in {"succeeded", "failed"}:
        raise ReproductionExecutionError("log exit_status is invalid")
    if type(result) not in {bool, str}:
        raise ReproductionExecutionError("log result must be an exact bool or string")
    if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
        raise ReproductionExecutionError("log channels must be bytes")
    checked_outputs = _validate_output_items(output_items)
    execution_payload = canonical_json_bytes(
        {
            "exit_code": exit_code,
            "exit_status": exit_status,
            "result": result,
            "schema_version": SCHEMA_VERSION,
        }
    )
    frames = [
        _canonical_frame(channel="execution", path=None, payload=execution_payload),
        _canonical_frame(channel="stdout", path=None, payload=stdout),
        _canonical_frame(channel="stderr", path=None, payload=stderr),
    ]
    frames.extend(
        _canonical_frame(channel="output", path=path, payload=payload)
        for path, payload in checked_outputs
    )
    return _LOG_MAGIC + b"".join(frames)


def canonical_reproduction_environment(
    *,
    supplied_environment: Mapping[str, str],
    output_directory: str,
) -> bytes:
    """Encode the effective environment with one stable path placeholder.

    ``PROOFGRAPH_OUTPUT_DIR`` is the only host-location-dependent binding in
    LocalExecutor's fixed environment.  The command still receives its real
    absolute directory, while durable evidence commits to
    ``/proofgraph/output`` so a replay in a fresh workspace can reproduce the
    same environment identity.
    """

    if not isinstance(supplied_environment, Mapping):
        raise ReproductionExecutionError("supplied environment must be a mapping")
    try:
        normalized = LocalExecutor._validate_environment(supplied_environment)
    except (SchemaError, TypeError, ValueError) as exc:
        raise ReproductionExecutionError("supplied environment is invalid") from exc
    output_path = _canonical_absolute_path(
        output_directory, field="output directory"
    )
    del output_path
    reserved = {
        "HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PROOFGRAPH_OUTPUT_DIR",
        "PYTHONHASHSEED",
        "TZ",
    }
    overlap = reserved.intersection(normalized)
    if overlap:
        raise ReproductionExecutionError(
            "supplied environment cannot override fixed executor bindings: "
            + ", ".join(sorted(overlap))
        )
    effective = {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PROOFGRAPH_OUTPUT_DIR": _OUTPUT_DIRECTORY_PLACEHOLDER,
        "PYTHONHASHSEED": "0",
        "TZ": "UTC",
    }
    effective.update(normalized)
    return canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": "ReproductionEnvironment",
            "environment": effective,
        }
    )


def canonical_reproduction_output_manifest(
    output_items: tuple[tuple[str, bytes], ...],
) -> bytes:
    """Bind every output's canonical relative path, size, and byte digest."""

    checked = _validate_output_items(output_items)
    return canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": "ReproductionOutputManifest",
            "outputs": [
                {
                    "path": path,
                    "payload_digest": sha256_digest(payload),
                    "size_bytes": len(payload),
                }
                for path, payload in checked
            ],
        }
    )


def _canonical_absolute_path(value: str, *, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ReproductionExecutionError(f"{field} must be a nonempty string")
    parsed = PurePosixPath(value)
    if (
        not parsed.is_absolute()
        or parsed.as_posix() != value
        or any(part in {".", ".."} for part in parsed.parts)
    ):
        raise ReproductionExecutionError(
            f"{field} must be a canonical absolute POSIX path"
        )
    return value


def _canonical_relative_path(value: str, *, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or value.endswith("/")
        or "\\" in value
        or "\x00" in value
    ):
        raise ReproductionExecutionError(
            f"{field} must be a canonical relative POSIX path"
        )
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ReproductionExecutionError(
            f"{field} must be a canonical relative POSIX path"
        )
    if PurePosixPath(value).as_posix() != value:
        raise ReproductionExecutionError(
            f"{field} must be a canonical relative POSIX path"
        )
    return value


def _validate_output_items(
    output_items: tuple[tuple[str, bytes], ...],
) -> tuple[tuple[str, bytes], ...]:
    if not isinstance(output_items, tuple):
        raise ReproductionExecutionError("output evidence must be a tuple")
    checked: list[tuple[str, bytes]] = []
    for index, item in enumerate(output_items):
        if not isinstance(item, tuple) or len(item) != 2:
            raise ReproductionExecutionError(
                f"output evidence item {index} is malformed"
            )
        path, payload = item
        _canonical_relative_path(path, field=f"output path {index}")
        if not isinstance(payload, bytes):
            raise ReproductionExecutionError(
                f"output payload {index} must be bytes"
            )
        checked.append((path, payload))
    result = tuple(checked)
    paths = tuple(path for path, _payload in result)
    if paths != tuple(sorted(paths)) or len(paths) != len(set(paths)):
        raise ReproductionExecutionError(
            "output evidence must have unique paths in canonical order"
        )
    return result


def _require_exact_digest_model(value: object, expected_type: type[Any]) -> None:
    if type(value) is not expected_type:
        raise ReproductionExecutionError(
            f"expected exact {expected_type.__name__}, got {type(value).__name__}"
        )
    try:
        value.require_valid_digest()
        reparsed = expected_type.from_dict(value.to_dict())
    except Exception as exc:
        raise ReproductionExecutionError(
            f"{expected_type.__name__} is not a valid canonical record"
        ) from exc
    if reparsed != value:
        raise ReproductionExecutionError(
            f"{expected_type.__name__} changed on exact schema round-trip"
        )


def _require_exact_entry(entry: ReproducerEntry) -> None:
    if type(entry) is not ReproducerEntry:
        raise ReproductionExecutionError("reproducer entry has the wrong exact type")
    try:
        reparsed = ReproducerEntry.from_dict(entry.to_dict())
    except Exception as exc:
        raise ReproductionExecutionError("reproducer entry is invalid") from exc
    if reparsed != entry:
        raise ReproductionExecutionError("reproducer entry is not canonical")


def _verified_archive(
    bundle: bytes | VerifiedReproductionBundle,
) -> VerifiedReproductionBundle:
    if type(bundle) is bytes:
        archive_bytes = bundle
    elif type(bundle) is VerifiedReproductionBundle:
        archive_bytes = bundle.archive_bytes
    else:
        raise ReproductionExecutionError(
            "bundle must be exact bytes or an exact VerifiedReproductionBundle"
        )
    try:
        verified = verify_reproduction_bundle(archive_bytes)
    except Exception as exc:
        raise ReproductionExecutionError("bundle failed exact-byte verification") from exc
    if type(bundle) is VerifiedReproductionBundle and verified != bundle:
        raise ReproductionExecutionError("verified bundle object differs from its bytes")
    return verified


def _select_exact_command(
    manifest: ReproductionBundleManifest, entry: ReproducerEntry
) -> BundleCommand:
    commands = tuple(
        command for command in manifest.commands if command.level is entry.level
    )
    if len(commands) != 1:
        raise ReproductionExecutionError(
            "bundle must contain exactly one command for the selected reproduction level"
        )
    command = commands[0]
    if entry.allowed_command_digests.count(command.command_digest) != 1:
        raise ReproductionExecutionError(
            "bundle command does not occur exactly once in the reproducer allowlist"
        )
    return command


def _require_context(
    *,
    verified: VerifiedReproductionBundle,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
) -> BundleCommand:
    _require_exact_digest_model(route_subject, ClosureRouteSubject)
    _require_exact_digest_model(policy, AcceptancePolicy)
    _require_exact_digest_model(registry, ValidatorRegistry)
    _require_exact_entry(entry)
    try:
        manifest_digest = validate_digest(problem_manifest_digest)
    except Exception as exc:
        raise ReproductionExecutionError(
            "problem manifest identity is invalid"
        ) from exc
    if route_subject.problem_manifest_digest != manifest_digest:
        raise ReproductionExecutionError(
            "route subject is bound to a different ProblemManifest"
        )
    if route_subject.acceptance_policy_digest != policy.digest:
        raise ReproductionExecutionError("route subject is bound to a different policy")
    if policy.validator_registry_digest != registry.digest:
        raise ReproductionExecutionError("policy is bound to a different registry")
    matches = tuple(
        candidate for candidate in registry.reproducer_entries if candidate == entry
    )
    if len(matches) != 1:
        raise ReproductionExecutionError(
            "selected reproducer must occur exactly once in the frozen registry"
        )
    manifest = verified.manifest
    if manifest.subject_digest != route_subject.digest:
        raise ReproductionExecutionError(
            "bundle is bound to a different closure route subject"
        )
    if manifest.problem_manifest_digest != manifest_digest:
        raise ReproductionExecutionError(
            "bundle is bound to a different ProblemManifest"
        )
    if manifest.acceptance_policy_digest != policy.digest:
        raise ReproductionExecutionError("bundle is bound to a different policy")
    if manifest.toolchain_digest != entry.toolchain_digest:
        raise ReproductionExecutionError("bundle is bound to a different toolchain")
    return _select_exact_command(manifest, entry)


def _bundle_relative_executable_path(command: BundleCommand) -> str | None:
    executable = command.argv[0]
    if "/" not in executable or executable.startswith("/"):
        return None
    parts: list[str] = []
    if command.cwd != ".":
        parts.extend(command.cwd.split("/"))
    for part in executable.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                raise ReproductionExecutionError(
                    "bundle-relative executable escapes the bundle root"
                )
            parts.pop()
        else:
            parts.append(part)
    if not parts:
        raise ReproductionExecutionError("bundle-relative executable names no file")
    return _canonical_relative_path(
        "/".join(parts), field="bundle-relative executable"
    )


@dataclass(frozen=True, slots=True, init=False)
class ReproductionIssuance:
    """One factory-sealed record/receipt pair plus immutable run evidence."""

    reproduction_record: ReproductionRecord
    execution_record: ReproductionExecutionRecord
    archive_bytes: bytes
    route_subject: ClosureRouteSubject
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ReproducerEntry
    command: BundleCommand
    resolved_executable_path: str
    executable_bytes: bytes
    supplied_environment_items: tuple[tuple[str, str], ...]
    output_directory: str
    environment_bytes: bytes
    stdout: bytes
    stderr: bytes
    output_items: tuple[tuple[str, bytes], ...]
    log_bytes: bytes
    _seal: object

    def __init__(
        self,
        *,
        _factory_token: object,
        reproduction_record: ReproductionRecord,
        execution_record: ReproductionExecutionRecord,
        archive_bytes: bytes,
        route_subject: ClosureRouteSubject,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
        command: BundleCommand,
        resolved_executable_path: str,
        executable_bytes: bytes,
        supplied_environment_items: tuple[tuple[str, str], ...],
        output_directory: str,
        environment_bytes: bytes,
        stdout: bytes,
        stderr: bytes,
        output_items: tuple[tuple[str, bytes], ...],
        log_bytes: bytes,
    ) -> None:
        if _factory_token is not _ISSUANCE_FACTORY_TOKEN:
            raise TypeError(
                "ReproductionIssuance can only be created by a verified local run"
            )
        for name, value in locals().items():
            if name not in {"self", "_factory_token"}:
                object.__setattr__(self, name, value)
        object.__setattr__(self, "_seal", _ISSUANCE_FACTORY_TOKEN)

    def snapshot(self) -> "ReproductionExecutionSnapshot":
        """Create a one-receipt resolver for this issuance."""

        return ReproductionExecutionSnapshot.from_issuances((self,))


def _require_empty_output_directory(path: Path) -> None:
    if path.exists() or path.is_symlink():
        try:
            metadata = path.lstat()
        except OSError as exc:
            raise ReproductionExecutionError("cannot inspect output directory") from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise ReproductionExecutionError(
                "output directory must be absent or a real empty directory"
            )
        if any(path.iterdir()):
            raise ReproductionExecutionError(
                "authoritative reproduction output directory must start empty"
            )


def run_and_issue_reproduction(
    *,
    bundle: bytes | VerifiedReproductionBundle,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
    output_directory: Path | str,
    timestamp: str,
    environment: Mapping[str, str] | None = None,
    executor: LocalExecutor | None = None,
) -> ReproductionIssuance:
    """Execute and issue one successful reproduction record and receipt.

    Callers choose only immutable context, reproducer, timestamp, and execution
    plumbing.  Exit status, result, logs, outputs, environment identity, and
    every executor field are derived from the actual run and cannot be supplied
    as claimed success facts.
    """

    selected_executor = LocalExecutor() if executor is None else executor
    if type(selected_executor) is not LocalExecutor:
        raise ReproductionExecutionError(
            "authoritative reproduction requires the exact LocalExecutor class"
        )
    verified = _verified_archive(bundle)
    command = _require_context(
        verified=verified,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    if command.expected_exit_code != 0:
        raise ReproductionExecutionError(
            "authoritative passing reproductions must declare exit code zero"
        )
    output_path = Path(output_directory)
    _require_empty_output_directory(output_path)
    supplied = {} if environment is None else environment
    try:
        normalized_environment = LocalExecutor._validate_environment(supplied)
    except (SchemaError, TypeError, ValueError) as exc:
        raise ReproductionExecutionError("reproduction environment is invalid") from exc
    planned_output = output_path.resolve(strict=False).as_posix()
    environment_bytes = canonical_reproduction_environment(
        supplied_environment=normalized_environment,
        output_directory=planned_output,
    )

    run = run_reproduction_command_with_evidence(
        verified.archive_bytes,
        command_digest=command.command_digest,
        level=entry.level,
        output_directory=output_path,
        executor=selected_executor,
        environment=normalized_environment,
    )
    if type(run) is not ReproductionCommandRun or type(run.result) is not ExecutionResult:
        raise ReproductionExecutionError("runner returned a non-core execution result")
    if run.command != command or run.verified_bundle != verified:
        raise ReproductionExecutionError("runner evidence drifted from selected command")
    result = run.result
    if (
        result.timed_out
        or result.exit_code != 0
        or result.exit_status != "succeeded"
        or result.isolation_backend != LocalExecutor.isolation_backend
    ):
        raise ReproductionExecutionError(
            "only a successful exact LocalExecutor run can issue reproduction evidence"
        )
    output_items = _validate_output_items(run.output_items)
    output_digests = tuple(sha256_digest(payload) for _path, payload in output_items)
    if len(output_digests) != len(set(output_digests)):
        raise ReproductionExecutionError(
            "authoritative output payload digests must be unique"
        )
    resolved_output = output_path.resolve(strict=True).as_posix()
    if resolved_output != planned_output:
        raise ReproductionExecutionError(
            "output directory resolution changed during execution"
        )
    replayed_environment_bytes = canonical_reproduction_environment(
        supplied_environment=dict(run.environment_items), output_directory=resolved_output
    )
    if not hmac.compare_digest(environment_bytes, replayed_environment_bytes):
        raise ReproductionExecutionError("runner environment bindings changed")
    log_bytes = canonical_reproduction_log(
        exit_code=0,
        exit_status="succeeded",
        result="passed",
        stdout=result.stdout,
        stderr=result.stderr,
        output_items=output_items,
    )
    output_manifest_bytes = canonical_reproduction_output_manifest(output_items)
    reproduction = ReproductionRecord(
        subject_digest=route_subject.digest,
        acceptance_policy_digest=policy.digest,
        level=entry.level,
        result="passed",
        bundle_digest=verified.bundle_digest,
        runner_digest=entry.runner_digest,
        command_digest=command.command_digest,
        log_digest=sha256_digest(log_bytes),
        exit_code=0,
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
        resolved_executable_path=run.resolved_executable_path,
        runner_digest=entry.runner_digest,
        runner_implementation_digest=entry.implementation_digest,
        toolchain_digest=entry.toolchain_digest,
        acceptance_policy_digest=policy.digest,
        exit_code=0,
        exit_status="succeeded",
        result="passed",
        stdout_digest=sha256_digest(result.stdout),
        stderr_digest=sha256_digest(result.stderr),
        output_blob_digests=output_digests,
        output_manifest_digest=sha256_digest(output_manifest_bytes),
        log_digest=reproduction.log_digest,
        environment_digest=reproduction.environment_digest,
        executor_authority_digest=LocalExecutor.authority_digest(),
        issuer_authority_digest=reproduction_runner_implementation_digest(),
        executor_interface_version=LocalExecutor.interface_version,
        isolation_backend=LocalExecutor.isolation_backend,
        timestamp=timestamp,
    ).with_digest()
    issuance = ReproductionIssuance(
        _factory_token=_ISSUANCE_FACTORY_TOKEN,
        reproduction_record=reproduction,
        execution_record=receipt,
        archive_bytes=verified.archive_bytes,
        route_subject=route_subject,
        policy=policy,
        registry=registry,
        entry=entry,
        command=command,
        resolved_executable_path=run.resolved_executable_path,
        executable_bytes=run.executable_bytes,
        supplied_environment_items=run.environment_items,
        output_directory=resolved_output,
        environment_bytes=environment_bytes,
        stdout=result.stdout,
        stderr=result.stderr,
        output_items=output_items,
        log_bytes=log_bytes,
    )
    _verify_issuance(issuance)
    return issuance


def _verify_issuance(
    issuance: ReproductionIssuance,
    *,
    expected_record: ReproductionRecord | None = None,
    expected_route_subject: ClosureRouteSubject | None = None,
    expected_problem_manifest_digest: str | None = None,
    expected_bundle: bytes | VerifiedReproductionBundle | None = None,
    expected_policy: AcceptancePolicy | None = None,
    expected_registry: ValidatorRegistry | None = None,
    expected_entry: ReproducerEntry | None = None,
) -> ReproductionExecutionRecord:
    if type(issuance) is not ReproductionIssuance or issuance._seal is not _ISSUANCE_FACTORY_TOKEN:
        raise ReproductionExecutionError(
            "snapshot entry was not issued by the trusted reproduction factory"
        )
    reproduction = issuance.reproduction_record
    receipt = issuance.execution_record
    _require_exact_digest_model(reproduction, ReproductionRecord)
    _require_exact_digest_model(receipt, ReproductionExecutionRecord)
    verified = _verified_archive(issuance.archive_bytes)
    command = _require_context(
        verified=verified,
        route_subject=issuance.route_subject,
        problem_manifest_digest=receipt.problem_manifest_digest,
        policy=issuance.policy,
        registry=issuance.registry,
        entry=issuance.entry,
    )
    if type(issuance.command) is not BundleCommand or issuance.command != command:
        raise ReproductionExecutionError("snapshot retained the wrong bundle command")
    try:
        command.require_valid_digest()
    except Exception as exc:
        raise ReproductionExecutionError("snapshot command identity is invalid") from exc

    if expected_record is not None:
        _require_exact_digest_model(expected_record, ReproductionRecord)
        if reproduction != expected_record:
            raise ReproductionExecutionError("snapshot retained a different record")
    if expected_route_subject is not None:
        _require_exact_digest_model(expected_route_subject, ClosureRouteSubject)
        if issuance.route_subject != expected_route_subject:
            raise ReproductionExecutionError("snapshot retained a different route subject")
    if expected_problem_manifest_digest is not None:
        try:
            supplied_manifest = validate_digest(expected_problem_manifest_digest)
        except Exception as exc:
            raise ReproductionExecutionError(
                "supplied ProblemManifest identity is invalid"
            ) from exc
        if receipt.problem_manifest_digest != supplied_manifest:
            raise ReproductionExecutionError(
                "snapshot retained a different ProblemManifest identity"
            )
    expected_verified: VerifiedReproductionBundle | None = None
    if expected_bundle is not None:
        expected_verified = _verified_archive(expected_bundle)
        if expected_verified != verified:
            raise ReproductionExecutionError("snapshot retained different archive bytes")
    if expected_policy is not None:
        _require_exact_digest_model(expected_policy, AcceptancePolicy)
        if issuance.policy != expected_policy:
            raise ReproductionExecutionError("snapshot retained a different policy")
    if expected_registry is not None:
        _require_exact_digest_model(expected_registry, ValidatorRegistry)
        if issuance.registry != expected_registry:
            raise ReproductionExecutionError("snapshot retained a different registry")
    if expected_entry is not None:
        _require_exact_entry(expected_entry)
        if issuance.entry != expected_entry:
            raise ReproductionExecutionError("snapshot retained a different reproducer")
    if (
        expected_verified is not None
        and expected_route_subject is not None
        and expected_problem_manifest_digest is not None
        and expected_policy is not None
        and expected_registry is not None
        and expected_entry is not None
    ):
        external_command = _require_context(
            verified=expected_verified,
            route_subject=expected_route_subject,
            problem_manifest_digest=expected_problem_manifest_digest,
            policy=expected_policy,
            registry=expected_registry,
            entry=expected_entry,
        )
        if external_command != command:
            raise ReproductionExecutionError(
                "supplied closure context resolves a different bundle command"
            )

    executable_path = _canonical_absolute_path(
        issuance.resolved_executable_path, field="resolved executable path"
    )
    if not isinstance(issuance.executable_bytes, bytes):
        raise ReproductionExecutionError("snapshot executable evidence must be bytes")
    executable_digest = sha256_digest(issuance.executable_bytes)
    if (
        executable_path != receipt.resolved_executable_path
        or executable_digest != command.executable_digest
        or receipt.executable_digest != command.executable_digest
    ):
        raise ReproductionExecutionError("snapshot executable identity is inconsistent")
    relative_executable = _bundle_relative_executable_path(command)
    if relative_executable is not None:
        declared = tuple(
            item for item in verified.manifest.files if item.path == relative_executable
        )
        if (
            len(declared) != 1
            or not declared[0].executable
            or declared[0].payload_digest != executable_digest
            or verified.read_file(relative_executable) != issuance.executable_bytes
        ):
            raise ReproductionExecutionError(
                "bundle-relative executable evidence differs from the archive"
            )

    if not isinstance(issuance.supplied_environment_items, tuple):
        raise ReproductionExecutionError("snapshot environment bindings are mutable")
    supplied_pairs = issuance.supplied_environment_items
    if any(
        not isinstance(item, tuple)
        or len(item) != 2
        or not isinstance(item[0], str)
        or not isinstance(item[1], str)
        for item in supplied_pairs
    ):
        raise ReproductionExecutionError("snapshot environment bindings are malformed")
    keys = tuple(key for key, _value in supplied_pairs)
    if keys != tuple(sorted(keys)) or len(keys) != len(set(keys)):
        raise ReproductionExecutionError(
            "snapshot environment bindings must be unique and ordered"
        )
    expected_environment = canonical_reproduction_environment(
        supplied_environment=dict(supplied_pairs),
        output_directory=issuance.output_directory,
    )
    if not isinstance(issuance.environment_bytes, bytes) or not hmac.compare_digest(
        expected_environment, issuance.environment_bytes
    ):
        raise ReproductionExecutionError("snapshot environment bytes are inconsistent")

    if not isinstance(issuance.stdout, bytes) or not isinstance(issuance.stderr, bytes):
        raise ReproductionExecutionError("snapshot stdout/stderr evidence must be bytes")
    output_items = _validate_output_items(issuance.output_items)
    output_digests = tuple(sha256_digest(payload) for _path, payload in output_items)
    if len(output_digests) != len(set(output_digests)):
        raise ReproductionExecutionError("snapshot output digests are not unique")
    expected_log = canonical_reproduction_log(
        exit_code=receipt.exit_code,
        exit_status=receipt.exit_status,
        result=receipt.result,
        stdout=issuance.stdout,
        stderr=issuance.stderr,
        output_items=output_items,
    )
    output_manifest_digest = sha256_digest(
        canonical_reproduction_output_manifest(output_items)
    )
    if not isinstance(issuance.log_bytes, bytes) or not hmac.compare_digest(
        expected_log, issuance.log_bytes
    ):
        raise ReproductionExecutionError("snapshot canonical log bytes are inconsistent")

    expected_reproduction_fields = {
        "subject_digest": issuance.route_subject.digest,
        "acceptance_policy_digest": issuance.policy.digest,
        "level": issuance.entry.level,
        "result": "passed",
        "bundle_digest": verified.bundle_digest,
        "runner_digest": issuance.entry.runner_digest,
        "command_digest": command.command_digest,
        "log_digest": sha256_digest(issuance.log_bytes),
        "exit_code": 0,
        "environment_digest": sha256_digest(issuance.environment_bytes),
        "toolchain_digest": issuance.entry.toolchain_digest,
        "timestamp": receipt.timestamp,
    }
    for field, expected in expected_reproduction_fields.items():
        if getattr(reproduction, field) != expected:
            raise ReproductionExecutionError(
                f"ReproductionRecord.{field} differs from retained run evidence"
            )

    expected_receipt_fields = {
        "reproduction_record_digest": reproduction.digest,
        "route_subject_digest": issuance.route_subject.digest,
        "problem_manifest_digest": issuance.route_subject.problem_manifest_digest,
        "bundle_digest": verified.bundle_digest,
        "level": issuance.entry.level,
        "command_digest": command.command_digest,
        "executable_digest": command.executable_digest,
        "resolved_executable_path": issuance.resolved_executable_path,
        "runner_digest": issuance.entry.runner_digest,
        "runner_implementation_digest": issuance.entry.implementation_digest,
        "toolchain_digest": issuance.entry.toolchain_digest,
        "acceptance_policy_digest": issuance.policy.digest,
        "exit_code": 0,
        "exit_status": "succeeded",
        "result": "passed",
        "stdout_digest": sha256_digest(issuance.stdout),
        "stderr_digest": sha256_digest(issuance.stderr),
        "output_blob_digests": output_digests,
        "output_manifest_digest": output_manifest_digest,
        "log_digest": sha256_digest(issuance.log_bytes),
        "environment_digest": sha256_digest(issuance.environment_bytes),
        "executor_authority_digest": LocalExecutor.authority_digest(),
        "issuer_authority_digest": reproduction_runner_implementation_digest(),
        "executor_interface_version": LocalExecutor.interface_version,
        "isolation_backend": LocalExecutor.isolation_backend,
        "timestamp": reproduction.timestamp,
    }
    for field, expected in expected_receipt_fields.items():
        if getattr(receipt, field) != expected:
            raise ReproductionExecutionError(
                f"ReproductionExecutionRecord.{field} differs from retained run evidence"
            )
    return receipt


@dataclass(frozen=True, slots=True, init=False)
class ReproductionExecutionSnapshot:
    """Immutable, deep-verifying resolver of actual reproduction executions."""

    _issuances_by_record: Mapping[str, ReproductionIssuance]

    def __init__(
        self,
        *,
        _factory_token: object,
        issuances_by_record: Mapping[str, ReproductionIssuance],
    ) -> None:
        if _factory_token is not _SNAPSHOT_FACTORY_TOKEN:
            raise TypeError(
                "ReproductionExecutionSnapshot can only be created from verified issuances"
            )
        object.__setattr__(
            self,
            "_issuances_by_record",
            MappingProxyType(dict(issuances_by_record)),
        )

    @classmethod
    def from_issuances(
        cls, issuances: Iterable[ReproductionIssuance]
    ) -> "ReproductionExecutionSnapshot":
        """Build a snapshot, rejecting fabricated entries and duplicate receipts."""

        if isinstance(issuances, (str, bytes, Mapping)):
            raise TypeError("issuances must be an iterable of ReproductionIssuance")
        indexed: dict[str, ReproductionIssuance] = {}
        try:
            materialized = tuple(issuances)
        except TypeError as exc:
            raise TypeError("issuances must be iterable") from exc
        for issuance in materialized:
            receipt = _verify_issuance(issuance)
            key = receipt.reproduction_record_digest
            if key in indexed:
                raise ReproductionExecutionError(
                    "a reproduction record must have exactly one execution receipt"
                )
            indexed[key] = issuance
        return cls(
            _factory_token=_SNAPSHOT_FACTORY_TOKEN,
            issuances_by_record=indexed,
        )

    def receipts_for(
        self, reproduction_record_digest: str
    ) -> tuple[ReproductionExecutionRecord, ...]:
        """Return zero or one deeply reverified receipt for a record digest."""

        try:
            digest = validate_digest(reproduction_record_digest)
        except Exception as exc:
            raise ReproductionExecutionError(
                "invalid ReproductionRecord digest"
            ) from exc
        issuance = self._issuances_by_record.get(digest)
        if issuance is None:
            return ()
        return (_verify_issuance(issuance),)

    def lookup(self, reproduction_record_digest: str) -> ReproductionExecutionRecord:
        """Resolve exactly one receipt or fail closed."""

        receipts = self.receipts_for(reproduction_record_digest)
        if len(receipts) != 1:
            raise ReproductionExecutionError(
                "reproduction record does not resolve to exactly one execution receipt"
            )
        return receipts[0]

    def require_execution(
        self,
        record: ReproductionRecord,
        *,
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        bundle: bytes | VerifiedReproductionBundle,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
    ) -> ReproductionExecutionRecord:
        """Resolve and revalidate the unique receipt against closure context."""

        _require_exact_digest_model(record, ReproductionRecord)
        try:
            issuance = self._issuances_by_record[record.digest]
        except KeyError as exc:
            raise ReproductionExecutionError(
                "reproduction record has no execution receipt"
            ) from exc
        return _verify_issuance(
            issuance,
            expected_record=record,
            expected_route_subject=route_subject,
            expected_problem_manifest_digest=problem_manifest_digest,
            expected_bundle=bundle,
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
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
        output_directory: Path | str,
        environment: Mapping[str, str] | None = None,
        executor: LocalExecutor | None = None,
    ) -> "ReproductionExecutionSnapshot":
        """Rebuild durable authority by rerunning and matching stored records."""

        return replay_and_resolve(
            expected_record,
            expected_receipt,
            bundle=bundle,
            route_subject=route_subject,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=entry,
            output_directory=output_directory,
            environment=environment,
            executor=executor,
        )


def replay_and_resolve(
    expected_record: ReproductionRecord,
    expected_receipt: ReproductionExecutionRecord,
    *,
    bundle: bytes | VerifiedReproductionBundle,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
    output_directory: Path | str,
    environment: Mapping[str, str] | None = None,
    executor: LocalExecutor | None = None,
) -> ReproductionExecutionSnapshot:
    """Rerun a persisted reproduction and reconstruct one trusted receipt.

    Neither stored record is trusted as a success assertion.  A new exact
    LocalExecutor run is issued from immutable context, and every field and
    digest of both stored records must match before the snapshot is returned.
    """

    _require_exact_digest_model(expected_record, ReproductionRecord)
    _require_exact_digest_model(expected_receipt, ReproductionExecutionRecord)
    if expected_receipt.reproduction_record_digest != expected_record.digest:
        raise ReproductionExecutionError(
            "persisted receipt names a different ReproductionRecord"
        )
    issuance = run_and_issue_reproduction(
        bundle=bundle,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
        output_directory=output_directory,
        timestamp=expected_record.timestamp,
        environment=environment,
        executor=executor,
    )
    if issuance.reproduction_record != expected_record:
        raise ReproductionExecutionError(
            "fresh replay does not match the persisted ReproductionRecord"
        )
    if issuance.execution_record != expected_receipt:
        raise ReproductionExecutionError(
            "fresh replay does not match the persisted execution receipt"
        )
    snapshot = ReproductionExecutionSnapshot.from_issuances((issuance,))
    snapshot.require_execution(
        expected_record,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        bundle=bundle,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    return snapshot


__all__ = [
    "ReproductionExecutionError",
    "ReproductionExecutionSnapshot",
    "ReproductionIssuance",
    "canonical_reproduction_environment",
    "canonical_reproduction_log",
    "canonical_reproduction_output_manifest",
    "reproduction_runner_implementation_digest",
    "replay_and_resolve",
    "run_and_issue_reproduction",
]
