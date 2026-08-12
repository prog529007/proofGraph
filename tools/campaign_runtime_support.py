"""Domain-neutral helpers for locked, local ProofGraph campaign runners.

This module intentionally contains no problem definitions, artifact kinds, or
validator capability names.  It is a small orchestration boundary for package
lock parsing, exact executable resolution, authoritative validator workflows,
and leaf-route identity.  Domain runners remain responsible for mathematical
semantics, candidate parsing, telemetry contents, bundles, and durable traces.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
from types import MappingProxyType
from typing import Any

from proofgraph.bundle import BundleCommand
from proofgraph.canonical import (
    canonical_json_bytes,
    record_digest,
    sha256_digest,
    validate_digest,
)
from proofgraph.executor import LocalExecutor
from proofgraph.graph import ClaimGraph, DependencyClosure
from proofgraph.interfaces import ExecutionRequest
from proofgraph.manifest import LoadedProblemPackage, SemanticLockApproval
from proofgraph.models import (
    Artifact,
    CampaignActivationRecord,
    Claim,
    ClaimStatus,
    ClosureRouteSubject,
    EvidenceEdge,
    ReproducerEntry,
    ReproductionLevel,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorExecutionRecord,
    ValidatorInputBinding,
    ValidatorResultChannel,
    ValidatorStorageClass,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)
from proofgraph.runtime import RuntimeWorkspace, TelemetryContext, ValidatorStageRun


VALIDATOR_LOCK_TYPE = "proofgraph.validator-implementations.lock/1"
REPRODUCTION_LOCK_TYPE = "proofgraph.reproduction-commands.lock/1"

_TOOLCHAIN_RE = re.compile(
    r"\A[A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+\Z"
)
_UTC_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z\Z"
)


class CampaignRuntimeSupportError(ValueError):
    """A generic campaign input failed an exact runtime precondition."""


@dataclass(frozen=True, slots=True)
class LockedFileComponent:
    path: str
    role: str
    byte_length: int
    digest: str


@dataclass(frozen=True, slots=True)
class LockedValidatorPaths:
    implementation_closure_digest: str
    implementation_paths: tuple[str, ...]
    toolchain_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LockedValidatorWorkflows:
    command_specs: Mapping[str, ValidatorCommandSpec]
    workflows_by_capability: Mapping[str, ValidatorWorkflowSpec]
    components: tuple[LockedFileComponent, ...]
    paths_by_capability: Mapping[str, LockedValidatorPaths]


@dataclass(frozen=True, slots=True)
class LockedReproducerPaths:
    implementation_paths: tuple[str, ...]
    toolchain_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LockedReproductionCommands:
    commands: tuple[BundleCommand, ...]
    entries_by_level: Mapping[ReproductionLevel, ReproducerEntry]
    toolchain_digest: str
    paths_by_level: Mapping[ReproductionLevel, LockedReproducerPaths]


@dataclass(frozen=True, slots=True)
class ArtifactValidationEvidence:
    validation: ValidationRecord
    receipts: tuple[ValidatorExecutionRecord, ...]
    stage_runs: tuple[ValidatorStageRun, ...]


def _fail(message: str) -> CampaignRuntimeSupportError:
    return CampaignRuntimeSupportError(message)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def strict_json_object_bytes(payload: bytes, *, label: str) -> dict[str, Any]:
    """Decode one exact canonical UTF-8 JSON object."""

    if type(payload) is not bytes:
        raise _fail(f"{label} must be bytes")
    if type(label) is not str or not label or label.strip() != label:
        raise _fail("JSON label must be nonempty trimmed text")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, ValueError) as exc:
        raise _fail(f"{label} is not strict JSON: {exc}") from exc
    if type(value) is not dict:
        raise _fail(f"{label} must be a JSON object")
    try:
        canonical = canonical_json_bytes(value)
    except (TypeError, ValueError) as exc:
        raise _fail(f"{label} is not canonicalizable JSON: {exc}") from exc
    if canonical != payload:
        raise _fail(f"{label} is not exact canonical JSON")
    return value


def strict_json_object_file(path: Path | str, *, label: str) -> dict[str, Any]:
    selected = Path(path)
    try:
        if selected.is_symlink() or not selected.is_file():
            raise _fail(f"{label} must be a regular non-symlink file")
        payload = selected.read_bytes()
    except CampaignRuntimeSupportError:
        raise
    except OSError as exc:
        raise _fail(f"{label} could not be read: {exc}") from exc
    return strict_json_object_bytes(payload, label=label)


def _instant(value: str, *, label: str) -> datetime:
    if type(value) is not str or _UTC_TIMESTAMP_RE.fullmatch(value) is None:
        raise _fail(f"{label} must be a canonical UTC timestamp")
    try:
        return datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise _fail(f"{label} is not a valid UTC timestamp") from exc


def execution_timestamp(
    approval: SemanticLockApproval, floor_timestamp: str
) -> str:
    """Return a deterministic campaign timestamp that never predates approval."""

    if type(approval) is not SemanticLockApproval:
        raise _fail("approval must be an exact SemanticLockApproval")
    approval.require_valid_digest()
    approved = _instant(approval.approved_at, label="approval.approved_at")
    floor = _instant(floor_timestamp, label="floor_timestamp")
    return approval.approved_at if approved > floor else floor_timestamp


def _toolchain_identifier(path: Path) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            raise _fail("Lean toolchain declaration must be a regular non-symlink file")
        payload = path.read_bytes()
        text = payload.decode("utf-8", errors="strict")
    except CampaignRuntimeSupportError:
        raise
    except (OSError, UnicodeError) as exc:
        raise _fail(f"Lean toolchain declaration could not be read: {exc}") from exc
    if text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text or _TOOLCHAIN_RE.fullmatch(text) is None:
        raise _fail("Lean toolchain declaration is not one exact pinned identifier")
    return text


def resolve_pinned_lean(
    toolchain_file: Path | str, supplied: Path | str | None = None
) -> Path:
    """Resolve only the exact elan Lean binary named by ``toolchain_file``."""

    identifier = _toolchain_identifier(Path(toolchain_file))
    encoded = identifier.replace("/", "--").replace(":", "---")
    configured = os.environ.get("ELAN_HOME")
    elan_home = (
        Path(configured).expanduser()
        if configured is not None
        else Path.home() / ".elan"
    )
    pinned = elan_home / "toolchains" / encoded / "bin" / "lean"
    try:
        pinned_resolved = pinned.resolve(strict=True)
        selected_resolved = (
            pinned_resolved
            if supplied is None
            else Path(supplied).resolve(strict=True)
        )
    except OSError as exc:
        raise _fail("the pinned Lean executable is unavailable") from exc
    if selected_resolved != pinned_resolved:
        raise _fail("supplied Lean executable is not the exact pinned elan binary")
    if not selected_resolved.is_file() or not os.access(selected_resolved, os.X_OK):
        raise _fail("the pinned Lean executable is not executable")
    return selected_resolved


def make_execution_request(
    root: Path | str,
    command: tuple[str, ...],
    *,
    process_limit: int = 1,
    memory_bytes: int = 8_589_934_592,
    timeout_seconds: float = 30,
    environment: Mapping[str, str] | None = None,
) -> ExecutionRequest:
    """Create one narrow, network-disabled direct execution request."""

    if (
        type(command) is not tuple
        or not command
        or any(type(part) is not str or not part or "\x00" in part for part in command)
    ):
        raise _fail("command must be a nonempty tuple of safe strings")
    if type(process_limit) is not int or process_limit != 1:
        raise _fail("authoritative local executions require process_limit=1")
    if type(memory_bytes) is not int or memory_bytes <= 0:
        raise _fail("memory_bytes must be a positive integer")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(float(timeout_seconds))
        or timeout_seconds <= 0
    ):
        raise _fail("timeout_seconds must be finite and positive")
    if environment is not None and not isinstance(environment, Mapping):
        raise _fail("environment must be a mapping")
    supplied_environment = {} if environment is None else dict(environment)
    if any(
        type(key) is not str
        or not key
        or type(value) is not str
        or "\x00" in key
        or "\x00" in value
        for key, value in supplied_environment.items()
    ):
        raise _fail("environment must map safe nonempty strings to strings")

    selected_root = Path(root)
    try:
        selected_root.mkdir(parents=True, exist_ok=True)
        if selected_root.is_symlink() or not selected_root.is_dir():
            raise _fail("execution root must be a real directory")
        work = selected_root / "work"
        output = selected_root / "output"
        work.mkdir()
        output.mkdir()
    except CampaignRuntimeSupportError:
        raise
    except OSError as exc:
        raise _fail(f"execution layout could not be created: {exc}") from exc

    identity = sha256_digest(canonical_json_bytes(command))
    return ExecutionRequest(
        attempt_id=f"direct-{identity[7:23]}",
        node_spec_digest=identity,
        command=command,
        input_paths=(),
        output_directory=output,
        working_directory=work,
        environment=supplied_environment,
        timeout_seconds=float(timeout_seconds),
        memory_bytes=memory_bytes,
        process_limit=process_limit,
        network_policy="disabled",
    )


def _safe_relative_path(value: Any, *, label: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise _fail(f"{label} must be a canonical relative POSIX path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise _fail(f"{label} must be a canonical relative POSIX path")
    return value


def _path_tuple(value: Any, *, label: str) -> tuple[str, ...]:
    if type(value) is not list or not value:
        raise _fail(f"{label} must be a nonempty array")
    result = tuple(
        _safe_relative_path(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if len(result) != len(set(result)):
        raise _fail(f"{label} contains duplicate paths")
    return result


def _repository_root(value: Path | str) -> Path:
    root = Path(value)
    try:
        if root.is_symlink() or not root.is_dir():
            raise _fail("repository_root must be a real directory")
        return root.resolve(strict=True)
    except CampaignRuntimeSupportError:
        raise
    except OSError as exc:
        raise _fail(f"repository_root could not be resolved: {exc}") from exc


def _repository_file(root: Path, relative: str, *, label: str) -> bytes:
    """Read one repository file while rejecting every symlink boundary."""

    canonical = _safe_relative_path(relative, label=label)
    cursor = root
    try:
        for part in PurePosixPath(canonical).parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise _fail(f"{label} traverses a symlink: {canonical}")
        resolved = cursor.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file():
            raise _fail(f"{label} is not a regular file: {canonical}")
        return resolved.read_bytes()
    except CampaignRuntimeSupportError:
        raise
    except (OSError, ValueError) as exc:
        raise _fail(f"{label} could not be resolved: {canonical}") from exc


def _package_lock_file(
    package_root: Path | str,
    repository_root: Path,
    filename: str,
    *,
    label: str,
) -> dict[str, Any]:
    selected = Path(package_root)
    try:
        selected_absolute = selected.absolute()
        relative = selected_absolute.relative_to(repository_root).as_posix()
    except ValueError as exc:
        raise _fail(f"{label} package root lies outside repository_root") from exc
    return strict_json_object_bytes(
        _repository_file(
            repository_root,
            f"{relative}/{filename}",
            label=label,
        ),
        label=label,
    )


def _file_set_digest_from_payloads(
    paths: Sequence[str],
    payloads_by_path: Mapping[str, bytes],
    *,
    label: str,
    framed_singleton: bool,
) -> str:
    """Reproduce the package lock's independently framed file-set identity."""

    selected = tuple(paths)
    if not selected or len(selected) != len(set(selected)):
        raise _fail(f"{label} must name a nonempty unique file set")
    try:
        # Legacy package-lock/1 used a raw content digest for singleton file
        # sets.  Version 2 always frames the path as well as the bytes so a
        # multi-file transcript cannot be stored in one surrogate file and
        # retain the same approval-bound identity.
        if len(selected) == 1 and not framed_singleton:
            return sha256_digest(payloads_by_path[selected[0]])
        transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
        for path in sorted(selected):
            encoded = path.encode("utf-8")
            payload = payloads_by_path[path]
            transcript.extend(len(encoded).to_bytes(8, "big"))
            transcript.extend(encoded)
            transcript.extend(len(payload).to_bytes(8, "big"))
            transcript.extend(payload)
    except KeyError as exc:
        raise _fail(f"{label} references an unresolved repository path") from exc
    return sha256_digest(bytes(transcript))


def _descriptor_digest(kind: str, fields: Mapping[str, Any]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {"descriptor_type": kind, "descriptor_version": 1, **fields}
        )
    )


def _resolved_executable_digest(
    alias: str, toolchain_payloads: Mapping[str, bytes]
) -> str:
    if alias == "lean":
        identifiers: set[str] = set()
        for payload in toolchain_payloads.values():
            try:
                text = payload.decode("utf-8", errors="strict")
            except UnicodeError:
                continue
            # Older frozen packages retain a transport blank line.  The full
            # bytes remain closure-bound; trimming is only for resolving the
            # already-pinned executable identifier.
            text = text.strip()
            if _TOOLCHAIN_RE.fullmatch(text) is not None:
                identifiers.add(text)
        if len(identifiers) != 1:
            raise _fail("Lean command does not resolve to one declared toolchain")
        identifier = next(iter(identifiers))
        encoded = identifier.replace("/", "--").replace(":", "---")
        configured = os.environ.get("ELAN_HOME")
        elan_home = (
            Path(configured).expanduser()
            if configured is not None
            else Path.home() / ".elan"
        )
        candidate = elan_home / "toolchains" / encoded / "bin" / "lean"
    else:
        located = shutil.which(alias)
        if located is None:
            raise _fail(f"locked executable is unavailable: {alias}")
        candidate = Path(located)
    try:
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise _fail(f"locked executable is not executable: {alias}")
        return sha256_digest(resolved.read_bytes())
    except CampaignRuntimeSupportError:
        raise
    except OSError as exc:
        raise _fail(f"locked executable could not be resolved: {alias}") from exc


def _component_payloads_by_path(
    components: Sequence[LockedFileComponent], repository_root: Path
) -> Mapping[str, bytes]:
    payloads: dict[str, bytes] = {}
    for component in components:
        payload = _repository_file(
            repository_root,
            component.path,
            label="locked component path",
        )
        if (
            len(payload) != component.byte_length
            or sha256_digest(payload) != component.digest
        ):
            raise _fail(f"locked component bytes drifted: {component.path}")
        payloads[component.path] = payload
    return MappingProxyType(payloads)


def _require_lock_header(
    value: Mapping[str, Any],
    *,
    loaded: LoadedProblemPackage,
    expected_interface_version: str,
    expected_type: str,
    expected_keys: set[str],
    label: str,
) -> None:
    if set(value) != expected_keys:
        raise _fail(f"{label} has an inexact schema")
    if (
        value.get("schema_version") != 1
        or type(value.get("schema_version")) is not int
        or value.get("interface_version") != expected_interface_version
        or value.get("type") != expected_type
        or value.get("package_id") != loaded.manifest.id
        or value.get("digest") != record_digest(value)
    ):
        raise _fail(f"{label} identity or package binding is invalid")


def _parse_components(value: Any) -> tuple[LockedFileComponent, ...]:
    if type(value) is not list or not value:
        raise _fail("validator lock components must be a nonempty array")
    result: list[LockedFileComponent] = []
    seen_paths: set[str] = set()
    for index, raw in enumerate(value):
        if type(raw) is not dict or set(raw) != {
            "byte_length",
            "digest",
            "path",
            "role",
        }:
            raise _fail(f"validator lock component {index} has an inexact schema")
        path = _safe_relative_path(raw["path"], label=f"components[{index}].path")
        role = raw["role"]
        size = raw["byte_length"]
        digest = raw["digest"]
        if type(role) is not str or not role or role.strip() != role:
            raise _fail(f"components[{index}].role must be nonempty trimmed text")
        if type(size) is not int or size < 0:
            raise _fail(f"components[{index}].byte_length must be nonnegative")
        try:
            validate_digest(digest)
        except (TypeError, ValueError) as exc:
            raise _fail(f"components[{index}].digest is invalid") from exc
        if path in seen_paths:
            raise _fail("validator lock component paths must be unique")
        seen_paths.add(path)
        result.append(
            LockedFileComponent(
                path=path,
                role=role,
                byte_length=size,
                digest=digest,
            )
        )
    expected_order = sorted(result, key=lambda item: (item.role, item.path))
    if result != expected_order:
        raise _fail("validator lock components are not canonically ordered")
    return tuple(result)


def _locked_validator_entries(
    value: Any,
    *,
    require_closure_digest: bool,
) -> tuple[tuple[dict[str, Any], str, LockedValidatorPaths], ...]:
    if type(value) is not list or not value:
        raise _fail("validator lock entries must be a nonempty array")
    result: list[tuple[dict[str, Any], str, LockedValidatorPaths]] = []
    capabilities: set[str] = set()
    base_keys = {
        "capability",
        "implementation_digest",
        "supported_trust_classification",
        "toolchain_digest",
        "validator_digest",
    }
    extension_keys = {"implementation_paths", "toolchain_paths"}
    if require_closure_digest:
        extension_keys.add("implementation_closure_digest")
    for index, raw in enumerate(value):
        if type(raw) is not dict or set(raw) != base_keys | extension_keys:
            raise _fail(f"validator lock entry {index} has an inexact schema")
        capability = raw["capability"]
        if type(capability) is not str or not capability or capability in capabilities:
            raise _fail("validator lock capabilities must be nonempty and unique")
        capabilities.add(capability)
        closure_digest = raw.get("implementation_closure_digest", "")
        if require_closure_digest:
            try:
                validate_digest(closure_digest)
            except (TypeError, ValueError) as exc:
                raise _fail(
                    f"validator_entries[{index}].implementation_closure_digest is invalid"
                ) from exc
        paths = LockedValidatorPaths(
            implementation_closure_digest=closure_digest,
            implementation_paths=_path_tuple(
                raw["implementation_paths"],
                label=f"validator_entries[{index}].implementation_paths",
            ),
            toolchain_paths=_path_tuple(
                raw["toolchain_paths"],
                label=f"validator_entries[{index}].toolchain_paths",
            ),
        )
        stripped = {key: raw[key] for key in base_keys}
        result.append((stripped, capability, paths))
    return tuple(result)


def parse_validator_workflow_lock(
    package_root: Path | str,
    loaded: LoadedProblemPackage,
    *,
    repository_root: Path | str,
    required_capabilities: Sequence[str],
    expected_interface_version: str,
) -> LockedValidatorWorkflows:
    """Parse and independently rederive an exact validator workflow lock."""

    if type(loaded) is not LoadedProblemPackage:
        raise _fail("loaded must be an exact LoadedProblemPackage")
    capabilities = tuple(required_capabilities)
    if (
        not capabilities
        or len(capabilities) != len(set(capabilities))
        or any(type(item) is not str or not item for item in capabilities)
    ):
        raise _fail("required_capabilities must be nonempty and unique")
    resolved_root = _repository_root(repository_root)
    value = _package_lock_file(
        package_root,
        resolved_root,
        "validator_implementations.lock.json",
        label="validator implementation lock",
    )
    _require_lock_header(
        value,
        loaded=loaded,
        expected_interface_version=expected_interface_version,
        expected_type=VALIDATOR_LOCK_TYPE,
        expected_keys={
            "command_specs",
            "components",
            "digest",
            "interface_version",
            "package_id",
            "schema_version",
            "type",
            "validator_entries",
            "workflow_specs",
        },
        label="validator implementation lock",
    )

    try:
        command_specs = tuple(
            ValidatorCommandSpec.from_dict(item) for item in value["command_specs"]
        )
        workflows = tuple(
            ValidatorWorkflowSpec.from_dict(item) for item in value["workflow_specs"]
        )
        for item in (*command_specs, *workflows):
            item.require_valid_digest()
    except Exception as exc:
        raise _fail(
            f"validator workflow lock contains an invalid typed record: {exc}"
        ) from exc
    commands_by_digest = {item.digest: item for item in command_specs}
    workflows_by_digest = {item.digest: item for item in workflows}
    if (
        not command_specs
        or not workflows
        or len(commands_by_digest) != len(command_specs)
        or len(workflows_by_digest) != len(workflows)
    ):
        raise _fail("validator workflow lock repeats or omits commands/workflows")

    lock_v2 = expected_interface_version == "proofgraph.package-lock/2"
    locked_entries = _locked_validator_entries(
        value["validator_entries"], require_closure_digest=lock_v2
    )
    stripped = tuple(item[0] for item in locked_entries)
    live = tuple(item.to_dict() for item in loaded.validator_registry.validator_entries)
    if stripped != live:
        raise _fail("validator lock entries differ from the loaded registry")
    paths_by_capability = {item[1]: item[2] for item in locked_entries}
    if len(paths_by_capability) != len(locked_entries):
        raise _fail("validator lock path capabilities are not unique")
    components = _parse_components(value["components"])
    component_paths = {item.path for item in components}
    referenced_paths = {
        path
        for paths in paths_by_capability.values()
        for path in (*paths.implementation_paths, *paths.toolchain_paths)
    }
    # Components bind the wider campaign/reproduction closure as well as the
    # validator-entry closures. Extras are valid, but every validator path must
    # be present in the inventory.
    if not referenced_paths <= component_paths:
        raise _fail("validator entry paths are missing from the component inventory")
    payloads_by_path = _component_payloads_by_path(components, resolved_root)

    live_by_capability = {
        item.capability: item for item in loaded.validator_registry.validator_entries
    }
    if len(live_by_capability) != len(loaded.validator_registry.validator_entries):
        raise _fail("loaded registry validator capabilities are not unique")
    selected: dict[str, ValidatorWorkflowSpec] = {}
    referenced_commands: set[str] = set()
    referenced_workflows: set[str] = set()
    for _stripped, capability, paths in locked_entries:
        entry = live_by_capability[capability]
        implementation_payloads = {
            path: payloads_by_path[path] for path in paths.implementation_paths
        }
        toolchain_payloads = {
            path: payloads_by_path[path] for path in paths.toolchain_paths
        }
        closure_digest = _file_set_digest_from_payloads(
            paths.implementation_paths,
            implementation_payloads,
            label=f"validator implementation closure:{capability}",
            framed_singleton=lock_v2,
        )
        toolchain_digest = _file_set_digest_from_payloads(
            paths.toolchain_paths,
            toolchain_payloads,
            label=f"validator toolchain closure:{capability}",
            framed_singleton=lock_v2,
        )
        if lock_v2 and paths.implementation_closure_digest != closure_digest:
            raise _fail(f"validator implementation closure drifted: {capability}")
        if entry.toolchain_digest != toolchain_digest:
            raise _fail(f"validator toolchain closure drifted: {capability}")

        workflow = workflows_by_digest.get(entry.implementation_digest)
        if workflow is None:
            if entry.implementation_digest != closure_digest:
                raise _fail(f"direct validator implementation drifted: {capability}")
            expected_validator_digest = _descriptor_digest(
                "proofgraph.validator/1",
                {
                    "capability": capability,
                    "implementation_digest": closure_digest,
                    "supported_trust_classification": (
                        entry.supported_trust_classification.value
                    ),
                    "toolchain_digest": toolchain_digest,
                },
            )
            if entry.validator_digest != expected_validator_digest:
                raise _fail(f"direct validator descriptor drifted: {capability}")
            continue

        expected_validator_digest = _descriptor_digest(
            "proofgraph.validator/3" if lock_v2 else "proofgraph.validator/2",
            {
                "capability": capability,
                **(
                    {"implementation_closure_digest": closure_digest}
                    if lock_v2
                    else {}
                ),
                "supported_trust_classification": (
                    entry.supported_trust_classification.value
                ),
                "toolchain_digest": toolchain_digest,
            },
        )
        if entry.validator_digest != expected_validator_digest or (
            workflow.validator_digest != entry.validator_digest
            or workflow.toolchain_digest != entry.toolchain_digest
        ):
            raise _fail(f"workflow validator descriptor drifted: {capability}")
        if workflow.digest in referenced_workflows:
            raise _fail("one validator workflow is assigned to multiple capabilities")
        referenced_workflows.add(workflow.digest)

        implementation_digests = {
            sha256_digest(payload) for payload in implementation_payloads.values()
        }
        toolchain_digests = {
            toolchain_digest,
            *(sha256_digest(payload) for payload in toolchain_payloads.values()),
        }
        prior_stages: set[str] = set()
        for digest in workflow.command_spec_digests:
            command = commands_by_digest.get(digest)
            if command is None:
                raise _fail(f"workflow {capability} references an unknown command")
            if command.stage in prior_stages:
                raise _fail(f"workflow {capability} repeats a stage name")
            if any(
                binding.stage not in prior_stages
                for binding in command.required_upstream_bindings.values()
            ):
                raise _fail(
                    f"workflow {capability} has an unresolved upstream stage"
                )
            if command.stage_implementation_digest not in implementation_digests:
                raise _fail(
                    f"workflow {capability} stage implementation is outside its closure"
                )
            if any(
                digest not in implementation_digests
                for digest in command.fixed_input_digests.values()
            ):
                raise _fail(
                    f"workflow {capability} fixed input is outside its closure"
                )
            if command.stage_toolchain_digest not in toolchain_digests:
                raise _fail(
                    f"workflow {capability} stage toolchain is outside its closure"
                )
            if command.executable_digest != _resolved_executable_digest(
                command.executable_alias, toolchain_payloads
            ):
                raise _fail(
                    f"workflow {capability} executable identity drifted"
                )
            prior_stages.add(command.stage)
            referenced_commands.add(command.digest)
        if capability in capabilities:
            selected[capability] = workflow

    for capability in capabilities:
        if capability not in live_by_capability:
            raise _fail(f"required capability has no registry entry: {capability}")
        if capability not in selected:
            raise _fail(f"required capability is not an executable workflow: {capability}")
    if set(selected) != set(capabilities):
        raise _fail("validator lock workflow capabilities are not exact")
    if referenced_workflows != set(workflows_by_digest):
        raise _fail("validator lock contains an orphan workflow")
    if referenced_commands != set(commands_by_digest):
        raise _fail("validator lock contains an orphan command stage")
    return LockedValidatorWorkflows(
        command_specs=MappingProxyType(commands_by_digest),
        workflows_by_capability=MappingProxyType(selected),
        components=components,
        paths_by_capability=MappingProxyType(paths_by_capability),
    )


def _locked_reproducer_entries(
    value: Any,
) -> tuple[tuple[dict[str, Any], ReproductionLevel, LockedReproducerPaths], ...]:
    if type(value) is not list or not value:
        raise _fail("reproducer lock entries must be a nonempty array")
    result: list[
        tuple[dict[str, Any], ReproductionLevel, LockedReproducerPaths]
    ] = []
    levels: set[ReproductionLevel] = set()
    base_keys = {
        "allowed_command_digests",
        "implementation_digest",
        "level",
        "runner_digest",
        "toolchain_digest",
    }
    for index, raw in enumerate(value):
        if type(raw) is not dict or set(raw) != {
            *base_keys,
            "implementation_paths",
            "toolchain_paths",
        }:
            raise _fail(f"reproducer lock entry {index} has an inexact schema")
        try:
            level = ReproductionLevel(raw["level"])
        except (TypeError, ValueError) as exc:
            raise _fail(f"reproducer lock entry {index} has an invalid level") from exc
        if level in levels:
            raise _fail("reproducer lock levels must be unique")
        levels.add(level)
        paths = LockedReproducerPaths(
            implementation_paths=_path_tuple(
                raw["implementation_paths"],
                label=f"reproducer_entries[{index}].implementation_paths",
            ),
            toolchain_paths=_path_tuple(
                raw["toolchain_paths"],
                label=f"reproducer_entries[{index}].toolchain_paths",
            ),
        )
        result.append(({key: raw[key] for key in base_keys}, level, paths))
    return tuple(result)


def parse_reproduction_lock(
    package_root: Path | str,
    loaded: LoadedProblemPackage,
    *,
    repository_root: Path | str,
    expected_interface_version: str,
) -> LockedReproductionCommands:
    """Parse and independently rederive result/build reproduction identities."""

    if type(loaded) is not LoadedProblemPackage:
        raise _fail("loaded must be an exact LoadedProblemPackage")
    resolved_root = _repository_root(repository_root)
    value = _package_lock_file(
        package_root,
        resolved_root,
        "reproduction_commands.lock.json",
        label="reproduction command lock",
    )
    _require_lock_header(
        value,
        loaded=loaded,
        expected_interface_version=expected_interface_version,
        expected_type=REPRODUCTION_LOCK_TYPE,
        expected_keys={
            "commands",
            "digest",
            "interface_version",
            "package_id",
            "reproducer_entries",
            "schema_version",
            "type",
        },
        label="reproduction command lock",
    )
    lock_v2 = expected_interface_version == "proofgraph.package-lock/2"
    try:
        commands = tuple(BundleCommand.from_dict(item) for item in value["commands"])
        for command in commands:
            command.require_valid_digest()
    except Exception as exc:
        raise _fail(f"reproduction lock contains an invalid command: {exc}") from exc
    required_levels = (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    )
    if (
        tuple(command.level for command in commands) != required_levels
        or len({command.command_digest for command in commands}) != len(commands)
        or any(command.process_limit != 1 for command in commands)
    ):
        raise _fail(
            "reproduction lock must contain exact single-process result/build commands"
        )

    locked_entries = _locked_reproducer_entries(value["reproducer_entries"])
    stripped = tuple(item[0] for item in locked_entries)
    live = tuple(
        item.to_dict() for item in loaded.validator_registry.reproducer_entries
    )
    if stripped != live:
        raise _fail("reproducer lock entries differ from the loaded registry")
    entries_by_level = {
        entry.level: entry for entry in loaded.validator_registry.reproducer_entries
    }
    if set(entries_by_level) != set(required_levels):
        raise _fail("registry does not pin exact result/build reproducers")
    paths_by_level = {item[1]: item[2] for item in locked_entries}
    if set(paths_by_level) != set(required_levels):
        raise _fail("reproduction lock path closures are incomplete")
    toolchains = {entry.toolchain_digest for entry in entries_by_level.values()}
    if len(toolchains) != 1:
        raise _fail("result/build reproducers do not share one toolchain digest")
    for command in commands:
        entry = entries_by_level[command.level]
        if entry.allowed_command_digests != (command.command_digest,):
            raise _fail("reproducer does not allow exactly its locked command")
        paths = paths_by_level[command.level]
        implementation_payloads = {
            path: _repository_file(
                resolved_root,
                path,
                label=f"{command.level.value} reproducer implementation path",
            )
            for path in paths.implementation_paths
        }
        toolchain_payloads = {
            path: _repository_file(
                resolved_root,
                path,
                label=f"{command.level.value} reproducer toolchain path",
            )
            for path in paths.toolchain_paths
        }
        implementation_digest = _file_set_digest_from_payloads(
            paths.implementation_paths,
            implementation_payloads,
            label=f"reproducer implementation:{command.level.value}",
            framed_singleton=lock_v2,
        )
        toolchain_digest = _file_set_digest_from_payloads(
            paths.toolchain_paths,
            toolchain_payloads,
            label=f"reproducer toolchain:{command.level.value}",
            framed_singleton=lock_v2,
        )
        if entry.implementation_digest != implementation_digest:
            raise _fail(
                f"{command.level.value} reproducer implementation drifted"
            )
        if entry.toolchain_digest != toolchain_digest:
            raise _fail(f"{command.level.value} reproducer toolchain drifted")
        expected_runner_digest = _descriptor_digest(
            "proofgraph.reproducer/1",
            {
                "implementation_digest": implementation_digest,
                "level": command.level.value,
                "toolchain_digest": toolchain_digest,
            },
        )
        if entry.runner_digest != expected_runner_digest:
            raise _fail(f"{command.level.value} reproducer descriptor drifted")
        if command.executable_digest != _resolved_executable_digest(
            command.argv[0], toolchain_payloads
        ):
            raise _fail(f"{command.level.value} reproducer executable drifted")
    return LockedReproductionCommands(
        commands=commands,
        entries_by_level=MappingProxyType(entries_by_level),
        toolchain_digest=next(iter(toolchains)),
        paths_by_level=MappingProxyType(paths_by_level),
    )


def resolve_locked_component_payloads(
    components: Sequence[LockedFileComponent], repository_root: Path | str
) -> Mapping[str, bytes]:
    """Re-read every locked component without following repository symlinks."""

    items = tuple(components)
    if not items or any(type(item) is not LockedFileComponent for item in items):
        raise _fail("components must be a nonempty LockedFileComponent sequence")
    root = Path(repository_root)
    try:
        if root.is_symlink() or not root.is_dir():
            raise _fail("repository_root must be a real directory")
        resolved_root = root.resolve(strict=True)
    except CampaignRuntimeSupportError:
        raise
    except OSError as exc:
        raise _fail(f"repository_root could not be resolved: {exc}") from exc
    payloads: dict[str, bytes] = {}
    seen_paths: set[str] = set()
    for item in items:
        relative = _safe_relative_path(item.path, label="component.path")
        if relative in seen_paths:
            raise _fail("locked component paths must be unique")
        seen_paths.add(relative)
        if (
            type(item.role) is not str
            or not item.role
            or item.role.strip() != item.role
        ):
            raise _fail("locked component role must be nonempty trimmed text")
        if type(item.byte_length) is not int or item.byte_length < 0:
            raise _fail("locked component byte_length must be nonnegative")
        try:
            validate_digest(item.digest)
        except (TypeError, ValueError) as exc:
            raise _fail("locked component digest is invalid") from exc
        cursor = resolved_root
        try:
            for part in PurePosixPath(relative).parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise _fail(
                        f"locked component path traverses a symlink: {relative}"
                    )
            resolved = cursor.resolve(strict=True)
            resolved.relative_to(resolved_root)
            if not resolved.is_file():
                raise _fail(f"locked component is not a regular file: {relative}")
            payload = resolved.read_bytes()
        except CampaignRuntimeSupportError:
            raise
        except (OSError, ValueError) as exc:
            raise _fail(f"locked component could not be resolved: {relative}") from exc
        if len(payload) != item.byte_length or sha256_digest(payload) != item.digest:
            raise _fail(f"locked component bytes drifted: {relative}")
        prior = payloads.get(item.digest)
        if prior is not None and prior != payload:
            raise _fail("locked component digest collision")
        payloads[item.digest] = payload
    return MappingProxyType(payloads)


def upstream_channel_digest(
    run: ValidatorStageRun,
    spec: ValidatorCommandSpec,
    channel: ValidatorUpstreamChannel,
) -> str:
    """Resolve an upstream stage channel to its quarantined blob digest."""

    if type(run) is not ValidatorStageRun:
        raise _fail("run must be an exact ValidatorStageRun")
    if type(spec) is not ValidatorCommandSpec:
        raise _fail("spec must be an exact ValidatorCommandSpec")
    if type(channel) is not ValidatorUpstreamChannel:
        raise _fail("channel must be an exact ValidatorUpstreamChannel")
    if channel is ValidatorUpstreamChannel.STDOUT:
        return run.attempt_run.quarantined_stdout_digest
    if channel is ValidatorUpstreamChannel.STDERR:
        return run.attempt_run.quarantined_stderr_digest
    if spec.result_channel is ValidatorResultChannel.STDOUT:
        return run.attempt_run.quarantined_stdout_digest
    if spec.result_channel is ValidatorResultChannel.STDERR:
        return run.attempt_run.quarantined_stderr_digest
    outputs = run.attempt_run.quarantined_output_digests
    if len(outputs) != 1:
        raise _fail("upstream output result channel is not unique")
    return outputs[0]


def execute_artifact_validation(
    *,
    workspace: RuntimeWorkspace,
    activation: CampaignActivationRecord,
    artifact: Artifact,
    artifact_payload: bytes,
    capability: str,
    workflow: ValidatorWorkflowSpec,
    command_specs: Mapping[str, ValidatorCommandSpec],
    fixed_payloads: Mapping[str, bytes],
    dynamic_payloads: Mapping[str, bytes],
    executor: LocalExecutor,
    telemetry_factory: Callable[[ValidatorCommandSpec, int], TelemetryContext],
    attempt_id_prefix: str,
    scheduled_at: str,
) -> ArtifactValidationEvidence:
    """Execute one exact validator workflow and mint its core records."""

    if type(workspace) is not RuntimeWorkspace:
        raise _fail("workspace must be an exact RuntimeWorkspace")
    if type(executor) is not LocalExecutor:
        raise _fail("executor must be an exact LocalExecutor")
    if type(activation) is not CampaignActivationRecord:
        raise _fail("activation must be an exact CampaignActivationRecord")
    if type(artifact) is not Artifact or artifact.logical_scope is None:
        raise _fail("artifact must be an exact scoped Artifact")
    if (
        type(artifact_payload) is not bytes
        or sha256_digest(artifact_payload) != artifact.payload_digest
    ):
        raise _fail("artifact payload does not match its Artifact")
    if (
        type(capability) is not str
        or not capability
        or capability.strip() != capability
    ):
        raise _fail("capability must be nonempty trimmed text")
    if type(workflow) is not ValidatorWorkflowSpec:
        raise _fail("workflow must be an exact ValidatorWorkflowSpec")
    workflow.require_valid_digest()
    if (
        type(attempt_id_prefix) is not str
        or not attempt_id_prefix
        or attempt_id_prefix.strip() != attempt_id_prefix
        or "\x00" in attempt_id_prefix
    ):
        raise _fail("attempt_id_prefix must be nonempty safe text")
    _instant(scheduled_at, label="scheduled_at")
    if not callable(telemetry_factory):
        raise _fail("telemetry_factory must be callable")

    try:
        ordered_specs = tuple(
            command_specs[digest] for digest in workflow.command_spec_digests
        )
    except KeyError as exc:
        raise _fail("workflow references an unavailable command spec") from exc
    if any(type(spec) is not ValidatorCommandSpec for spec in ordered_specs):
        raise _fail("command_specs contains a non-ValidatorCommandSpec value")
    stages = tuple(spec.stage for spec in ordered_specs)
    if len(stages) != len(set(stages)):
        raise _fail("workflow repeats a stage name")

    automatic_roles = {"artifact_envelope", "artifact_payload"}
    expected_dynamic = {
        role
        for spec in ordered_specs
        for role in spec.dynamic_input_roles
        if role not in automatic_roles
    }
    if set(dynamic_payloads) != expected_dynamic or any(
        type(role) is not str or type(payload) is not bytes
        for role, payload in dynamic_payloads.items()
    ):
        raise _fail("dynamic payload roles do not exactly match the workflow")

    artifact_envelope = canonical_json_bytes(artifact.to_dict())
    envelope_digest = workspace.storage.put_bytes(artifact_envelope)
    if workspace.storage.put_bytes(artifact_payload) != artifact.payload_digest:
        raise _fail("artifact payload CAS binding changed")

    runs: list[ValidatorStageRun] = []
    run_by_stage: dict[str, ValidatorStageRun] = {}
    spec_by_stage: dict[str, ValidatorCommandSpec] = {}
    for index, spec in enumerate(ordered_specs):
        bindings: list[ValidatorInputBinding] = []
        for role in sorted(spec.input_layout):
            if role in spec.fixed_input_digests:
                blob_digest = spec.fixed_input_digests[role]
                payload = fixed_payloads.get(blob_digest)
                if type(payload) is not bytes or sha256_digest(payload) != blob_digest:
                    raise _fail(f"fixed validator input cannot be resolved: {role}")
                if workspace.storage.put_bytes(payload) != blob_digest:
                    raise _fail(f"fixed validator input CAS binding changed: {role}")
                storage = ValidatorStorageClass.ORDINARY
            elif role == "artifact_envelope" and role in spec.dynamic_input_roles:
                blob_digest = envelope_digest
                storage = ValidatorStorageClass.ORDINARY
            elif role == "artifact_payload" and role in spec.dynamic_input_roles:
                blob_digest = artifact.payload_digest
                storage = ValidatorStorageClass.ORDINARY
            elif role in spec.dynamic_input_roles:
                payload = dynamic_payloads[role]
                blob_digest = workspace.storage.put_bytes(payload)
                storage = ValidatorStorageClass.ORDINARY
            elif role in spec.required_upstream_bindings:
                required = spec.required_upstream_bindings[role]
                source_run = run_by_stage.get(required.stage)
                source_spec = spec_by_stage.get(required.stage)
                if source_run is None or source_spec is None:
                    raise _fail(
                        f"upstream validator stage is unavailable: {required.stage}"
                    )
                blob_digest = upstream_channel_digest(
                    source_run, source_spec, required.channel
                )
                storage = ValidatorStorageClass.QUARANTINE
            else:
                raise _fail(f"validator input role has no exact source: {role}")
            bindings.append(
                ValidatorInputBinding(
                    role=role,
                    relative_path=spec.input_layout[role],
                    blob_digest=blob_digest,
                    storage_class=storage,
                )
            )
        required_stages = {
            binding.stage for binding in spec.required_upstream_bindings.values()
        }
        upstream = tuple(
            run_by_stage[prior.stage]
            for prior in ordered_specs[:index]
            if prior.stage in required_stages
        )
        telemetry = telemetry_factory(spec, index)
        if type(telemetry) is not TelemetryContext:
            raise _fail("telemetry_factory must return an exact TelemetryContext")
        stage_run = workspace.run_validator_stage(
            attempt_id=f"{attempt_id_prefix}-{index:02d}-{spec.stage}",
            campaign_activation_digest=activation.digest,
            artifact_digest=artifact.artifact_digest,
            capability=capability,
            command_spec_digest=spec.digest,
            input_bindings=tuple(bindings),
            upstream_stage_runs=upstream,
            executor=executor,
            telemetry=telemetry,
            scheduled_at=scheduled_at,
        )
        runs.append(stage_run)
        run_by_stage[spec.stage] = stage_run
        spec_by_stage[spec.stage] = spec
    validation, receipts = workspace.execute_validation(
        stage_runs=tuple(runs),
        logical_scope=artifact.logical_scope,
        timestamp=scheduled_at,
    )
    if type(validation) is not ValidationRecord or (
        type(receipts) is not tuple
        or any(type(item) is not ValidatorExecutionRecord for item in receipts)
    ):
        raise _fail("workspace returned invalid authoritative validation evidence")
    return ArtifactValidationEvidence(
        validation=validation,
        receipts=receipts,
        stage_runs=tuple(runs),
    )


def recompute_leaf_route_subject(
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    derived_status: ClaimStatus,
    loaded: LoadedProblemPackage,
) -> ClosureRouteSubject:
    """Recompute an exact proof/refutation leaf route and its replay subject."""

    if type(claim) is not Claim or type(edge) is not EvidenceEdge:
        raise _fail("claim and edge must be exact core records")
    if type(dependency) is not DependencyClosure:
        raise _fail("dependency must be an exact DependencyClosure")
    if type(loaded) is not LoadedProblemPackage:
        raise _fail("loaded must be an exact LoadedProblemPackage")
    if derived_status not in {ClaimStatus.PROVED, ClaimStatus.DISPROVED}:
        raise _fail("leaf route status must be proved or disproved")
    if edge.kind not in {"verified_by", "refutes"} or edge.child_claim_digests:
        raise _fail("route must use a verified_by/refutes leaf edge")
    graph = ClaimGraph((claim,), (edge,))
    observed = graph.dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    if observed != dependency:
        raise _fail("leaf route dependency closure differs from the selected edge")
    structural = graph.structural_closure(
        claim_digest=claim.claim_digest,
        supporting_edge_digest=edge.edge_digest,
        requested_status=derived_status,
        child_statuses={},
        evidence_valid=True,
        assembly_valid=True,
        coverage_valid=True,
    )
    if not structural.eligible or structural.status is not derived_status:
        detail = "; ".join(structural.reasons) or "route status mismatch"
        raise _fail(f"leaf route polarity is not structurally derivable: {detail}")
    closure_entries = tuple(
        entry
        for entry in loaded.validator_registry.validator_entries
        if entry.capability == "core.closure.validate"
    )
    if len(closure_entries) != 1:
        raise _fail("registry must pin exactly one core closure validator")
    return ClosureRouteSubject(
        problem_manifest_digest=sha256_digest(
            canonical_json_bytes(loaded.manifest.to_dict())
        ),
        claim_digest=claim.claim_digest,
        logical_scope=claim.logical_scope,
        derived_status=derived_status,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        closure_validator_digest=closure_entries[0].validator_digest,
    ).with_digest()


__all__ = [
    "ArtifactValidationEvidence",
    "CampaignRuntimeSupportError",
    "LockedFileComponent",
    "LockedReproductionCommands",
    "LockedReproducerPaths",
    "LockedValidatorPaths",
    "LockedValidatorWorkflows",
    "REPRODUCTION_LOCK_TYPE",
    "VALIDATOR_LOCK_TYPE",
    "execute_artifact_validation",
    "execution_timestamp",
    "make_execution_request",
    "parse_reproduction_lock",
    "parse_validator_workflow_lock",
    "recompute_leaf_route_subject",
    "resolve_locked_component_payloads",
    "resolve_pinned_lean",
    "strict_json_object_bytes",
    "strict_json_object_file",
    "upstream_channel_digest",
]
