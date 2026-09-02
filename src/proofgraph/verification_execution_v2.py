"""Factory-sealed validation and audit execution evidence for verifier V2.

This module is additive.  It consumes only identity-sealed raw executions from
``ProductionVerifierRuntimeV2`` and issues the existing semantic
``ValidationRecord`` / ``AuditRecord`` together with distinct generation-three
execution records.  A digest-valid semantic record is never sufficient: the
V2 snapshots retain and deeply recheck the raw bytes that produced it.

Nothing here changes claim status or is accepted by the historical V1 closure.
Only a separately reviewed V2 closure may decide that these records are
authoritative.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import math
from pathlib import Path, PurePosixPath
import re
import threading
from types import MappingProxyType
from typing import Any, ClassVar
import weakref

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError, PolicyError
from .graph import DependencyClosure
from .models import (
    AcceptancePolicy,
    Artifact,
    AuditRecord,
    AuditStatus,
    ScopeRef,
    StrictModel,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorRegistry,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)
from .policy import require_lean_artifact_verifier_output
from .verification_authority import (
    ActiveVerifierV2,
    require_resolver_issued_active_verifier,
)
from .verification_runtime_v2 import (
    CapturedVerifierFileV2,
    RawVerifierExecutionV2,
    require_runtime_issued_raw_execution,
)


VERIFICATION_EXECUTION_GENERATION_V2 = "proofgraph.verification-execution/3"
VALIDATOR_EXECUTION_RECORD_V2 = "proofgraph.validator-execution/3"
AUDIT_EXECUTION_RECORD_V2 = "proofgraph.audit-execution/3"
VALIDATOR_RESULT_RECORD_V2 = "proofgraph.validator-result/3"
AUDIT_RESULT_RECORD_V2 = "proofgraph.audit-result/3"
VERIFICATION_EXECUTION_V2_ISSUER_PROFILE = (
    "proofgraph.verification-execution-issuer/3"
)

_ISSUER_SOURCE_NAMES = (
    "canonical.py",
    "errors.py",
    "graph.py",
    "models.py",
    "policy.py",
    "verification_authority.py",
    "verification_authority_state_v2.py",
    "verification_deployment_review_v2.py",
    "verification_native_darwin_deployment_v2.py",
    "verification_reproducer_binding_v2.py",
    "verification_execution_v2.py",
    "verification_runtime_v2.py",
)

_STAGE_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,63}\Z")
_CAPABILITY_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,255}\Z")
_RUN_NONCE_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_BLOCKING_FINDINGS = frozenset({"critical", "error", "fatal"})
_VALIDATION_ISSUANCE_TOKEN = object()
_AUDIT_ISSUANCE_TOKEN = object()
_VALIDATION_SNAPSHOT_TOKEN = object()
_AUDIT_SNAPSHOT_TOKEN = object()


class VerificationExecutionV2Error(IntegrityError):
    """A raw run cannot issue or resolve V2 semantic execution evidence."""


def verification_execution_v2_implementation_digest() -> str:
    """Identify the exact trusted validation/audit issuer source closure."""

    module_root = Path(__file__).resolve().parent
    try:
        source_digests = {
            name: sha256_digest((module_root / name).read_bytes())
            for name in _ISSUER_SOURCE_NAMES
        }
    except OSError as exc:
        raise VerificationExecutionV2Error(
            "the verification-execution issuer source closure is unavailable"
        ) from exc
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": VERIFICATION_EXECUTION_V2_ISSUER_PROFILE,
                "source_digests": source_digests,
            }
        )
    )


class VerifierResultChannelV2(str, Enum):
    """The one exact channel carrying a semantic verifier result."""

    STDOUT = "stdout"
    STDERR = "stderr"
    OUTPUT = "output"


class VerifierInputSourceV2(str, Enum):
    """The command-spec source class for one exactly captured stage input."""

    FIXED = "fixed"
    DYNAMIC = "dynamic"
    UPSTREAM = "upstream"


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_digest_tuple(
    value: object,
    *,
    field: str,
    sorted_unique: bool = False,
) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise _schema_error(field, "must be an immutable digest array")
    if sorted_unique and value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted and contain no duplicates")
    for item in value:
        _require_digest(item, field=field)
    return value


def _require_stage(value: object, *, field: str) -> str:
    if type(value) is not str or _STAGE_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical verifier-stage token")
    return value


def _require_capability(value: object, *, field: str) -> str:
    if type(value) is not str or _CAPABILITY_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical capability token")
    return value


def _require_relative_path(value: object, *, field: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise _schema_error(field, "must be a canonical relative POSIX path")
    candidate = PurePosixPath(value)
    if (
        candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise _schema_error(field, "must be a canonical relative POSIX path")
    return value


def _require_timestamp(value: object, *, field: str) -> str:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise _schema_error(field, "must be a valid UTC timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise _schema_error(field, "must use UTC")
    return value


def _require_exact_model(value: object, expected: type[StrictModel], label: str) -> Any:
    if type(value) is not expected:
        raise VerificationExecutionV2Error(f"{label} must be an exact {expected.__name__}")
    try:
        value.require_valid_digest()  # type: ignore[union-attr]
    except (TypeError, ValueError) as exc:
        raise VerificationExecutionV2Error(f"{label} has an invalid identity") from exc
    return value


def _duplicate_rejecting_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _exact_json_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes:
        raise VerificationExecutionV2Error(f"{label} must be exact bytes")
    if not payload.endswith(b"\n") or b"\n" in payload[:-1]:
        raise VerificationExecutionV2Error(
            f"{label} must be exactly one LF-terminated JSON line"
        )
    body = payload[:-1]
    try:
        decoded = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_duplicate_rejecting_object,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise VerificationExecutionV2Error(f"{label} is not strict UTF-8 JSON") from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != body:
        raise VerificationExecutionV2Error(
            f"{label} must be one exact canonical JSON object"
        )
    return decoded


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierFileIdentityV2(StrictModel):
    """Canonical identity of one retained staged input or harvested output."""

    relative_path: str
    payload_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_relative_path(self.relative_path, field="VerifierFileIdentityV2.relative_path")
        _require_digest(self.payload_digest, field="VerifierFileIdentityV2.payload_digest")
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise _schema_error(
                "VerifierFileIdentityV2.size_bytes", "must be a nonnegative integer"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierResultSourceV2(StrictModel):
    """Exact process channel selected for the semantic result document."""

    channel: VerifierResultChannelV2
    relative_path: str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.channel is VerifierResultChannelV2.OUTPUT:
            if self.relative_path is None:
                raise _schema_error(
                    "VerifierResultSourceV2.relative_path",
                    "is required for the output channel",
                )
            _require_relative_path(
                self.relative_path, field="VerifierResultSourceV2.relative_path"
            )
        elif self.relative_path is not None:
            raise _schema_error(
                "VerifierResultSourceV2.relative_path",
                "must be omitted for stdout or stderr",
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierUpstreamResultBindingV2(StrictModel):
    """Proof that one declared prior-stage channel was staged downstream."""

    role: str
    upstream_stage: str
    upstream_channel: ValidatorUpstreamChannel
    upstream_execution_digest: str
    source_payload_digest: str
    input_relative_path: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_stage(self.role, field="VerifierUpstreamResultBindingV2.role")
        _require_stage(
            self.upstream_stage,
            field="VerifierUpstreamResultBindingV2.upstream_stage",
        )
        _require_digest(
            self.upstream_execution_digest,
            field="VerifierUpstreamResultBindingV2.upstream_execution_digest",
        )
        _require_digest(
            self.source_payload_digest,
            field="VerifierUpstreamResultBindingV2.source_payload_digest",
        )
        _require_relative_path(
            self.input_relative_path,
            field="VerifierUpstreamResultBindingV2.input_relative_path",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierInputBindingV2(StrictModel):
    """One command-spec role bound to exact retained stage-input bytes."""

    role: str
    relative_path: str
    source: VerifierInputSourceV2
    payload_digest: str
    size_bytes: int
    upstream_execution_digest: str | None = None
    upstream_stage: str | None = None
    upstream_channel: ValidatorUpstreamChannel | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_stage(self.role, field="VerifierInputBindingV2.role")
        _require_relative_path(
            self.relative_path, field="VerifierInputBindingV2.relative_path"
        )
        _require_digest(
            self.payload_digest, field="VerifierInputBindingV2.payload_digest"
        )
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise _schema_error(
                "VerifierInputBindingV2.size_bytes",
                "must be a nonnegative integer",
            )
        upstream_values = (
            self.upstream_execution_digest,
            self.upstream_stage,
            self.upstream_channel,
        )
        if self.source is VerifierInputSourceV2.UPSTREAM:
            if any(value is None for value in upstream_values):
                raise _schema_error(
                    "VerifierInputBindingV2",
                    "must retain every upstream source identity",
                )
            _require_digest(
                self.upstream_execution_digest,
                field="VerifierInputBindingV2.upstream_execution_digest",
            )
            _require_stage(
                self.upstream_stage,
                field="VerifierInputBindingV2.upstream_stage",
            )
        elif any(value is not None for value in upstream_values):
            raise _schema_error(
                "VerifierInputBindingV2",
                "must not attach upstream identities to fixed or dynamic input",
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierRunBindingV2(StrictModel):
    """Canonical projection of every authority-relevant raw-run fact."""

    generation: str = VERIFICATION_EXECUTION_GENERATION_V2
    raw_execution_digest: str
    nonce: str
    profile_digest: str
    deployment_review_digest: str
    approval_digest: str
    certification_scope_digest: str
    authority_timestamp: str
    subject_digest: str
    stage: str
    command: tuple[str, ...]
    command_digest: str
    timeout_seconds: int
    memory_bytes: int
    process_limit: int
    network_policy: str
    request_environment: tuple[tuple[str, str], ...]
    executable_alias: str
    checker_digest: str
    checker_identity_digests: tuple[str, ...]
    toolchain_manifest_digest: str
    executor_interface_digest: str
    executor_implementation_digest: str
    runtime_implementation_digest: str
    executor_configuration_digest: str
    deployment_configuration_digest: str
    run_configuration_digest: str
    environment_manifest_digest: str
    declared_environment_digest: str
    effective_environment_digest: str
    capability_report_digest: str
    required_capabilities: tuple[str, ...]
    verified_capabilities: tuple[str, ...]
    input_tree_digest_before: str
    input_tree_digest_after: str
    inputs: tuple[VerifierFileIdentityV2, ...]
    output_tree_digest: str
    outputs: tuple[VerifierFileIdentityV2, ...]
    stdout_digest: str
    stdout_size_bytes: int
    stderr_digest: str
    stderr_size_bytes: int
    exit_code: int
    exit_status: str
    wall_time_seconds: float
    peak_memory_bytes: int | None = None
    isolation_backend: str
    cache_used: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.generation != VERIFICATION_EXECUTION_GENERATION_V2:
            raise _schema_error(f"{name}.generation", "has the wrong generation")
        for field in (
            "raw_execution_digest",
            "profile_digest",
            "deployment_review_digest",
            "approval_digest",
            "certification_scope_digest",
            "subject_digest",
            "command_digest",
            "checker_digest",
            "toolchain_manifest_digest",
            "executor_interface_digest",
            "executor_implementation_digest",
            "runtime_implementation_digest",
            "executor_configuration_digest",
            "deployment_configuration_digest",
            "run_configuration_digest",
            "environment_manifest_digest",
            "declared_environment_digest",
            "effective_environment_digest",
            "capability_report_digest",
            "input_tree_digest_before",
            "input_tree_digest_after",
            "output_tree_digest",
            "stdout_digest",
            "stderr_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        _require_digest_tuple(
            self.checker_identity_digests,
            field=f"{name}.checker_identity_digests",
            sorted_unique=True,
        )
        if self.checker_digest not in self.checker_identity_digests:
            raise _schema_error(f"{name}.checker_digest", "is outside the profile allowlist")
        _require_stage(self.stage, field=f"{name}.stage")
        if type(self.nonce) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.nonce):
            raise _schema_error(f"{name}.nonce", "must be 64 lowercase hex characters")
        if type(self.command) is not tuple or not self.command:
            raise _schema_error(f"{name}.command", "must be a nonempty immutable array")
        if any(type(item) is not str or not item or "\x00" in item for item in self.command):
            raise _schema_error(f"{name}.command", "contains an invalid argument")
        if self.command[0] != self.executable_alias:
            raise _schema_error(f"{name}.command", "does not begin with executable_alias")
        if sha256_digest(canonical_json_bytes(list(self.command))) != self.command_digest:
            raise _schema_error(f"{name}.command_digest", "does not identify command")
        if type(self.timeout_seconds) is not int or self.timeout_seconds <= 0:
            raise _schema_error(f"{name}.timeout_seconds", "must be positive")
        if type(self.memory_bytes) is not int or self.memory_bytes <= 0:
            raise _schema_error(f"{name}.memory_bytes", "must be positive")
        if type(self.process_limit) is not int or self.process_limit != 1:
            raise _schema_error(f"{name}.process_limit", "must be exactly one")
        if self.network_policy != "disabled":
            raise _schema_error(f"{name}.network_policy", "must be disabled")
        if (
            type(self.request_environment) is not tuple
            or self.request_environment
            != tuple(sorted(set(self.request_environment)))
            or any(
                type(item) is not tuple
                or len(item) != 2
                or type(item[0]) is not str
                or type(item[1]) is not str
                or item[0] == "PROOFGRAPH_RUN_NONCE"
                for item in self.request_environment
            )
        ):
            raise _schema_error(
                f"{name}.request_environment",
                "must be the exact canonical declared checker environment",
            )
        declared = dict(self.request_environment)
        if self.declared_environment_digest != sha256_digest(
            canonical_json_bytes(declared)
        ):
            raise _schema_error(
                f"{name}.declared_environment_digest",
                "does not identify the declared checker environment",
            )
        if self.effective_environment_digest != sha256_digest(
            canonical_json_bytes({**declared, "PROOFGRAPH_RUN_NONCE": self.nonce})
        ):
            raise _schema_error(
                f"{name}.effective_environment_digest",
                "does not identify the declared environment plus fresh nonce",
            )
        for field in ("required_capabilities", "verified_capabilities"):
            values = getattr(self, field)
            if type(values) is not tuple or values != tuple(sorted(set(values))):
                raise _schema_error(f"{name}.{field}", "must be sorted and unique")
            for capability in values:
                _require_capability(capability, field=f"{name}.{field}")
        if not set(self.required_capabilities).issubset(self.verified_capabilities):
            raise _schema_error(
                f"{name}.verified_capabilities", "omits required capabilities"
            )
        for collection, field in ((self.inputs, "inputs"), (self.outputs, "outputs")):
            if type(collection) is not tuple:
                raise _schema_error(f"{name}.{field}", "must be immutable")
            paths = tuple(item.relative_path for item in collection)
            if paths != tuple(sorted(set(paths))):
                raise _schema_error(f"{name}.{field}", "must have sorted unique paths")
        if self.input_tree_digest_before != self.input_tree_digest_after:
            raise _schema_error(f"{name}.input_tree_digest_after", "shows input mutation")
        for field in ("stdout_size_bytes", "stderr_size_bytes"):
            value = getattr(self, field)
            if type(value) is not int or value < 0:
                raise _schema_error(f"{name}.{field}", "must be nonnegative")
        if type(self.exit_code) is not int or self.exit_code != 0:
            raise _schema_error(f"{name}.exit_code", "must be zero")
        if self.exit_status != "succeeded":
            raise _schema_error(f"{name}.exit_status", "must be succeeded")
        if type(self.cache_used) is not bool or self.cache_used:
            raise _schema_error(f"{name}.cache_used", "must be false")
        _require_timestamp(
            self.authority_timestamp, field=f"{name}.authority_timestamp"
        )
        if (
            isinstance(self.wall_time_seconds, bool)
            or not math.isfinite(self.wall_time_seconds)
            or self.wall_time_seconds < 0
        ):
            raise _schema_error(
                f"{name}.wall_time_seconds", "must be finite and nonnegative"
            )
        if self.peak_memory_bytes is not None and (
            type(self.peak_memory_bytes) is not int or self.peak_memory_bytes < 0
        ):
            raise _schema_error(
                f"{name}.peak_memory_bytes", "must be a nonnegative integer"
            )
        for field in ("executable_alias", "isolation_backend"):
            value = getattr(self, field)
            if type(value) is not str or not value or value != value.strip():
                raise _schema_error(f"{name}.{field}", "must be nonempty and trimmed")


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorExecutionRecordV2(StrictModel):
    """One canonical V2 stage receipt supporting a ValidationRecord."""

    IDENTITY_FIELD: ClassVar[str] = "execution_digest"

    schema_version: int = SCHEMA_VERSION
    execution_digest: str = ""
    record_type: str = VALIDATOR_EXECUTION_RECORD_V2
    generation: str = VERIFICATION_EXECUTION_GENERATION_V2
    validation_record_digest: str
    subject_digest: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    capability: str
    validator_digest: str
    validator_implementation_digest: str
    validator_toolchain_digest: str
    workflow_spec_digest: str
    command_spec_digest: str
    stage_implementation_digest: str
    stage_toolchain_digest: str
    stage_index: int
    stage_count: int
    input_bindings: tuple[VerifierInputBindingV2, ...]
    upstream_execution_digests: tuple[str, ...]
    upstream_result_bindings: tuple[VerifierUpstreamResultBindingV2, ...]
    run: VerifierRunBindingV2
    result_source: VerifierResultSourceV2
    result_protocol: ValidatorResultProtocol
    semantic_result_digest: str
    semantic_result_size_bytes: int
    semantic_result: bool | str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != VALIDATOR_EXECUTION_RECORD_V2:
            raise _schema_error(f"{name}.record_type", "has the wrong record type")
        if self.generation != VERIFICATION_EXECUTION_GENERATION_V2:
            raise _schema_error(f"{name}.generation", "has the wrong generation")
        for field in (
            "execution_digest",
            "validation_record_digest",
            "subject_digest",
            "acceptance_policy_digest",
            "validator_registry_digest",
            "validator_digest",
            "validator_implementation_digest",
            "validator_toolchain_digest",
            "workflow_spec_digest",
            "command_spec_digest",
            "stage_implementation_digest",
            "stage_toolchain_digest",
            "semantic_result_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "execution_digest",
            )
        _require_capability(self.capability, field=f"{name}.capability")
        if self.workflow_spec_digest != self.validator_implementation_digest:
            raise _schema_error(
                f"{name}.workflow_spec_digest",
                "must be the registry implementation identity",
            )
        if type(self.stage_count) is not int or self.stage_count < 1:
            raise _schema_error(f"{name}.stage_count", "must be positive")
        if type(self.stage_index) is not int or not 0 <= self.stage_index < self.stage_count:
            raise _schema_error(f"{name}.stage_index", "is outside the stage count")
        if type(self.input_bindings) is not tuple:
            raise _schema_error(f"{name}.input_bindings", "must be immutable")
        roles = tuple(item.role for item in self.input_bindings)
        if roles != tuple(sorted(set(roles))):
            raise _schema_error(
                f"{name}.input_bindings", "must have sorted unique roles"
            )
        run_inputs = {
            (item.relative_path, item.payload_digest, item.size_bytes)
            for item in self.run.inputs
        }
        bound_inputs = {
            (item.relative_path, item.payload_digest, item.size_bytes)
            for item in self.input_bindings
        }
        if bound_inputs != run_inputs or len(bound_inputs) != len(run_inputs):
            raise _schema_error(
                f"{name}.input_bindings", "differs from the exact raw-run inputs"
            )
        _require_digest_tuple(
            self.upstream_execution_digests,
            field=f"{name}.upstream_execution_digests",
        )
        if len(self.upstream_execution_digests) != self.stage_index:
            raise _schema_error(
                f"{name}.upstream_execution_digests", "must name every prior stage"
            )
        if type(self.upstream_result_bindings) is not tuple:
            raise _schema_error(
                f"{name}.upstream_result_bindings",
                "must be immutable",
            )
        upstream_roles = tuple(item.role for item in self.upstream_result_bindings)
        if upstream_roles != tuple(sorted(set(upstream_roles))):
            raise _schema_error(
                f"{name}.upstream_result_bindings",
                "must have sorted unique roles",
            )
        if any(
            item.upstream_execution_digest not in self.upstream_execution_digests
            for item in self.upstream_result_bindings
        ):
            raise _schema_error(
                f"{name}.upstream_result_bindings",
                "names an execution outside the ordered prior-stage receipts",
            )
        paths = tuple(
            item.input_relative_path for item in self.upstream_result_bindings
        )
        if len(paths) != len(set(paths)):
            raise _schema_error(
                f"{name}.upstream_result_bindings",
                "must use distinct downstream input paths",
            )
        if self.run.subject_digest != self.subject_digest:
            raise _schema_error(f"{name}.subject_digest", "differs from the raw run")
        if type(self.semantic_result_size_bytes) is not int or self.semantic_result_size_bytes < 0:
            raise _schema_error(f"{name}.semantic_result_size_bytes", "must be nonnegative")
        final = self.stage_index == self.stage_count - 1
        if final != (self.semantic_result is not None):
            raise _schema_error(
                f"{name}.semantic_result", "must occur exactly on the final stage"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class AuditExecutionRecordV2(StrictModel):
    """Canonical V2 receipt binding an AuditRecord to an actual auditor run."""

    IDENTITY_FIELD: ClassVar[str] = "execution_digest"

    schema_version: int = SCHEMA_VERSION
    execution_digest: str = ""
    record_type: str = AUDIT_EXECUTION_RECORD_V2
    generation: str = VERIFICATION_EXECUTION_GENERATION_V2
    audit_record_digest: str
    subject_digest: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    capability: str
    auditor_digest: str
    auditor_implementation_digest: str
    auditor_toolchain_digest: str
    workflow_spec_digest: str
    command_spec_digest: str
    stage_implementation_digest: str
    stage_toolchain_digest: str
    input_bindings: tuple[VerifierInputBindingV2, ...]
    run: VerifierRunBindingV2
    result_source: VerifierResultSourceV2
    result_protocol: ValidatorResultProtocol
    semantic_result_digest: str
    semantic_result_size_bytes: int
    audit_result: AuditStatus
    check_results: tuple[Any, ...]
    findings: tuple[Any, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != AUDIT_EXECUTION_RECORD_V2:
            raise _schema_error(f"{name}.record_type", "has the wrong record type")
        if self.generation != VERIFICATION_EXECUTION_GENERATION_V2:
            raise _schema_error(f"{name}.generation", "has the wrong generation")
        for field in (
            "execution_digest",
            "audit_record_digest",
            "subject_digest",
            "acceptance_policy_digest",
            "validator_registry_digest",
            "auditor_digest",
            "auditor_implementation_digest",
            "auditor_toolchain_digest",
            "workflow_spec_digest",
            "command_spec_digest",
            "stage_implementation_digest",
            "stage_toolchain_digest",
            "semantic_result_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "execution_digest",
            )
        _require_capability(self.capability, field=f"{name}.capability")
        if self.workflow_spec_digest != self.auditor_implementation_digest:
            raise _schema_error(
                f"{name}.workflow_spec_digest",
                "must be the registry implementation identity",
            )
        if self.run.subject_digest != self.subject_digest:
            raise _schema_error(f"{name}.subject_digest", "differs from the raw run")
        if type(self.input_bindings) is not tuple:
            raise _schema_error(f"{name}.input_bindings", "must be immutable")
        roles = tuple(item.role for item in self.input_bindings)
        if roles != tuple(sorted(set(roles))):
            raise _schema_error(
                f"{name}.input_bindings", "must have sorted unique roles"
            )
        run_inputs = {
            (item.relative_path, item.payload_digest, item.size_bytes)
            for item in self.run.inputs
        }
        bound_inputs = {
            (item.relative_path, item.payload_digest, item.size_bytes)
            for item in self.input_bindings
        }
        if bound_inputs != run_inputs or len(bound_inputs) != len(run_inputs):
            raise _schema_error(
                f"{name}.input_bindings", "differs from the exact raw-run inputs"
            )
        if type(self.semantic_result_size_bytes) is not int or self.semantic_result_size_bytes < 0:
            raise _schema_error(f"{name}.semantic_result_size_bytes", "must be nonnegative")
        _require_audit_semantics(self.audit_result, self.check_results, self.findings)


def _file_identities(
    values: tuple[CapturedVerifierFileV2, ...],
) -> tuple[VerifierFileIdentityV2, ...]:
    return tuple(
        VerifierFileIdentityV2(
            relative_path=value.relative_path,
            payload_digest=value.payload_digest,
            size_bytes=value.size_bytes,
        )
        for value in values
    )


def _run_binding(
    raw: RawVerifierExecutionV2,
    *,
    archived_review: bool = False,
) -> VerifierRunBindingV2:
    if archived_review:
        if type(raw) is not RawVerifierExecutionV2:
            raise VerificationExecutionV2Error(
                "archived raw execution has the wrong exact generation"
            )
        raw.require_valid()
        checked = raw
    else:
        checked = require_runtime_issued_raw_execution(raw)
    return VerifierRunBindingV2(
        raw_execution_digest=checked.snapshot_digest,
        nonce=checked.nonce,
        profile_digest=checked.profile_digest,
        deployment_review_digest=checked.deployment_review_digest,
        approval_digest=checked.approval_digest,
        certification_scope_digest=checked.certification_scope_digest,
        authority_timestamp=checked.authority_timestamp,
        subject_digest=checked.subject_digest,
        stage=checked.stage,
        command=checked.run_configuration.command,
        command_digest=checked.command_digest,
        timeout_seconds=checked.run_configuration.timeout_seconds,
        memory_bytes=checked.run_configuration.memory_bytes,
        process_limit=checked.run_configuration.process_limit,
        network_policy=checked.run_configuration.network_policy,
        request_environment=checked.run_configuration.request_environment,
        executable_alias=checked.executable_alias,
        checker_digest=checked.executable_digest,
        checker_identity_digests=checked.checker_identity_digests,
        toolchain_manifest_digest=checked.toolchain_manifest_digest,
        executor_interface_digest=checked.executor_interface_digest,
        executor_implementation_digest=checked.executor_implementation_digest,
        runtime_implementation_digest=checked.runtime_implementation_digest,
        executor_configuration_digest=checked.executor_configuration_digest,
        deployment_configuration_digest=checked.deployment_configuration_digest,
        run_configuration_digest=checked.run_configuration_digest,
        environment_manifest_digest=checked.environment_manifest_digest,
        declared_environment_digest=checked.declared_environment_digest,
        effective_environment_digest=checked.effective_environment_digest,
        capability_report_digest=checked.capability_report_digest,
        required_capabilities=checked.required_capabilities,
        verified_capabilities=checked.verified_capabilities,
        input_tree_digest_before=checked.input_tree_digest_before,
        input_tree_digest_after=checked.input_tree_digest_after,
        inputs=_file_identities(checked.inputs),
        output_tree_digest=checked.output_tree_digest,
        outputs=_file_identities(checked.outputs),
        stdout_digest=checked.stdout_digest,
        stdout_size_bytes=len(checked.stdout),
        stderr_digest=checked.stderr_digest,
        stderr_size_bytes=len(checked.stderr),
        exit_code=checked.exit_code,
        exit_status=checked.exit_status,
        wall_time_seconds=checked.wall_time_seconds,
        peak_memory_bytes=checked.peak_memory_bytes,
        isolation_backend=checked.isolation_backend,
        cache_used=checked.cache_used,
    )


def _result_bytes(raw: RawVerifierExecutionV2, source: VerifierResultSourceV2) -> bytes:
    if type(source) is not VerifierResultSourceV2:
        raise VerificationExecutionV2Error(
            "result source must be an exact VerifierResultSourceV2"
        )
    if source.channel is VerifierResultChannelV2.STDOUT:
        return raw.stdout
    if source.channel is VerifierResultChannelV2.STDERR:
        return raw.stderr
    matches = tuple(
        item for item in raw.outputs if item.relative_path == source.relative_path
    )
    if len(matches) != 1:
        raise VerificationExecutionV2Error(
            "semantic output path does not resolve to exactly one retained file"
        )
    return matches[0].payload


def _entry_for(
    *,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    capability: str,
) -> ValidatorEntry:
    checked_policy = _require_exact_model(policy, AcceptancePolicy, "policy")
    checked_registry = _require_exact_model(registry, ValidatorRegistry, "registry")
    _require_capability(capability, field="capability")
    if checked_policy.validator_registry_digest != checked_registry.digest:
        raise VerificationExecutionV2Error("policy does not bind the supplied registry")
    matches = tuple(
        entry for entry in checked_registry.validator_entries
        if entry.capability == capability
    )
    if len(matches) != 1:
        raise VerificationExecutionV2Error(
            "capability must resolve to exactly one frozen validator entry"
        )
    return matches[0]


def _require_raw_authority_context(
    raw: RawVerifierExecutionV2,
    active: ActiveVerifierV2,
    *,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ValidatorEntry,
    archived_review: bool = False,
) -> RawVerifierExecutionV2:
    if archived_review:
        if type(raw) is not RawVerifierExecutionV2:
            raise VerificationExecutionV2Error(
                "archived raw execution has the wrong exact generation"
            )
        raw.require_valid()
        checked = raw
    else:
        checked = require_runtime_issued_raw_execution(raw)
    resolved = require_resolver_issued_active_verifier(active)
    if archived_review:
        if not resolved.historical_resolution:
            raise VerificationExecutionV2Error(
                "durable review requires historical authority resolution"
            )
    elif resolved.historical_resolution:
        raise VerificationExecutionV2Error(
            "historical authority cannot issue new validation or audit evidence"
        )
    expected = {
        "profile_digest": resolved.profile.profile_digest,
        "deployment_review_digest": (
            resolved.deployment_review.deployment_review_digest
        ),
        "approval_digest": resolved.approval.approval_digest,
        "certification_scope_digest": resolved.approval.certification_scope_digest,
        "authority_timestamp": resolved.authority_timestamp,
        "deployment_configuration_digest": (
            resolved.deployment_review.deployment_configuration_digest
        ),
        "environment_manifest_digest": (
            resolved.deployment_review.environment_manifest_digest
        ),
        "run_configuration_digest": resolved.approval.run_configuration_digest,
        "toolchain_manifest_digest": resolved.profile.toolchain_manifest_digest,
        "checker_identity_digests": resolved.profile.checker_identity_digests,
        "required_capabilities": resolved.profile.required_capabilities,
        "verified_capabilities": resolved.deployment_review.verified_capabilities,
        "executor_interface_digest": resolved.profile.executor_interface_digest,
        "executor_implementation_digest": resolved.profile.executor_implementation_digest,
        "runtime_implementation_digest": resolved.profile.runner_implementation_digest,
        "capability_report_digest": (
            resolved.deployment_review.capability_report_digest
        ),
        "isolation_backend": resolved.profile.isolation_backend,
    }
    for field, value in expected.items():
        if getattr(checked, field) != value:
            raise VerificationExecutionV2Error(
                f"raw execution {field} differs from its active verifier"
            )
    if (
        resolved.profile.validator_registry_digest != registry.digest
        or resolved.profile.verification_policy_digest != policy.digest
    ):
        raise VerificationExecutionV2Error(
            "active verifier does not bind the supplied policy and registry"
        )
    issuer_digest = verification_execution_v2_implementation_digest()
    if resolved.profile.critical_component_digests.count(issuer_digest) != 1:
        raise VerificationExecutionV2Error(
            "active verifier does not bind the exact validation/audit issuer"
        )
    if checked.executable_digest not in resolved.profile.checker_identity_digests:
        raise VerificationExecutionV2Error(
            "executed checker is outside the active profile"
        )
    return checked


def _require_workflow_specs(
    *,
    workflow_spec: ValidatorWorkflowSpec,
    command_specs: tuple[ValidatorCommandSpec, ...],
    entry: ValidatorEntry,
    audit: bool,
) -> tuple[ValidatorWorkflowSpec, tuple[ValidatorCommandSpec, ...]]:
    """Resolve the exact registry implementation into its ordered stage specs."""

    workflow = _require_exact_model(
        workflow_spec, ValidatorWorkflowSpec, "validator workflow spec"
    )
    if type(command_specs) is not tuple or not command_specs:
        raise VerificationExecutionV2Error(
            "workflow commands must be a nonempty exact tuple"
        )
    specs: list[ValidatorCommandSpec] = []
    for candidate in command_specs:
        specs.append(
            _require_exact_model(
                candidate, ValidatorCommandSpec, "validator command spec"
            )
        )
    resolved = tuple(specs)
    if (
        workflow.digest != entry.implementation_digest
        or workflow.validator_digest != entry.validator_digest
        or workflow.toolchain_digest != entry.toolchain_digest
    ):
        raise VerificationExecutionV2Error(
            "validator workflow does not exactly realize its registry entry"
        )
    if tuple(spec.digest for spec in resolved) != workflow.command_spec_digests:
        raise VerificationExecutionV2Error(
            "ordered command specs do not exactly realize the workflow"
        )
    stages = tuple(spec.stage for spec in resolved)
    if len(stages) != len(set(stages)):
        raise VerificationExecutionV2Error("workflow stage names must be unique")
    positions = {stage: index for index, stage in enumerate(stages)}
    dependencies: dict[str, set[str]] = {}
    for index, spec in enumerate(resolved):
        dependencies[spec.stage] = {
            binding.stage for binding in spec.required_upstream_bindings.values()
        }
        for binding in spec.required_upstream_bindings.values():
            position = positions.get(binding.stage)
            if position is None:
                raise VerificationExecutionV2Error(
                    "command spec requires a stage outside its workflow"
                )
            if position >= index:
                raise VerificationExecutionV2Error(
                    "workflow command order is not dependency-topological"
                )
    if audit:
        if len(resolved) != 1 or resolved[0].required_upstream_bindings:
            raise VerificationExecutionV2Error(
                "V2 audit issuance currently requires one self-contained command spec"
            )
    else:
        if resolved[-1].stage != "artifact_binding":
            raise VerificationExecutionV2Error(
                "validation workflow final stage must be artifact_binding"
            )
        ancestors: set[str] = set()
        frontier = list(dependencies[resolved[-1].stage])
        while frontier:
            stage = frontier.pop()
            if stage in ancestors:
                continue
            ancestors.add(stage)
            frontier.extend(dependencies[stage] - ancestors)
        if ancestors != set(stages[:-1]):
            raise VerificationExecutionV2Error(
                "every non-final stage must feed the final artifact_binding stage"
            )
        if resolved[-1].result_protocol is ValidatorResultProtocol.OPAQUE_SUCCESS:
            raise VerificationExecutionV2Error(
                "validation workflow final stage cannot use opaque-success/1"
            )
    return workflow, resolved


def _command_from_spec(spec: ValidatorCommandSpec) -> tuple[str, ...]:
    return tuple(
        spec.input_layout[argument[1:-1]]
        if argument.startswith("{") and argument.endswith("}")
        else argument
        for argument in spec.argv_template
    )


def _require_spec_run_binding(
    raw: RawVerifierExecutionV2,
    source: VerifierResultSourceV2,
    spec: ValidatorCommandSpec,
) -> None:
    """Reject any authentic run that is not an exact instantiation of a spec."""

    if raw.stage != spec.stage:
        raise VerificationExecutionV2Error(
            "raw execution stage differs from ordered command spec"
        )
    expected_command = _command_from_spec(spec)
    if raw.run_configuration.command != expected_command:
        raise VerificationExecutionV2Error(
            "raw command differs from argv_template/input_layout reconstruction"
        )
    if (
        raw.executable_alias != spec.executable_alias
        or raw.executable_digest != spec.executable_digest
    ):
        raise VerificationExecutionV2Error(
            "raw executable differs from its command spec"
        )
    limits = spec.resource_limits
    timeout = limits["timeout_seconds"]
    if type(timeout) is not int:
        raise VerificationExecutionV2Error(
            "production V2 runtime cannot exactly instantiate a non-integer timeout"
        )
    if (
        raw.run_configuration.timeout_seconds != timeout
        or raw.run_configuration.memory_bytes != limits["memory_bytes"]
        or raw.run_configuration.process_limit != limits["process_limit"]
        or raw.run_configuration.network_policy != spec.network_policy["mode"]
    ):
        raise VerificationExecutionV2Error(
            "raw resource or network policy differs from its command spec"
        )
    expected_environment = tuple(sorted(spec.environment.items()))
    if raw.run_configuration.request_environment != expected_environment:
        raise VerificationExecutionV2Error(
            "raw request environment differs from its command spec"
        )
    if raw.exit_code != spec.expected_exit_code:
        raise VerificationExecutionV2Error(
            "raw exit code differs from its command spec"
        )
    if source.channel.value != spec.result_channel.value:
        raise VerificationExecutionV2Error(
            "semantic result channel differs from its command spec"
        )
    if spec.result_channel is ValidatorResultChannel.OUTPUT:
        if len(raw.outputs) != 1 or raw.outputs[0].relative_path != source.relative_path:
            raise VerificationExecutionV2Error(
                "output result channel is not exactly one retained selected file"
            )
    elif raw.outputs:
        raise VerificationExecutionV2Error(
            "stdout/stderr result stage emitted undeclared output files"
        )


def _stage_channel_bytes(
    *,
    raw: RawVerifierExecutionV2,
    semantic_result_bytes: bytes,
    channel: ValidatorUpstreamChannel,
) -> bytes:
    if channel is ValidatorUpstreamChannel.STDOUT:
        return raw.stdout
    if channel is ValidatorUpstreamChannel.STDERR:
        return raw.stderr
    return semantic_result_bytes


def _input_bindings_for_spec(
    *,
    raw: RawVerifierExecutionV2,
    spec: ValidatorCommandSpec,
    prior_specs: tuple[ValidatorCommandSpec, ...],
    prior_raws: tuple[RawVerifierExecutionV2, ...],
    prior_receipts: tuple[ValidatorExecutionRecordV2, ...],
    prior_payloads: tuple[bytes, ...],
) -> tuple[
    tuple[VerifierInputBindingV2, ...],
    tuple[VerifierUpstreamResultBindingV2, ...],
]:
    captured_by_path = {item.relative_path: item for item in raw.inputs}
    expected_paths = set(spec.input_layout.values())
    if set(captured_by_path) != expected_paths or len(captured_by_path) != len(
        spec.input_layout
    ):
        raise VerificationExecutionV2Error(
            "raw inputs do not exactly cover the command-spec input layout"
        )
    prior_by_stage = {
        prior_spec.stage: (prior_raw, prior_receipt, prior_payload)
        for prior_spec, prior_raw, prior_receipt, prior_payload in zip(
            prior_specs,
            prior_raws,
            prior_receipts,
            prior_payloads,
            strict=True,
        )
    }
    bindings: list[VerifierInputBindingV2] = []
    upstream_bindings: list[VerifierUpstreamResultBindingV2] = []
    for role in sorted(spec.input_layout):
        relative_path = spec.input_layout[role]
        captured = captured_by_path[relative_path]
        if role in spec.fixed_input_digests:
            if captured.payload_digest != spec.fixed_input_digests[role]:
                raise VerificationExecutionV2Error(
                    f"fixed input role {role!r} differs from its command spec"
                )
            source = VerifierInputSourceV2.FIXED
            upstream_values: tuple[str | ValidatorUpstreamChannel | None, ...] = (
                None,
                None,
                None,
            )
        elif role in spec.dynamic_input_roles:
            source = VerifierInputSourceV2.DYNAMIC
            upstream_values = (None, None, None)
        else:
            required = spec.required_upstream_bindings[role]
            prior = prior_by_stage.get(required.stage)
            if prior is None:
                raise VerificationExecutionV2Error(
                    f"upstream input role {role!r} has no retained source stage"
                )
            prior_raw, prior_receipt, prior_payload = prior
            expected_bytes = _stage_channel_bytes(
                raw=prior_raw,
                semantic_result_bytes=prior_payload,
                channel=required.channel,
            )
            if captured.payload != expected_bytes:
                raise VerificationExecutionV2Error(
                    f"upstream input role {role!r} differs from its declared source channel"
                )
            source = VerifierInputSourceV2.UPSTREAM
            upstream_values = (
                prior_receipt.execution_digest,
                required.stage,
                required.channel,
            )
            upstream_bindings.append(
                VerifierUpstreamResultBindingV2(
                    role=role,
                    upstream_stage=required.stage,
                    upstream_channel=required.channel,
                    upstream_execution_digest=prior_receipt.execution_digest,
                    source_payload_digest=sha256_digest(expected_bytes),
                    input_relative_path=relative_path,
                )
            )
        bindings.append(
            VerifierInputBindingV2(
                role=role,
                relative_path=relative_path,
                source=source,
                payload_digest=captured.payload_digest,
                size_bytes=captured.size_bytes,
                upstream_execution_digest=upstream_values[0],  # type: ignore[arg-type]
                upstream_stage=upstream_values[1],  # type: ignore[arg-type]
                upstream_channel=upstream_values[2],  # type: ignore[arg-type]
            )
        )
    return tuple(bindings), tuple(upstream_bindings)


def _validator_semantics(
    payload: bytes,
    raw: RawVerifierExecutionV2,
    *,
    final_stage: bool,
    protocol: ValidatorResultProtocol,
) -> bool | str | None:
    return review_validator_result_bytes_v2(
        payload,
        subject_digest=raw.subject_digest,
        stage=raw.stage,
        run_nonce=raw.nonce,
        final_stage=final_stage,
        protocol=protocol,
    )


def review_validator_result_bytes_v2(
    payload: bytes,
    *,
    subject_digest: str,
    stage: str,
    run_nonce: str,
    final_stage: bool,
    protocol: ValidatorResultProtocol,
) -> bool | str | None:
    """Decode one exact operational-validator result without creating authority.

    Validation issuance and deployment qualification intentionally share this
    one fail-closed decoder.  The function authenticates only the supplied raw
    byte/fact tuple; it does not assert that a process ran, issue a validation,
    or change claim status.
    """

    if type(payload) is not bytes:
        raise VerificationExecutionV2Error(
            "validator semantic result must be exact bytes"
        )
    _require_digest(subject_digest, field="validator semantic subject_digest")
    _require_stage(stage, field="validator semantic stage")
    if (
        type(run_nonce) is not str
        or _RUN_NONCE_RE.fullmatch(run_nonce) is None
        or run_nonce == "0" * 64
    ):
        raise VerificationExecutionV2Error(
            "validator semantic run_nonce is not a fresh canonical nonce"
        )
    if type(final_stage) is not bool:
        raise VerificationExecutionV2Error(
            "validator semantic final_stage must be an exact boolean"
        )
    if type(protocol) is not ValidatorResultProtocol:
        raise VerificationExecutionV2Error(
            "validator result protocol must be exact"
        )
    if protocol is ValidatorResultProtocol.OPAQUE_SUCCESS:
        if final_stage:
            raise VerificationExecutionV2Error(
                "final V2 validator stage cannot use opaque-success/1"
            )
        return None
    decoded = _exact_json_object(payload, label="validator semantic result")
    expected_keys = {
        "schema_version",
        "record_type",
        "generation",
        "subject_digest",
        "stage",
        "run_nonce",
    }
    if protocol is ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED:
        expected_keys.add("accepted")
    elif protocol is ValidatorResultProtocol.CANONICAL_JSON_INLINE:
        expected_keys.add("passed")
        expected_keys.add("result")
    else:
        raise VerificationExecutionV2Error("validator result protocol is unsupported")
    if set(decoded) != expected_keys:
        raise VerificationExecutionV2Error(
            "validator semantic result has an inexact generation-three schema"
        )
    expected = {
        "schema_version": SCHEMA_VERSION,
        "record_type": VALIDATOR_RESULT_RECORD_V2,
        "generation": VERIFICATION_EXECUTION_GENERATION_V2,
        "subject_digest": subject_digest,
        "stage": stage,
        "run_nonce": run_nonce,
    }
    for field, value in expected.items():
        if type(decoded[field]) is not type(value) or decoded[field] != value:
            raise VerificationExecutionV2Error(
                f"validator semantic result {field} differs from its raw run"
            )
    if protocol is ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED:
        result = decoded["accepted"]
        if type(result) is not bool:
            raise VerificationExecutionV2Error(
                "canonical-json-accepted/1 requires a boolean V2 semantic result"
            )
        if not final_stage and result is not True:
            raise VerificationExecutionV2Error(
                "a non-final validator stage reported accepted=false"
            )
    elif protocol is ValidatorResultProtocol.CANONICAL_JSON_INLINE:
        if not final_stage:
            raise VerificationExecutionV2Error(
                "canonical-json-inline/1 is only valid for the final stage"
            )
        if decoded["passed"] is not True:
            raise VerificationExecutionV2Error(
                "canonical-json-inline/1 V2 semantic result did not pass"
            )
        inline = decoded["result"]
        if type(inline) is not dict:
            raise VerificationExecutionV2Error(
                "canonical-json-inline/1 requires an exact inner result object"
            )
        # The outer V2 envelope remains retained and byte-bound by the
        # execution receipt.  ValidationRecord.result carries only the exact
        # verifier result that the envelope authenticated, preserving the
        # existing semantic policy surface (notably the Lean result gate).
        # Strict decoding above rejects duplicate keys and non-finite values;
        # the exact-canonical outer envelope also proves this nested value had
        # a unique byte representation before we derive its canonical string.
        result = canonical_json_bytes(inline).decode("utf-8")
    else:
        raise AssertionError("unreachable validator result protocol")
    return result


def _require_audit_semantics(
    status: AuditStatus,
    checks: tuple[Any, ...],
    findings: tuple[Any, ...],
) -> None:
    if status not in {AuditStatus.AUDITED, AuditStatus.AUDIT_FAILED}:
        raise VerificationExecutionV2Error(
            "executed audit result must be audited or audit_failed"
        )
    passing = bool(checks)
    for check in checks:
        if not isinstance(check, Mapping) or type(check.get("passed")) is not bool:
            raise VerificationExecutionV2Error(
                "executed audit contains a malformed check"
            )
        passing = passing and check["passed"] is True
    for finding in findings:
        if not isinstance(finding, Mapping):
            raise VerificationExecutionV2Error(
                "executed audit contains a malformed finding"
            )
        severity = finding.get("severity")
        if type(severity) is str and severity.lower() in _BLOCKING_FINDINGS:
            passing = False
    if (status is AuditStatus.AUDITED) is not passing:
        raise VerificationExecutionV2Error(
            "executed audit status contradicts its checks or findings"
        )


def _decode_audit_result_bytes_v2(
    payload: bytes,
    *,
    subject_digest: str,
    stage: str,
    run_nonce: str,
) -> tuple[AuditStatus, tuple[Any, ...], tuple[Any, ...]]:
    if type(payload) is not bytes:
        raise VerificationExecutionV2Error(
            "audit semantic result must be exact bytes"
        )
    _require_digest(subject_digest, field="audit semantic subject_digest")
    _require_stage(stage, field="audit semantic stage")
    if (
        type(run_nonce) is not str
        or _RUN_NONCE_RE.fullmatch(run_nonce) is None
        or run_nonce == "0" * 64
    ):
        raise VerificationExecutionV2Error(
            "audit semantic run_nonce is not a fresh canonical nonce"
        )
    decoded = _exact_json_object(payload, label="audit semantic result")
    expected_keys = {
        "schema_version",
        "record_type",
        "generation",
        "subject_digest",
        "stage",
        "run_nonce",
        "result",
        "check_results",
        "findings",
    }
    if set(decoded) != expected_keys:
        raise VerificationExecutionV2Error(
            "audit semantic result has an inexact generation-three schema"
        )
    expected = {
        "schema_version": SCHEMA_VERSION,
        "record_type": AUDIT_RESULT_RECORD_V2,
        "generation": VERIFICATION_EXECUTION_GENERATION_V2,
        "subject_digest": subject_digest,
        "stage": stage,
        "run_nonce": run_nonce,
    }
    for field, value in expected.items():
        if type(decoded[field]) is not type(value) or decoded[field] != value:
            raise VerificationExecutionV2Error(
                f"audit semantic result {field} differs from its raw run"
            )
    try:
        status = AuditStatus(decoded["result"])
    except (TypeError, ValueError) as exc:
        raise VerificationExecutionV2Error("audit result status is unsupported") from exc
    if type(decoded["check_results"]) is not list or type(decoded["findings"]) is not list:
        raise VerificationExecutionV2Error(
            "audit check_results and findings must be arrays"
        )
    checks = tuple(decoded["check_results"])
    findings = tuple(decoded["findings"])
    _require_audit_semantics(status, checks, findings)
    return status, checks, findings


def review_audit_result_bytes_v2(
    payload: bytes,
    *,
    subject_digest: str,
    stage: str,
    run_nonce: str,
) -> bool:
    """Review one exact audit result envelope without creating authority.

    The returned boolean is the envelope's fail-closed semantic result:
    ``audited`` is true and ``audit_failed`` is false.  The byte envelope is
    bound to the supplied subject, stage, and fresh run nonce and is checked by
    the same decoder used by V2 audit issuance.
    """

    status, _, _ = _decode_audit_result_bytes_v2(
        payload,
        subject_digest=subject_digest,
        stage=stage,
        run_nonce=run_nonce,
    )
    return status is AuditStatus.AUDITED


def _audit_semantics(
    payload: bytes,
    raw: RawVerifierExecutionV2,
) -> tuple[AuditStatus, tuple[Any, ...], tuple[Any, ...]]:
    return _decode_audit_result_bytes_v2(
        payload,
        subject_digest=raw.subject_digest,
        stage=raw.stage,
        run_nonce=raw.nonce,
    )


def _require_scope(scope: object) -> ScopeRef:
    if type(scope) is not ScopeRef:
        raise VerificationExecutionV2Error("logical_scope must be an exact ScopeRef")
    try:
        reparsed = ScopeRef.from_dict(scope.to_dict())
    except (TypeError, ValueError) as exc:
        raise VerificationExecutionV2Error("logical_scope is not canonical") from exc
    if reparsed != scope:
        raise VerificationExecutionV2Error("logical_scope changed during validation")
    return scope


def _is_positive_validation_result(
    value: bool | str,
    protocol: ValidatorResultProtocol,
) -> bool:
    if protocol is ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED:
        return value is True
    if protocol is not ValidatorResultProtocol.CANONICAL_JSON_INLINE:
        return False
    if type(value) is not str:
        return False
    try:
        decoded = json.loads(
            value,
            object_pairs_hook=_duplicate_rejecting_object,
            parse_constant=_reject_nonfinite,
        )
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    return (
        type(decoded) is dict
        and canonical_json_bytes(decoded).decode("utf-8") == value
    )


def _derive_validation_issuance(
    *,
    raw_executions: tuple[RawVerifierExecutionV2, ...],
    active_verifiers: tuple[ActiveVerifierV2, ...],
    result_sources: tuple[VerifierResultSourceV2, ...],
    artifact: Artifact,
    logical_scope: ScopeRef,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    capability: str,
    workflow_spec: ValidatorWorkflowSpec,
    command_specs: tuple[ValidatorCommandSpec, ...],
    _archived_review: bool = False,
) -> tuple[
    ValidationRecord,
    tuple[ValidatorExecutionRecordV2, ...],
    tuple[bytes, ...],
    ValidatorEntry,
    ValidatorWorkflowSpec,
    tuple[ValidatorCommandSpec, ...],
    Artifact,
    bytes,
    bytes,
]:
    if type(raw_executions) is not tuple or not raw_executions:
        raise VerificationExecutionV2Error(
            "validation requires a nonempty exact tuple of raw executions"
        )
    if type(active_verifiers) is not tuple or len(active_verifiers) != len(raw_executions):
        raise VerificationExecutionV2Error(
            "validation requires one exact active verifier per raw execution"
        )
    if type(result_sources) is not tuple or len(result_sources) != len(raw_executions):
        raise VerificationExecutionV2Error(
            "validation requires one exact result source per raw execution"
        )
    scope = _require_scope(logical_scope)
    checked_artifact = _require_exact_model(artifact, Artifact, "artifact")
    if (
        checked_artifact.logical_scope is None
        or checked_artifact.logical_scope != scope
        or checked_artifact.domain_pack_and_version
        != scope.domain_pack_and_version
    ):
        raise VerificationExecutionV2Error(
            "validation logical scope must exactly match the Artifact scope"
        )
    entry = _entry_for(policy=policy, registry=registry, capability=capability)
    workflow, specs = _require_workflow_specs(
        workflow_spec=workflow_spec,
        command_specs=command_specs,
        entry=entry,
        audit=False,
    )
    if len(raw_executions) != len(specs):
        raise VerificationExecutionV2Error(
            "raw executions do not exactly cover the ordered workflow stages"
        )
    checked_raws: list[RawVerifierExecutionV2] = []
    checked_actives: list[ActiveVerifierV2] = []
    payloads: list[bytes] = []
    semantic_results: list[bool | str | None] = []
    stage_count = len(raw_executions)
    for index, (raw, active, source, spec) in enumerate(
        zip(raw_executions, active_verifiers, result_sources, specs, strict=True)
    ):
        if type(raw) is not RawVerifierExecutionV2:
            raise VerificationExecutionV2Error(
                "validation rejects non-V2 and structural raw execution values"
            )
        if type(active) is not ActiveVerifierV2:
            raise VerificationExecutionV2Error(
                "validation requires exact resolver-issued active verifiers"
            )
        if type(source) is not VerifierResultSourceV2:
            raise VerificationExecutionV2Error(
                "validation requires exact V2 result sources"
            )
        checked = _require_raw_authority_context(
            raw,
            active,
            policy=policy,
            registry=registry,
            entry=entry,
            archived_review=_archived_review,
        )
        if checked.subject_digest != checked_artifact.artifact_digest:
            raise VerificationExecutionV2Error(
                "raw validation subject differs from the exact Artifact"
            )
        _require_spec_run_binding(checked, source, spec)
        payload = _result_bytes(checked, source)
        semantic = _validator_semantics(
            payload,
            checked,
            final_stage=index == stage_count - 1,
            protocol=spec.result_protocol,
        )
        checked_raws.append(checked)
        checked_actives.append(active)
        payloads.append(payload)
        semantic_results.append(semantic)

    first = checked_raws[0]
    first_active = checked_actives[0]
    if len({raw.nonce for raw in checked_raws}) != stage_count:
        raise VerificationExecutionV2Error(
            "validation stages must be fresh runs with unique nonces"
        )
    if len({raw.stage for raw in checked_raws}) != stage_count:
        raise VerificationExecutionV2Error("validation stage names must be unique")
    for raw, active in zip(checked_raws, checked_actives, strict=True):
        if raw.subject_digest != first.subject_digest:
            raise VerificationExecutionV2Error(
                "validation stages are bound to different subjects"
            )
        for field in (
            "profile_digest",
            "deployment_review_digest",
            "certification_scope_digest",
        ):
            if getattr(raw, field) != getattr(first, field):
                raise VerificationExecutionV2Error(
                    f"validation stages mix authority {field} values"
                )
        if active.profile != first_active.profile:
            raise VerificationExecutionV2Error(
                "validation stages do not retain the same resolved profile"
            )

    final_result = semantic_results[-1]
    if type(final_result) not in (bool, str):
        raise VerificationExecutionV2Error(
            "final validation stage did not emit a semantic result"
        )
    if entry.supported_trust_classification in {
        TrustClassification.LEAN_NATIVE_VERIFIED,
        TrustClassification.LEAN_KERNEL_VERIFIED,
    }:
        try:
            require_lean_artifact_verifier_output(
                final_result,
                artifact=checked_artifact,
                entry=entry,
                policy=policy,
            )
        except PolicyError as exc:
            raise VerificationExecutionV2Error(
                "Lean validation result does not bind the exact Artifact, "
                "validator, toolchain, policy, and locked proof inputs"
            ) from exc
    final_spec = specs[-1]
    final_raw = checked_raws[-1]
    captured_by_path = {item.relative_path: item for item in final_raw.inputs}
    artifact_envelope = captured_by_path.get(
        final_spec.input_layout["artifact_envelope"]
    )
    artifact_payload = captured_by_path.get(
        final_spec.input_layout["artifact_payload"]
    )
    expected_artifact_envelope = canonical_json_bytes(checked_artifact.to_dict())
    if (
        artifact_envelope is None
        or artifact_envelope.payload != expected_artifact_envelope
    ):
        raise VerificationExecutionV2Error(
            "artifact_envelope bytes differ from the exact Artifact"
        )
    if (
        artifact_payload is None
        or artifact_payload.payload_digest != checked_artifact.payload_digest
        or sha256_digest(artifact_payload.payload)
        != checked_artifact.payload_digest
    ):
        raise VerificationExecutionV2Error(
            "artifact_payload bytes differ from the exact Artifact payload identity"
        )
    validation = ValidationRecord(
        artifact_digest=checked_artifact.artifact_digest,
        validator_digest=entry.validator_digest,
        logical_scope=scope,
        result=final_result,
        supported_trust_classification=entry.supported_trust_classification,
        toolchain_digest=entry.toolchain_digest,
        acceptance_policy_digest=policy.digest,
        timestamp=checked_raws[-1].authority_timestamp,
    ).with_digest()

    receipts: list[ValidatorExecutionRecordV2] = []
    for index, (raw, source, payload, semantic, spec) in enumerate(
        zip(
            checked_raws,
            result_sources,
            payloads,
            semantic_results,
            specs,
            strict=True,
        )
    ):
        input_bindings, upstream_bindings = _input_bindings_for_spec(
            raw=raw,
            spec=spec,
            prior_specs=specs[:index],
            prior_raws=tuple(checked_raws[:index]),
            prior_receipts=tuple(receipts),
            prior_payloads=tuple(payloads[:index]),
        )
        receipt = ValidatorExecutionRecordV2(
            validation_record_digest=validation.digest,
            subject_digest=raw.subject_digest,
            acceptance_policy_digest=policy.digest,
            validator_registry_digest=registry.digest,
            capability=capability,
            validator_digest=entry.validator_digest,
            validator_implementation_digest=entry.implementation_digest,
            validator_toolchain_digest=entry.toolchain_digest,
            workflow_spec_digest=workflow.digest,
            command_spec_digest=spec.digest,
            stage_implementation_digest=spec.stage_implementation_digest,
            stage_toolchain_digest=spec.stage_toolchain_digest,
            stage_index=index,
            stage_count=stage_count,
            input_bindings=input_bindings,
            upstream_execution_digests=tuple(
                previous.execution_digest for previous in receipts
            ),
            upstream_result_bindings=upstream_bindings,
            run=_run_binding(raw, archived_review=_archived_review),
            result_source=source,
            result_protocol=spec.result_protocol,
            semantic_result_digest=sha256_digest(payload),
            semantic_result_size_bytes=len(payload),
            semantic_result=semantic,
        ).with_digest()
        receipts.append(receipt)
    return (
        validation,
        tuple(receipts),
        tuple(payloads),
        entry,
        workflow,
        specs,
        checked_artifact,
        artifact_envelope.payload,
        artifact_payload.payload,
    )


def _derive_audit_issuance(
    *,
    raw_execution: RawVerifierExecutionV2,
    active_verifier: ActiveVerifierV2,
    result_source: VerifierResultSourceV2,
    audited_subject: DependencyClosure,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    capability: str,
    workflow_spec: ValidatorWorkflowSpec,
    command_spec: ValidatorCommandSpec,
    _archived_review: bool = False,
) -> tuple[
    AuditRecord,
    AuditExecutionRecordV2,
    bytes,
    ValidatorEntry,
    ValidatorWorkflowSpec,
    ValidatorCommandSpec,
    DependencyClosure,
    bytes,
]:
    if type(raw_execution) is not RawVerifierExecutionV2:
        raise VerificationExecutionV2Error(
            "audit rejects non-V2 and structural raw execution values"
        )
    if type(active_verifier) is not ActiveVerifierV2:
        raise VerificationExecutionV2Error(
            "audit requires an exact resolver-issued active verifier"
        )
    if type(result_source) is not VerifierResultSourceV2:
        raise VerificationExecutionV2Error("audit requires an exact V2 result source")
    entry = _entry_for(policy=policy, registry=registry, capability=capability)
    checked_subject = _require_exact_model(
        audited_subject, DependencyClosure, "audited_subject"
    )
    workflow, specs = _require_workflow_specs(
        workflow_spec=workflow_spec,
        command_specs=(command_spec,),
        entry=entry,
        audit=True,
    )
    spec = specs[0]
    raw = _require_raw_authority_context(
        raw_execution,
        active_verifier,
        policy=policy,
        registry=registry,
        entry=entry,
        archived_review=_archived_review,
    )
    if raw.subject_digest != checked_subject.digest:
        raise VerificationExecutionV2Error(
            "raw audit subject differs from the exact DependencyClosure"
        )
    _require_spec_run_binding(raw, result_source, spec)
    if (
        "audit_subject_envelope" not in spec.dynamic_input_roles
        or "audit_subject_envelope" not in spec.input_layout
    ):
        raise VerificationExecutionV2Error(
            "audit command spec must declare dynamic audit_subject_envelope"
        )
    captured_by_path = {item.relative_path: item for item in raw.inputs}
    subject_capture = captured_by_path.get(
        spec.input_layout["audit_subject_envelope"]
    )
    expected_subject_envelope = canonical_json_bytes(checked_subject.to_dict())
    if (
        subject_capture is None
        or subject_capture.payload != expected_subject_envelope
    ):
        raise VerificationExecutionV2Error(
            "audit_subject_envelope bytes differ from the exact DependencyClosure"
        )
    if spec.result_protocol is not ValidatorResultProtocol.CANONICAL_JSON_INLINE:
        raise VerificationExecutionV2Error(
            "V2 audit semantic records require canonical-json-inline/1"
        )
    payload = _result_bytes(raw, result_source)
    status, checks, findings = _audit_semantics(payload, raw)
    input_bindings, upstream_bindings = _input_bindings_for_spec(
        raw=raw,
        spec=spec,
        prior_specs=(),
        prior_raws=(),
        prior_receipts=(),
        prior_payloads=(),
    )
    if upstream_bindings:
        raise VerificationExecutionV2Error(
            "single-stage audit unexpectedly retained upstream bindings"
        )
    audit = AuditRecord(
        subject_digest=checked_subject.digest,
        acceptance_policy_digest=policy.digest,
        check_results=checks,
        findings=findings,
        result=status,
        auditor_digest=entry.validator_digest,
        toolchain_digest=entry.toolchain_digest,
        environment_digest=raw.environment_manifest_digest,
        timestamp=raw.authority_timestamp,
    ).with_digest()
    receipt = AuditExecutionRecordV2(
        audit_record_digest=audit.digest,
        subject_digest=raw.subject_digest,
        acceptance_policy_digest=policy.digest,
        validator_registry_digest=registry.digest,
        capability=capability,
        auditor_digest=entry.validator_digest,
        auditor_implementation_digest=entry.implementation_digest,
        auditor_toolchain_digest=entry.toolchain_digest,
        workflow_spec_digest=workflow.digest,
        command_spec_digest=spec.digest,
        stage_implementation_digest=spec.stage_implementation_digest,
        stage_toolchain_digest=spec.stage_toolchain_digest,
        input_bindings=input_bindings,
        run=_run_binding(raw, archived_review=_archived_review),
        result_source=result_source,
        result_protocol=spec.result_protocol,
        semantic_result_digest=sha256_digest(payload),
        semantic_result_size_bytes=len(payload),
        audit_result=status,
        check_results=checks,
        findings=findings,
    ).with_digest()
    return (
        audit,
        receipt,
        payload,
        entry,
        workflow,
        spec,
        checked_subject,
        subject_capture.payload,
    )


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class ValidationExecutionIssuanceV2:
    """Factory-issued semantic validation plus every retained stage run."""

    validation_record: ValidationRecord
    execution_records: tuple[ValidatorExecutionRecordV2, ...]
    raw_executions: tuple[RawVerifierExecutionV2, ...]
    active_verifiers: tuple[ActiveVerifierV2, ...]
    result_sources: tuple[VerifierResultSourceV2, ...]
    semantic_result_bytes: tuple[bytes, ...]
    artifact: Artifact
    artifact_envelope_bytes: bytes
    artifact_payload_bytes: bytes
    logical_scope: ScopeRef
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ValidatorEntry
    workflow_spec: ValidatorWorkflowSpec
    command_specs: tuple[ValidatorCommandSpec, ...]
    capability: str

    def __init__(
        self,
        *,
        _factory_token: object,
        validation_record: ValidationRecord,
        execution_records: tuple[ValidatorExecutionRecordV2, ...],
        raw_executions: tuple[RawVerifierExecutionV2, ...],
        active_verifiers: tuple[ActiveVerifierV2, ...],
        result_sources: tuple[VerifierResultSourceV2, ...],
        semantic_result_bytes: tuple[bytes, ...],
        artifact: Artifact,
        artifact_envelope_bytes: bytes,
        artifact_payload_bytes: bytes,
        logical_scope: ScopeRef,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ValidatorEntry,
        workflow_spec: ValidatorWorkflowSpec,
        command_specs: tuple[ValidatorCommandSpec, ...],
        capability: str,
    ) -> None:
        if _factory_token is not _VALIDATION_ISSUANCE_TOKEN:
            raise TypeError(
                "ValidationExecutionIssuanceV2 can only be created by its V2 factory"
            )
        for name, value in locals().items():
            if name not in {"self", "_factory_token"}:
                object.__setattr__(self, name, value)

    def snapshot(self) -> "ValidationExecutionSnapshotV2":
        return ValidationExecutionSnapshotV2.from_issuances((self,))


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class AuditExecutionIssuanceV2:
    """Factory-issued AuditRecord plus the retained auditor execution."""

    audit_record: AuditRecord
    execution_record: AuditExecutionRecordV2
    raw_execution: RawVerifierExecutionV2
    active_verifier: ActiveVerifierV2
    result_source: VerifierResultSourceV2
    semantic_result_bytes: bytes
    audited_subject: DependencyClosure
    audited_subject_envelope_bytes: bytes
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ValidatorEntry
    workflow_spec: ValidatorWorkflowSpec
    command_spec: ValidatorCommandSpec
    capability: str

    def __init__(
        self,
        *,
        _factory_token: object,
        audit_record: AuditRecord,
        execution_record: AuditExecutionRecordV2,
        raw_execution: RawVerifierExecutionV2,
        active_verifier: ActiveVerifierV2,
        result_source: VerifierResultSourceV2,
        semantic_result_bytes: bytes,
        audited_subject: DependencyClosure,
        audited_subject_envelope_bytes: bytes,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ValidatorEntry,
        workflow_spec: ValidatorWorkflowSpec,
        command_spec: ValidatorCommandSpec,
        capability: str,
    ) -> None:
        if _factory_token is not _AUDIT_ISSUANCE_TOKEN:
            raise TypeError(
                "AuditExecutionIssuanceV2 can only be created by its V2 factory"
            )
        for name, value in locals().items():
            if name not in {"self", "_factory_token"}:
                object.__setattr__(self, name, value)

    def snapshot(self) -> "AuditExecutionSnapshotV2":
        return AuditExecutionSnapshotV2.from_issuances((self,))


@dataclass(frozen=True, slots=True)
class _ValidationIssuanceSeal:
    reference: weakref.ReferenceType[ValidationExecutionIssuanceV2]
    validation_record: ValidationRecord
    execution_records: tuple[ValidatorExecutionRecordV2, ...]
    raw_executions: tuple[RawVerifierExecutionV2, ...]
    active_verifiers: tuple[ActiveVerifierV2, ...]
    result_sources: tuple[VerifierResultSourceV2, ...]
    semantic_result_bytes: tuple[bytes, ...]
    artifact: Artifact
    artifact_envelope_bytes: bytes
    artifact_payload_bytes: bytes
    logical_scope: ScopeRef
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ValidatorEntry
    workflow_spec: ValidatorWorkflowSpec
    command_specs: tuple[ValidatorCommandSpec, ...]
    capability: str
    content_digest: str


@dataclass(frozen=True, slots=True)
class _AuditIssuanceSeal:
    reference: weakref.ReferenceType[AuditExecutionIssuanceV2]
    audit_record: AuditRecord
    execution_record: AuditExecutionRecordV2
    raw_execution: RawVerifierExecutionV2
    active_verifier: ActiveVerifierV2
    result_source: VerifierResultSourceV2
    semantic_result_bytes: bytes
    audited_subject: DependencyClosure
    audited_subject_envelope_bytes: bytes
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ValidatorEntry
    workflow_spec: ValidatorWorkflowSpec
    command_spec: ValidatorCommandSpec
    capability: str
    content_digest: str


_VALIDATION_ISSUANCE_LOCK = threading.Lock()
_VALIDATION_ISSUANCES: dict[int, _ValidationIssuanceSeal] = {}
_AUDIT_ISSUANCE_LOCK = threading.Lock()
_AUDIT_ISSUANCES: dict[int, _AuditIssuanceSeal] = {}


def _validation_issuance_content_digest(
    issuance: ValidationExecutionIssuanceV2,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.validation-execution-issuance-seal/3",
                "validation_record": issuance.validation_record.to_dict(),
                "execution_records": [
                    item.to_dict() for item in issuance.execution_records
                ],
                "raw_execution_digests": [
                    item.snapshot_digest for item in issuance.raw_executions
                ],
                "active_profile_digests": [
                    item.profile.profile_digest for item in issuance.active_verifiers
                ],
                "active_approval_digests": [
                    item.approval.approval_digest
                    for item in issuance.active_verifiers
                ],
                "result_sources": [
                    item.to_dict() for item in issuance.result_sources
                ],
                "semantic_result_digests": [
                    sha256_digest(item) for item in issuance.semantic_result_bytes
                ],
                "artifact": issuance.artifact.to_dict(),
                "artifact_envelope_digest": sha256_digest(
                    issuance.artifact_envelope_bytes
                ),
                "artifact_payload_digest": sha256_digest(
                    issuance.artifact_payload_bytes
                ),
                "logical_scope": issuance.logical_scope.to_dict(),
                "policy": issuance.policy.to_dict(),
                "registry": issuance.registry.to_dict(),
                "entry": issuance.entry.to_dict(),
                "workflow_spec": issuance.workflow_spec.to_dict(),
                "command_specs": [
                    item.to_dict() for item in issuance.command_specs
                ],
                "capability": issuance.capability,
            }
        )
    )


def _audit_issuance_content_digest(issuance: AuditExecutionIssuanceV2) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.audit-execution-issuance-seal/3",
                "audit_record": issuance.audit_record.to_dict(),
                "execution_record": issuance.execution_record.to_dict(),
                "raw_execution_digest": issuance.raw_execution.snapshot_digest,
                "active_profile_digest": issuance.active_verifier.profile.profile_digest,
                "active_approval_digest": (
                    issuance.active_verifier.approval.approval_digest
                ),
                "result_source": issuance.result_source.to_dict(),
                "semantic_result_digest": sha256_digest(
                    issuance.semantic_result_bytes
                ),
                "audited_subject": issuance.audited_subject.to_dict(),
                "audited_subject_envelope_digest": sha256_digest(
                    issuance.audited_subject_envelope_bytes
                ),
                "policy": issuance.policy.to_dict(),
                "registry": issuance.registry.to_dict(),
                "entry": issuance.entry.to_dict(),
                "workflow_spec": issuance.workflow_spec.to_dict(),
                "command_spec": issuance.command_spec.to_dict(),
                "capability": issuance.capability,
            }
        )
    )


def _register_validation_issuance(
    issuance: ValidationExecutionIssuanceV2,
) -> ValidationExecutionIssuanceV2:
    identity = id(issuance)

    def discard(reference: weakref.ReferenceType[ValidationExecutionIssuanceV2]) -> None:
        with _VALIDATION_ISSUANCE_LOCK:
            current = _VALIDATION_ISSUANCES.get(identity)
            if current is not None and current.reference is reference:
                del _VALIDATION_ISSUANCES[identity]

    reference = weakref.ref(issuance, discard)
    seal = _ValidationIssuanceSeal(
        reference=reference,
        validation_record=issuance.validation_record,
        execution_records=issuance.execution_records,
        raw_executions=issuance.raw_executions,
        active_verifiers=issuance.active_verifiers,
        result_sources=issuance.result_sources,
        semantic_result_bytes=issuance.semantic_result_bytes,
        artifact=issuance.artifact,
        artifact_envelope_bytes=issuance.artifact_envelope_bytes,
        artifact_payload_bytes=issuance.artifact_payload_bytes,
        logical_scope=issuance.logical_scope,
        policy=issuance.policy,
        registry=issuance.registry,
        entry=issuance.entry,
        workflow_spec=issuance.workflow_spec,
        command_specs=issuance.command_specs,
        capability=issuance.capability,
        content_digest=_validation_issuance_content_digest(issuance),
    )
    with _VALIDATION_ISSUANCE_LOCK:
        if identity in _VALIDATION_ISSUANCES:
            raise VerificationExecutionV2Error("validation issuance identity collision")
        _VALIDATION_ISSUANCES[identity] = seal
    return issuance


def _register_audit_issuance(
    issuance: AuditExecutionIssuanceV2,
) -> AuditExecutionIssuanceV2:
    identity = id(issuance)

    def discard(reference: weakref.ReferenceType[AuditExecutionIssuanceV2]) -> None:
        with _AUDIT_ISSUANCE_LOCK:
            current = _AUDIT_ISSUANCES.get(identity)
            if current is not None and current.reference is reference:
                del _AUDIT_ISSUANCES[identity]

    reference = weakref.ref(issuance, discard)
    seal = _AuditIssuanceSeal(
        reference=reference,
        audit_record=issuance.audit_record,
        execution_record=issuance.execution_record,
        raw_execution=issuance.raw_execution,
        active_verifier=issuance.active_verifier,
        result_source=issuance.result_source,
        semantic_result_bytes=issuance.semantic_result_bytes,
        audited_subject=issuance.audited_subject,
        audited_subject_envelope_bytes=issuance.audited_subject_envelope_bytes,
        policy=issuance.policy,
        registry=issuance.registry,
        entry=issuance.entry,
        workflow_spec=issuance.workflow_spec,
        command_spec=issuance.command_spec,
        capability=issuance.capability,
        content_digest=_audit_issuance_content_digest(issuance),
    )
    with _AUDIT_ISSUANCE_LOCK:
        if identity in _AUDIT_ISSUANCES:
            raise VerificationExecutionV2Error("audit issuance identity collision")
        _AUDIT_ISSUANCES[identity] = seal
    return issuance


def _require_validation_issuance(
    candidate: object,
) -> ValidationExecutionIssuanceV2:
    if type(candidate) is not ValidationExecutionIssuanceV2:
        raise VerificationExecutionV2Error(
            "validation snapshot entry is not a V2 factory issuance"
        )
    with _VALIDATION_ISSUANCE_LOCK:
        seal = _VALIDATION_ISSUANCES.get(id(candidate))
    if seal is None or seal.reference() is not candidate:
        raise VerificationExecutionV2Error(
            "validation issuance identity was not issued by the V2 factory"
        )
    exact_fields = (
        "validation_record",
        "execution_records",
        "raw_executions",
        "active_verifiers",
        "result_sources",
        "semantic_result_bytes",
        "artifact",
        "artifact_envelope_bytes",
        "artifact_payload_bytes",
        "logical_scope",
        "policy",
        "registry",
        "entry",
        "workflow_spec",
        "command_specs",
    )
    for field in exact_fields:
        if getattr(candidate, field) is not getattr(seal, field):
            raise VerificationExecutionV2Error(
                f"factory-issued validation {field} identity was mutated"
            )
    if type(candidate.capability) is not str or candidate.capability != seal.capability:
        raise VerificationExecutionV2Error(
            "factory-issued validation capability was mutated"
        )
    if _validation_issuance_content_digest(candidate) != seal.content_digest:
        raise VerificationExecutionV2Error(
            "factory-issued validation content was mutated"
        )
    (
        derived_record,
        derived_receipts,
        derived_payloads,
        derived_entry,
        derived_workflow,
        derived_specs,
        derived_artifact,
        derived_artifact_envelope,
        derived_artifact_payload,
    ) = (
        _derive_validation_issuance(
            raw_executions=candidate.raw_executions,
            active_verifiers=candidate.active_verifiers,
            result_sources=candidate.result_sources,
            artifact=candidate.artifact,
            logical_scope=candidate.logical_scope,
            policy=candidate.policy,
            registry=candidate.registry,
            capability=candidate.capability,
            workflow_spec=candidate.workflow_spec,
            command_specs=candidate.command_specs,
        )
    )
    if (
        candidate.validation_record != derived_record
        or candidate.execution_records != derived_receipts
        or candidate.semantic_result_bytes != derived_payloads
        or candidate.entry != derived_entry
        or candidate.workflow_spec != derived_workflow
        or candidate.command_specs != derived_specs
        or candidate.artifact != derived_artifact
        or candidate.artifact_envelope_bytes != derived_artifact_envelope
        or candidate.artifact_payload_bytes != derived_artifact_payload
    ):
        raise VerificationExecutionV2Error(
            "factory-issued validation differs from retained raw execution"
        )
    return candidate


def _require_audit_issuance(candidate: object) -> AuditExecutionIssuanceV2:
    if type(candidate) is not AuditExecutionIssuanceV2:
        raise VerificationExecutionV2Error(
            "audit snapshot entry is not a V2 factory issuance"
        )
    with _AUDIT_ISSUANCE_LOCK:
        seal = _AUDIT_ISSUANCES.get(id(candidate))
    if seal is None or seal.reference() is not candidate:
        raise VerificationExecutionV2Error(
            "audit issuance identity was not issued by the V2 factory"
        )
    exact_fields = (
        "audit_record",
        "execution_record",
        "raw_execution",
        "active_verifier",
        "result_source",
        "semantic_result_bytes",
        "audited_subject",
        "audited_subject_envelope_bytes",
        "policy",
        "registry",
        "entry",
        "workflow_spec",
        "command_spec",
    )
    for field in exact_fields:
        if getattr(candidate, field) is not getattr(seal, field):
            raise VerificationExecutionV2Error(
                f"factory-issued audit {field} identity was mutated"
            )
    if type(candidate.capability) is not str or candidate.capability != seal.capability:
        raise VerificationExecutionV2Error("factory-issued audit capability was mutated")
    if _audit_issuance_content_digest(candidate) != seal.content_digest:
        raise VerificationExecutionV2Error("factory-issued audit content was mutated")
    (
        derived_record,
        derived_receipt,
        derived_payload,
        derived_entry,
        derived_workflow,
        derived_spec,
        derived_subject,
        derived_subject_envelope,
    ) = (
        _derive_audit_issuance(
            raw_execution=candidate.raw_execution,
            active_verifier=candidate.active_verifier,
            result_source=candidate.result_source,
            audited_subject=candidate.audited_subject,
            policy=candidate.policy,
            registry=candidate.registry,
            capability=candidate.capability,
            workflow_spec=candidate.workflow_spec,
            command_spec=candidate.command_spec,
        )
    )
    if (
        candidate.audit_record != derived_record
        or candidate.execution_record != derived_receipt
        or candidate.semantic_result_bytes != derived_payload
        or candidate.entry != derived_entry
        or candidate.workflow_spec != derived_workflow
        or candidate.command_spec != derived_spec
        or candidate.audited_subject != derived_subject
        or candidate.audited_subject_envelope_bytes != derived_subject_envelope
    ):
        raise VerificationExecutionV2Error(
            "factory-issued audit differs from retained raw execution"
        )
    return candidate


def issue_validation_execution_v2(
    *,
    raw_executions: tuple[RawVerifierExecutionV2, ...],
    active_verifiers: tuple[ActiveVerifierV2, ...],
    result_sources: tuple[VerifierResultSourceV2, ...],
    artifact: Artifact,
    logical_scope: ScopeRef,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    capability: str,
    workflow_spec: ValidatorWorkflowSpec,
    command_specs: tuple[ValidatorCommandSpec, ...],
) -> ValidationExecutionIssuanceV2:
    """Issue a ValidationRecord and ordered V2 receipts from fresh raw runs.

    Different stages may use different approvals because each approval binds
    one exact run configuration.  They must nevertheless share the exact
    profile, reviewed deployment, scope, subject, policy, and registry.
    """

    (
        record,
        receipts,
        payloads,
        entry,
        workflow,
        specs,
        checked_artifact,
        artifact_envelope,
        artifact_payload,
    ) = _derive_validation_issuance(
        raw_executions=raw_executions,
        active_verifiers=active_verifiers,
        result_sources=result_sources,
        artifact=artifact,
        logical_scope=logical_scope,
        policy=policy,
        registry=registry,
        capability=capability,
        workflow_spec=workflow_spec,
        command_specs=command_specs,
    )
    issuance = ValidationExecutionIssuanceV2(
        _factory_token=_VALIDATION_ISSUANCE_TOKEN,
        validation_record=record,
        execution_records=receipts,
        raw_executions=raw_executions,
        active_verifiers=active_verifiers,
        result_sources=result_sources,
        semantic_result_bytes=payloads,
        artifact=checked_artifact,
        artifact_envelope_bytes=artifact_envelope,
        artifact_payload_bytes=artifact_payload,
        logical_scope=logical_scope,
        policy=policy,
        registry=registry,
        entry=entry,
        workflow_spec=workflow,
        command_specs=specs,
        capability=capability,
    )
    _register_validation_issuance(issuance)
    return _require_validation_issuance(issuance)


def issue_audit_execution_v2(
    *,
    raw_execution: RawVerifierExecutionV2,
    active_verifier: ActiveVerifierV2,
    result_source: VerifierResultSourceV2,
    audited_subject: DependencyClosure,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    workflow_spec: ValidatorWorkflowSpec,
    command_spec: ValidatorCommandSpec,
    capability: str = "core.audit.dependency",
) -> AuditExecutionIssuanceV2:
    """Issue an AuditRecord only from one exact retained auditor execution."""

    (
        record,
        receipt,
        payload,
        entry,
        workflow,
        spec,
        checked_subject,
        subject_envelope,
    ) = _derive_audit_issuance(
        raw_execution=raw_execution,
        active_verifier=active_verifier,
        result_source=result_source,
        audited_subject=audited_subject,
        policy=policy,
        registry=registry,
        capability=capability,
        workflow_spec=workflow_spec,
        command_spec=command_spec,
    )
    issuance = AuditExecutionIssuanceV2(
        _factory_token=_AUDIT_ISSUANCE_TOKEN,
        audit_record=record,
        execution_record=receipt,
        raw_execution=raw_execution,
        active_verifier=active_verifier,
        result_source=result_source,
        semantic_result_bytes=payload,
        audited_subject=checked_subject,
        audited_subject_envelope_bytes=subject_envelope,
        policy=policy,
        registry=registry,
        entry=entry,
        workflow_spec=workflow,
        command_spec=spec,
        capability=capability,
    )
    _register_audit_issuance(issuance)
    return _require_audit_issuance(issuance)


@dataclass(frozen=True, slots=True)
class _ValidationSnapshotSeal:
    reference: weakref.ReferenceType[ValidationExecutionSnapshotV2]
    issuances: Mapping[str, ValidationExecutionIssuanceV2]


@dataclass(frozen=True, slots=True)
class _AuditSnapshotSeal:
    reference: weakref.ReferenceType[AuditExecutionSnapshotV2]
    issuances: Mapping[str, AuditExecutionIssuanceV2]


_VALIDATION_SNAPSHOT_LOCK = threading.Lock()
_VALIDATION_SNAPSHOTS: dict[int, _ValidationSnapshotSeal] = {}
_AUDIT_SNAPSHOT_LOCK = threading.Lock()
_AUDIT_SNAPSHOTS: dict[int, _AuditSnapshotSeal] = {}


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class ValidationExecutionSnapshotV2:
    """Identity-sealed resolver for retained V2 validator-stage evidence."""

    _issuances: Mapping[str, ValidationExecutionIssuanceV2]

    def __init__(
        self,
        *,
        _factory_token: object,
        issuances: Mapping[str, ValidationExecutionIssuanceV2],
    ) -> None:
        if _factory_token is not _VALIDATION_SNAPSHOT_TOKEN:
            raise TypeError(
                "ValidationExecutionSnapshotV2 requires factory-issued evidence"
            )
        object.__setattr__(self, "_issuances", MappingProxyType(dict(issuances)))

    @classmethod
    def from_issuances(
        cls,
        issuances: Iterable[ValidationExecutionIssuanceV2],
    ) -> "ValidationExecutionSnapshotV2":
        if isinstance(issuances, (str, bytes, Mapping)):
            raise TypeError("validation issuances must be an iterable")
        try:
            materialized = tuple(issuances)
        except TypeError as exc:
            raise TypeError("validation issuances must be iterable") from exc
        indexed: dict[str, ValidationExecutionIssuanceV2] = {}
        raw_digests: set[str] = set()
        for issuance in materialized:
            checked = _require_validation_issuance(issuance)
            key = checked.validation_record.digest
            if key in indexed:
                raise VerificationExecutionV2Error(
                    "a ValidationRecord has more than one V2 issuance"
                )
            for raw in checked.raw_executions:
                if raw.snapshot_digest in raw_digests:
                    raise VerificationExecutionV2Error(
                        "one raw run cannot support multiple validation issuances"
                    )
                raw_digests.add(raw.snapshot_digest)
            indexed[key] = checked
        snapshot = cls(
            _factory_token=_VALIDATION_SNAPSHOT_TOKEN,
            issuances=indexed,
        )
        return _register_validation_snapshot(snapshot)

    def executions_for(
        self, validation_record_digest: str
    ) -> tuple[ValidatorExecutionRecordV2, ...]:
        _require_validation_snapshot(self)
        digest = _require_digest(
            validation_record_digest, field="validation_record_digest"
        )
        issuance = self._issuances.get(digest)
        if issuance is None:
            return ()
        return _require_validation_issuance(issuance).execution_records

    def result_bytes(self, execution: ValidatorExecutionRecordV2) -> bytes:
        _require_validation_snapshot(self)
        if type(execution) is not ValidatorExecutionRecordV2:
            raise VerificationExecutionV2Error(
                "V2 validation snapshot rejects V1 or structural execution records"
            )
        execution.require_valid_digest()
        for issuance in self._issuances.values():
            checked = _require_validation_issuance(issuance)
            for record, payload in zip(
                checked.execution_records,
                checked.semantic_result_bytes,
                strict=True,
            ):
                if record.execution_digest == execution.execution_digest:
                    if record != execution:
                        raise VerificationExecutionV2Error(
                            "validation execution identity has conflicting content"
                        )
                    return payload
        raise VerificationExecutionV2Error(
            "validation execution has no retained semantic-result bytes"
        )

    def require_chain(
        self,
        record: ValidationRecord,
        *,
        artifact: Artifact,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        expected_execution_digests: tuple[str, ...],
        profile_digest: str,
        approval_digests: tuple[str, ...],
        run_configuration_digests: tuple[str, ...],
    ) -> tuple[ValidatorExecutionRecordV2, ...]:
        """Resolve one exact affirmative chain; this does not close a claim."""

        _require_validation_snapshot(self)
        checked_record = _require_exact_model(record, ValidationRecord, "validation record")
        checked_artifact = _require_exact_model(artifact, Artifact, "artifact")
        expected_profile = _require_digest(profile_digest, field="profile_digest")
        expected_receipts = _require_digest_tuple(
            expected_execution_digests, field="expected_execution_digests"
        )
        expected_approvals = _require_digest_tuple(
            approval_digests, field="approval_digests"
        )
        expected_configs = _require_digest_tuple(
            run_configuration_digests, field="run_configuration_digests"
        )
        if not expected_receipts:
            raise VerificationExecutionV2Error(
                "V2 validation resolution requires explicit execution digests"
            )
        entry = _entry_for(policy=policy, registry=registry, capability=capability)
        issuance = self._issuances.get(checked_record.digest)
        if issuance is None:
            raise VerificationExecutionV2Error(
                "ValidationRecord has no retained V2 execution issuance"
            )
        checked = _require_validation_issuance(issuance)
        receipts = checked.execution_records
        if checked.validation_record != checked_record:
            raise VerificationExecutionV2Error(
                "V2 issuance retained a different ValidationRecord"
            )
        if (
            checked.artifact is not checked_artifact
            or checked_record.artifact_digest != checked_artifact.artifact_digest
            or checked_record.acceptance_policy_digest != policy.digest
            or checked_record.validator_digest != entry.validator_digest
            or checked_record.toolchain_digest != entry.toolchain_digest
            or checked.entry != entry
            or checked.capability != capability
        ):
            raise VerificationExecutionV2Error(
                "ValidationRecord differs from its V2 policy, Artifact, or validator"
            )
        if not _is_positive_validation_result(
            checked_record.result,
            checked.command_specs[-1].result_protocol,
        ):
            raise VerificationExecutionV2Error(
                "validation semantic result is not affirmative"
            )
        actual_receipts = tuple(item.execution_digest for item in receipts)
        actual_profiles = tuple(item.run.profile_digest for item in receipts)
        actual_approvals = tuple(item.run.approval_digest for item in receipts)
        actual_configs = tuple(item.run.run_configuration_digest for item in receipts)
        if actual_receipts != expected_receipts:
            raise VerificationExecutionV2Error(
                "validation execution digests differ from the expected chain"
            )
        if any(value != expected_profile for value in actual_profiles):
            raise VerificationExecutionV2Error(
                "validation chain differs from the expected verifier profile"
            )
        if actual_approvals != expected_approvals:
            raise VerificationExecutionV2Error(
                "validation chain differs from the expected approval sequence"
            )
        if actual_configs != expected_configs:
            raise VerificationExecutionV2Error(
                "validation chain differs from the expected run configurations"
            )
        if not (
            len(receipts)
            == len(expected_approvals)
            == len(expected_configs)
        ):
            raise VerificationExecutionV2Error(
                "validation chain binding arrays have inconsistent lengths"
            )
        return receipts


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class AuditExecutionSnapshotV2:
    """Identity-sealed resolver requiring actual retained auditor execution."""

    _issuances: Mapping[str, AuditExecutionIssuanceV2]

    def __init__(
        self,
        *,
        _factory_token: object,
        issuances: Mapping[str, AuditExecutionIssuanceV2],
    ) -> None:
        if _factory_token is not _AUDIT_SNAPSHOT_TOKEN:
            raise TypeError("AuditExecutionSnapshotV2 requires factory-issued evidence")
        object.__setattr__(self, "_issuances", MappingProxyType(dict(issuances)))

    @classmethod
    def from_issuances(
        cls,
        issuances: Iterable[AuditExecutionIssuanceV2],
    ) -> "AuditExecutionSnapshotV2":
        if isinstance(issuances, (str, bytes, Mapping)):
            raise TypeError("audit issuances must be an iterable")
        try:
            materialized = tuple(issuances)
        except TypeError as exc:
            raise TypeError("audit issuances must be iterable") from exc
        indexed: dict[str, AuditExecutionIssuanceV2] = {}
        raw_digests: set[str] = set()
        for issuance in materialized:
            checked = _require_audit_issuance(issuance)
            key = checked.audit_record.digest
            if key in indexed:
                raise VerificationExecutionV2Error(
                    "an AuditRecord has more than one V2 issuance"
                )
            if checked.raw_execution.snapshot_digest in raw_digests:
                raise VerificationExecutionV2Error(
                    "one raw run cannot support multiple audit issuances"
                )
            raw_digests.add(checked.raw_execution.snapshot_digest)
            indexed[key] = checked
        snapshot = cls(_factory_token=_AUDIT_SNAPSHOT_TOKEN, issuances=indexed)
        return _register_audit_snapshot(snapshot)

    def execution_for(self, audit_record_digest: str) -> AuditExecutionRecordV2 | None:
        _require_audit_snapshot(self)
        digest = _require_digest(audit_record_digest, field="audit_record_digest")
        issuance = self._issuances.get(digest)
        if issuance is None:
            return None
        return _require_audit_issuance(issuance).execution_record

    def result_bytes(self, execution: AuditExecutionRecordV2) -> bytes:
        _require_audit_snapshot(self)
        if type(execution) is not AuditExecutionRecordV2:
            raise VerificationExecutionV2Error(
                "V2 audit snapshot rejects V1 or structural execution records"
            )
        execution.require_valid_digest()
        for issuance in self._issuances.values():
            checked = _require_audit_issuance(issuance)
            if checked.execution_record.execution_digest == execution.execution_digest:
                if checked.execution_record != execution:
                    raise VerificationExecutionV2Error(
                        "audit execution identity has conflicting content"
                    )
                return checked.semantic_result_bytes
        raise VerificationExecutionV2Error(
            "audit execution has no retained semantic-result bytes"
        )

    def require_execution(
        self,
        record: AuditRecord,
        *,
        audited_subject: DependencyClosure,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        expected_execution_digest: str,
        profile_digest: str,
        approval_digest: str,
        run_configuration_digest: str,
    ) -> AuditExecutionRecordV2:
        """Resolve one exact passing audit; this does not close a claim."""

        _require_audit_snapshot(self)
        checked_record = _require_exact_model(record, AuditRecord, "audit record")
        checked_subject = _require_exact_model(
            audited_subject, DependencyClosure, "audited_subject"
        )
        expected_execution = _require_digest(
            expected_execution_digest, field="expected_execution_digest"
        )
        expected_profile = _require_digest(profile_digest, field="profile_digest")
        expected_approval = _require_digest(
            approval_digest, field="approval_digest"
        )
        expected_config = _require_digest(
            run_configuration_digest, field="run_configuration_digest"
        )
        entry = _entry_for(policy=policy, registry=registry, capability=capability)
        issuance = self._issuances.get(checked_record.digest)
        if issuance is None:
            raise VerificationExecutionV2Error(
                "AuditRecord has no retained V2 auditor execution"
            )
        checked = _require_audit_issuance(issuance)
        receipt = checked.execution_record
        if checked.audit_record != checked_record:
            raise VerificationExecutionV2Error(
                "V2 issuance retained a different AuditRecord"
            )
        if (
            checked.audited_subject is not checked_subject
            or checked_record.subject_digest != checked_subject.digest
            or checked_record.acceptance_policy_digest != policy.digest
            or checked_record.auditor_digest != entry.validator_digest
            or checked_record.toolchain_digest != entry.toolchain_digest
            or checked.entry != entry
            or checked.capability != capability
        ):
            raise VerificationExecutionV2Error(
                "AuditRecord differs from its V2 policy, audited subject, or auditor"
            )
        _require_audit_semantics(
            checked_record.result,
            checked_record.check_results,
            checked_record.findings,
        )
        if checked_record.result is not AuditStatus.AUDITED:
            raise VerificationExecutionV2Error("audit semantic result did not pass")
        expected = (
            expected_execution,
            expected_profile,
            expected_approval,
            expected_config,
        )
        actual = (
            receipt.execution_digest,
            receipt.run.profile_digest,
            receipt.run.approval_digest,
            receipt.run.run_configuration_digest,
        )
        if actual != expected:
            raise VerificationExecutionV2Error(
                "audit execution differs from its expected receipt or authority chain"
            )
        return receipt


def _register_validation_snapshot(
    snapshot: ValidationExecutionSnapshotV2,
) -> ValidationExecutionSnapshotV2:
    identity = id(snapshot)

    def discard(reference: weakref.ReferenceType[ValidationExecutionSnapshotV2]) -> None:
        with _VALIDATION_SNAPSHOT_LOCK:
            current = _VALIDATION_SNAPSHOTS.get(identity)
            if current is not None and current.reference is reference:
                del _VALIDATION_SNAPSHOTS[identity]

    reference = weakref.ref(snapshot, discard)
    seal = _ValidationSnapshotSeal(
        reference=reference,
        issuances=snapshot._issuances,
    )
    with _VALIDATION_SNAPSHOT_LOCK:
        if identity in _VALIDATION_SNAPSHOTS:
            raise VerificationExecutionV2Error("validation snapshot identity collision")
        _VALIDATION_SNAPSHOTS[identity] = seal
    return snapshot


def _register_audit_snapshot(snapshot: AuditExecutionSnapshotV2) -> AuditExecutionSnapshotV2:
    identity = id(snapshot)

    def discard(reference: weakref.ReferenceType[AuditExecutionSnapshotV2]) -> None:
        with _AUDIT_SNAPSHOT_LOCK:
            current = _AUDIT_SNAPSHOTS.get(identity)
            if current is not None and current.reference is reference:
                del _AUDIT_SNAPSHOTS[identity]

    reference = weakref.ref(snapshot, discard)
    seal = _AuditSnapshotSeal(reference=reference, issuances=snapshot._issuances)
    with _AUDIT_SNAPSHOT_LOCK:
        if identity in _AUDIT_SNAPSHOTS:
            raise VerificationExecutionV2Error("audit snapshot identity collision")
        _AUDIT_SNAPSHOTS[identity] = seal
    return snapshot


def _require_validation_snapshot(candidate: object) -> ValidationExecutionSnapshotV2:
    if type(candidate) is not ValidationExecutionSnapshotV2:
        raise VerificationExecutionV2Error(
            "V2 validation requires an exact factory-issued V2 snapshot"
        )
    with _VALIDATION_SNAPSHOT_LOCK:
        seal = _VALIDATION_SNAPSHOTS.get(id(candidate))
    if seal is None or seal.reference() is not candidate:
        raise VerificationExecutionV2Error(
            "validation snapshot identity was not issued by its V2 factory"
        )
    if candidate._issuances is not seal.issuances:
        raise VerificationExecutionV2Error("validation snapshot mapping was mutated")
    for issuance in candidate._issuances.values():
        _require_validation_issuance(issuance)
    return candidate


def _require_audit_snapshot(candidate: object) -> AuditExecutionSnapshotV2:
    if type(candidate) is not AuditExecutionSnapshotV2:
        raise VerificationExecutionV2Error(
            "V2 audit requires an exact factory-issued V2 snapshot"
        )
    with _AUDIT_SNAPSHOT_LOCK:
        seal = _AUDIT_SNAPSHOTS.get(id(candidate))
    if seal is None or seal.reference() is not candidate:
        raise VerificationExecutionV2Error(
            "audit snapshot identity was not issued by its V2 factory"
        )
    if candidate._issuances is not seal.issuances:
        raise VerificationExecutionV2Error("audit snapshot mapping was mutated")
    for issuance in candidate._issuances.values():
        _require_audit_issuance(issuance)
    return candidate


def require_validation_execution_v2(
    record: ValidationRecord,
    *,
    execution_resolver: ValidationExecutionSnapshotV2,
    **bindings: Any,
) -> tuple[ValidatorExecutionRecordV2, ...]:
    """Exact-type adapter intended for a future V2 closure gate."""

    if type(execution_resolver) is not ValidationExecutionSnapshotV2:
        raise VerificationExecutionV2Error(
            "V2 validation rejects V1 and structural execution resolvers"
        )
    return execution_resolver.require_chain(record, **bindings)


def require_audit_execution_v2(
    record: AuditRecord,
    *,
    execution_resolver: AuditExecutionSnapshotV2,
    **bindings: Any,
) -> AuditExecutionRecordV2:
    """Exact-type adapter intended for a future V2 closure gate."""

    if type(execution_resolver) is not AuditExecutionSnapshotV2:
        raise VerificationExecutionV2Error(
            "V2 audit rejects V1 and structural execution resolvers"
        )
    return execution_resolver.require_execution(record, **bindings)


__all__ = [
    "AUDIT_EXECUTION_RECORD_V2",
    "AUDIT_RESULT_RECORD_V2",
    "VALIDATOR_EXECUTION_RECORD_V2",
    "VALIDATOR_RESULT_RECORD_V2",
    "VERIFICATION_EXECUTION_GENERATION_V2",
    "VERIFICATION_EXECUTION_V2_ISSUER_PROFILE",
    "AuditExecutionIssuanceV2",
    "AuditExecutionRecordV2",
    "AuditExecutionSnapshotV2",
    "ValidationExecutionIssuanceV2",
    "ValidationExecutionSnapshotV2",
    "ValidatorExecutionRecordV2",
    "VerifierFileIdentityV2",
    "VerifierInputBindingV2",
    "VerifierInputSourceV2",
    "VerifierResultChannelV2",
    "VerifierResultSourceV2",
    "VerifierRunBindingV2",
    "VerifierUpstreamResultBindingV2",
    "VerificationExecutionV2Error",
    "issue_audit_execution_v2",
    "issue_validation_execution_v2",
    "review_audit_result_bytes_v2",
    "review_validator_result_bytes_v2",
    "require_audit_execution_v2",
    "require_validation_execution_v2",
    "verification_execution_v2_implementation_digest",
]
