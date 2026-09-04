"""Immutable Phase-1 ProofGraph records.

The dataclasses in this module are deliberately dependency-free.  Their wire
field names follow the design document, parsing is exact (apart from fields
explicitly modelled as optional), and nested JSON mappings are recursively
frozen.  Arrays retain their supplied order because order is part of the
canonical record digest unless a later domain schema explicitly says otherwise.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from datetime import datetime, timezone
from enum import Enum
import math
from pathlib import PurePosixPath
import re
import types
from typing import Any, ClassVar, get_args, get_origin, get_type_hints, Union

from .canonical import (
    DigestValidationError,
    FrozenDict,
    SCHEMA_VERSION,
    SchemaValidationError,
    freeze_json,
    record_digest,
    require_record_digest,
    thaw_json,
    validate_artifact_kind,
    validate_digest,
    verify_record_digest,
)


class ClaimStatus(str, Enum):
    UNRESOLVED = "unresolved"
    PROVED = "proved"
    DISPROVED = "disproved"


class TrustClassification(str, Enum):
    UNVERIFIED = "unverified"
    EXTERNAL_CHECKED = "external_checked"
    LEAN_NATIVE_VERIFIED = "lean_native_verified"
    LEAN_KERNEL_VERIFIED = "lean_kernel_verified"


class AuditStatus(str, Enum):
    UNAUDITED = "unaudited"
    AUDITED = "audited"
    AUDIT_FAILED = "audit_failed"


class ReproductionLevel(str, Enum):
    RESULT_VERIFICATION = "result_verification"
    BUILD_REPRODUCTION = "build_reproduction"
    EXPERIMENT_REGENERATION = "experiment_regeneration"
    DISCOVERY_REPLAY = "discovery_replay"


class PolicyComparison(str, Enum):
    EQUAL = "equal"
    STRONGER = "stronger"
    WEAKER = "weaker"
    INCOMPATIBLE = "incompatible"


class CampaignOutcome(str, Enum):
    PROVED = "proved"
    DISPROVED = "disproved"
    PARTIAL = "partial"
    UNRESOLVED = "unresolved"


class NativeDecidePolicy(str, Enum):
    ALLOWED = "allowed"
    FORBIDDEN = "forbidden"


class ValidatorStorageClass(str, Enum):
    """The immutable store from which a validator input is materialized."""

    ORDINARY = "ordinary"
    QUARANTINE = "quarantine"


class ValidatorResultChannel(str, Enum):
    """The unique process channel carrying a validator stage result."""

    STDOUT = "stdout"
    STDERR = "stderr"
    OUTPUT = "output"


class ValidatorUpstreamChannel(str, Enum):
    """A channel of an earlier validator stage consumed by a later stage."""

    STDOUT = "stdout"
    STDERR = "stderr"
    RESULT = "result"


class ValidatorResultProtocol(str, Enum):
    """Closed Phase-1 decoders for exact validator result bytes."""

    CANONICAL_JSON_ACCEPTED = "canonical-json-accepted/1"
    CANONICAL_JSON_INLINE = "canonical-json-inline/1"
    OPAQUE_SUCCESS = "opaque-success/1"


_UTC_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z\Z"
)
_VALIDATOR_ROLE_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,63}\Z")
_EXECUTABLE_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_SAFE_EXECUTION_ENVIRONMENT_KEY_RE = re.compile(r"\A[A-Z_][A-Z0-9_]{0,63}\Z")
_BLOCKED_EXECUTION_ENVIRONMENT_KEYS = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "PYTHONINSPECT",
        "PYTHONSTARTUP",
    }
)
_VALIDATOR_RESOURCE_LIMIT_KEYS = frozenset(
    {"timeout_seconds", "memory_bytes", "process_limit"}
)


def _path_error(path: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{path}: {message}")


def _allows_none(annotation: Any) -> bool:
    origin = get_origin(annotation)
    return origin in (Union, types.UnionType) and type(None) in get_args(annotation)


def _decode_value(annotation: Any, value: Any, path: str) -> Any:
    """Validate a Python/JSON value and convert it to its immutable model form."""

    if annotation is Any:
        try:
            return freeze_json(value)
        except ValueError as exc:
            raise _path_error(path, str(exc)) from exc

    origin = get_origin(annotation)
    args = get_args(annotation)

    if origin in (Union, types.UnionType):
        if value is None and type(None) in args:
            return None
        failures: list[str] = []
        for candidate in args:
            if candidate is type(None):
                continue
            try:
                return _decode_value(candidate, value, path)
            except SchemaValidationError as exc:
                failures.append(str(exc))
        expected = " | ".join(getattr(item, "__name__", str(item)) for item in args)
        raise _path_error(path, f"expected {expected}")

    if origin is tuple:
        if not isinstance(value, (list, tuple)):
            raise _path_error(path, "expected an array")
        if len(args) == 2 and args[1] is Ellipsis:
            return tuple(
                _decode_value(args[0], item, f"{path}[{index}]")
                for index, item in enumerate(value)
            )
        if len(value) != len(args):
            raise _path_error(path, f"expected an array of length {len(args)}")
        return tuple(
            _decode_value(item_type, item, f"{path}[{index}]")
            for index, (item_type, item) in enumerate(zip(args, value, strict=True))
        )

    if origin in (dict, Mapping):
        if not isinstance(value, Mapping):
            raise _path_error(path, "expected an object")
        key_type, value_type = args or (str, Any)
        if key_type is not str:
            raise TypeError("ProofGraph model mappings must use string keys")
        decoded: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise _path_error(path, "object keys must be strings")
            decoded[key] = _decode_value(value_type, item, f"{path}.{key}")
        # FrozenDict deliberately stores JSON values only.  A strictly typed
        # mapping of nested records needs the same immutability without
        # pretending those record objects are JSON before serialization.
        if any(isinstance(item, StrictModel) for item in decoded.values()):
            return types.MappingProxyType(decoded)
        return FrozenDict(decoded)

    if isinstance(annotation, type) and issubclass(annotation, StrictModel):
        if isinstance(value, annotation):
            return value
        if not isinstance(value, Mapping):
            raise _path_error(path, f"expected a {annotation.__name__} object")
        try:
            return annotation.from_dict(value)
        except (SchemaValidationError, DigestValidationError) as exc:
            raise _path_error(path, str(exc)) from exc

    if isinstance(annotation, type) and issubclass(annotation, Enum):
        if isinstance(value, annotation):
            return value
        if not isinstance(value, str):
            raise _path_error(path, f"expected {annotation.__name__} string")
        try:
            return annotation(value)
        except ValueError as exc:
            allowed = ", ".join(repr(item.value) for item in annotation)
            raise _path_error(path, f"expected one of {allowed}") from exc

    if annotation is bool:
        if type(value) is not bool:
            raise _path_error(path, "expected a boolean")
        return value
    if annotation is int:
        if type(value) is not int:
            raise _path_error(path, "expected an integer (booleans are not integers)")
        return value
    if annotation is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise _path_error(path, "expected a finite number")
        result = float(value)
        if not math.isfinite(result):
            raise _path_error(path, "expected a finite number")
        return result
    if annotation is str:
        if not isinstance(value, str):
            raise _path_error(path, "expected a string")
        return value
    if annotation is type(None):
        if value is not None:
            raise _path_error(path, "expected null")
        return None
    raise TypeError(f"unsupported model annotation {annotation!r} at {path}")


def _encode_value(value: Any) -> Any:
    if isinstance(value, StrictModel):
        return value.to_dict()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        return {key: _encode_value(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_encode_value(item) for item in value]
    return thaw_json(value)


class StrictModel:
    """Mixin implementing exact parsing and deterministic serialization."""

    IDENTITY_FIELD: ClassVar[str | None] = None

    def __post_init__(self) -> None:
        hints = get_type_hints(type(self))
        for field in fields(self):
            value = _decode_value(hints[field.name], getattr(self, field.name), field.name)
            object.__setattr__(self, field.name, value)
        if "schema_version" in hints:
            schema_version = getattr(self, "schema_version")
            if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
                raise SchemaValidationError(
                    f"schema_version must be integer {SCHEMA_VERSION}"
                )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "StrictModel":
        if not isinstance(data, Mapping):
            raise SchemaValidationError(f"{cls.__name__} must be an object")
        hints = get_type_hints(cls)
        field_defs = {field.name: field for field in fields(cls)}
        supplied = set(data)
        unknown = supplied - set(field_defs)
        if unknown:
            raise SchemaValidationError(
                f"{cls.__name__} has unknown fields: {', '.join(sorted(unknown))}"
            )
        missing = {
            name
            for name in field_defs
            if name not in supplied and not _allows_none(hints[name])
        }
        if missing:
            raise SchemaValidationError(
                f"{cls.__name__} is missing fields: {', '.join(sorted(missing))}"
            )
        decoded: dict[str, Any] = {}
        for name, value in data.items():
            if value is None and _allows_none(hints[name]):
                raise SchemaValidationError(
                    f"{cls.__name__}.{name}: omit optional fields instead of using null"
                )
            decoded[name] = _decode_value(hints[name], value, f"{cls.__name__}.{name}")
        instance = cls(**decoded)
        if cls.IDENTITY_FIELD is not None:
            identity = getattr(instance, cls.IDENTITY_FIELD)
            validate_digest(identity)
            instance.require_valid_digest()
        return instance

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for field in fields(self):
            value = getattr(self, field.name)
            if value is None:
                continue
            result[field.name] = _encode_value(value)
        return result

    def with_digest(self):
        if self.IDENTITY_FIELD is None:
            raise TypeError(f"{type(self).__name__} has no record identity field")
        return replace(self, **{self.IDENTITY_FIELD: record_digest(self)})

    def verify_digest(self) -> bool:
        if self.IDENTITY_FIELD is None:
            raise TypeError(f"{type(self).__name__} has no record identity field")
        return verify_record_digest(self)

    def require_valid_digest(self) -> None:
        if self.IDENTITY_FIELD is None:
            raise TypeError(f"{type(self).__name__} has no record identity field")
        require_record_digest(self)


def _require_nonempty(record: StrictModel, *names: str) -> None:
    for name in names:
        value = getattr(record, name)
        if not value:
            raise SchemaValidationError(f"{type(record).__name__}.{name} must not be empty")


def _require_utc_timestamp(record: StrictModel, name: str) -> None:
    value = getattr(record, name)
    if not isinstance(value, str) or _UTC_TIMESTAMP_RE.fullmatch(value) is None:
        raise SchemaValidationError(
            f"{type(record).__name__}.{name} must be an RFC 3339 UTC timestamp ending in Z"
        )
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise SchemaValidationError(
            f"{type(record).__name__}.{name} is not a valid timestamp"
        ) from exc
    if parsed.tzinfo != timezone.utc:
        raise SchemaValidationError(
            f"{type(record).__name__}.{name} must use UTC"
        )


def _require_digests(record: StrictModel, *names: str) -> None:
    for name in names:
        value = getattr(record, name)
        if value is None:
            continue
        if name == record.IDENTITY_FIELD and value == "":
            # A direct-construction draft becomes persistent via with_digest().
            continue
        validate_digest(value)


def _require_digest_array(record: StrictModel, name: str) -> None:
    for value in getattr(record, name):
        validate_digest(value)


def _require_trimmed_nonempty(record: StrictModel, *names: str) -> None:
    for name in names:
        value = getattr(record, name)
        if not isinstance(value, str) or not value or value.strip() != value:
            raise SchemaValidationError(
                f"{type(record).__name__}.{name} must be a nonempty trimmed string"
            )


def _require_digest_bindings(record: StrictModel, name: str = "bindings") -> None:
    bindings = getattr(record, name)
    if not bindings:
        raise SchemaValidationError(
            f"{type(record).__name__}.{name} must bind at least one exact digest"
        )
    for label, value in bindings.items():
        if not label or label.strip() != label:
            raise SchemaValidationError(
                f"{type(record).__name__}.{name} keys must be nonempty trimmed strings"
            )
        try:
            validate_digest(value)
        except (DigestValidationError, TypeError) as exc:
            raise SchemaValidationError(
                f"{type(record).__name__}.{name}.{label} must be an exact digest"
            ) from exc


def _require_validator_token(record: StrictModel, name: str) -> None:
    value = getattr(record, name)
    if not isinstance(value, str) or _VALIDATOR_ROLE_RE.fullmatch(value) is None:
        raise SchemaValidationError(
            f"{type(record).__name__}.{name} must be a lowercase validator token"
        )


def _validate_safe_relative_path(value: str, *, path: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or "\\" in value
        or "\x00" in value
    ):
        raise SchemaValidationError(f"{path} must be a safe relative POSIX path")
    candidate = PurePosixPath(value)
    if (
        candidate.is_absolute()
        or value != candidate.as_posix()
        or value == "."
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise SchemaValidationError(f"{path} must be a canonical relative POSIX path")
    return value


def _require_unique_nonoverlapping_paths(
    record: StrictModel, name: str, paths: tuple[str, ...]
) -> None:
    if len(paths) != len(set(paths)):
        raise SchemaValidationError(
            f"{type(record).__name__}.{name} contains duplicate paths"
        )
    split_paths = tuple(PurePosixPath(path).parts for path in paths)
    for index, left in enumerate(split_paths):
        for right in split_paths[index + 1 :]:
            shorter = min(len(left), len(right))
            if left[:shorter] == right[:shorter]:
                raise SchemaValidationError(
                    f"{type(record).__name__}.{name} paths must not overlap"
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class ScopeRef(StrictModel):
    schema_version: int = SCHEMA_VERSION
    domain_pack_and_version: str
    normalized_scope_digest: str
    scope_payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "domain_pack_and_version")
        _require_digests(self, "normalized_scope_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class CoverageObligation(StrictModel):
    schema_version: int = SCHEMA_VERSION
    parent_scope: ScopeRef
    child_scopes: tuple[ScopeRef, ...]
    relation: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "relation")


@dataclass(frozen=True, slots=True, kw_only=True)
class CoverageCertificate(StrictModel):
    schema_version: int = SCHEMA_VERSION
    obligation_digest: str
    certificate_type: str
    payload_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "certificate_type")
        _require_digests(self, "obligation_digest", "payload_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class Claim(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "claim_digest"

    schema_version: int = SCHEMA_VERSION
    claim_digest: str = ""
    problem_version: str
    kind: str
    statement_artifact_digest: str
    logical_scope: ScopeRef

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "problem_version", "kind")
        _require_digests(self, "claim_digest", "statement_artifact_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class EvidenceEdge(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "edge_digest"

    schema_version: int = SCHEMA_VERSION
    edge_digest: str = ""
    kind: str
    parent_claim_digest: str
    child_claim_digests: tuple[str, ...]
    evidence_artifact_digests: tuple[str, ...]
    assembly_artifact_digest: str | None = None
    coverage_obligation_digest: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "kind")
        _require_digests(
            self,
            "edge_digest",
            "parent_claim_digest",
            "assembly_artifact_digest",
            "coverage_obligation_digest",
        )
        _require_digest_array(self, "child_claim_digests")
        _require_digest_array(self, "evidence_artifact_digests")


@dataclass(frozen=True, slots=True, kw_only=True)
class ClosureRecord(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    claim_digest: str
    logical_scope: ScopeRef
    acceptance_policy_digest: str
    derived_status: ClaimStatus
    supporting_edge_digest: str
    dependency_closure_digest: str
    closure_validator_digest: str
    validation_record_digests: tuple[str, ...]
    coverage_validation_record_digests: tuple[str, ...]
    audit_record_digests: tuple[str, ...]
    reproduction_record_digests: tuple[str, ...]
    timestamp: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "timestamp")
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "digest",
            "claim_digest",
            "acceptance_policy_digest",
            "supporting_edge_digest",
            "dependency_closure_digest",
            "closure_validator_digest",
        )
        for name in (
            "validation_record_digests",
            "coverage_validation_record_digests",
            "audit_record_digests",
            "reproduction_record_digests",
        ):
            _require_digest_array(self, name)


@dataclass(frozen=True, slots=True, kw_only=True)
class ClosureRouteSubject(StrictModel):
    """The exact proof/refutation route to which replay evidence is bound.

    Unlike a bare claim digest, this identity commits to polarity, scope,
    supporting edge, dependency closure, problem manifest, policy, and closure
    validator.  A reproduction of a disproof route therefore cannot be reused
    for a proof route over the same claim or another problem activation.
    """

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    problem_manifest_digest: str
    claim_digest: str
    logical_scope: ScopeRef
    derived_status: ClaimStatus
    supporting_edge_digest: str
    dependency_closure_digest: str
    acceptance_policy_digest: str
    closure_validator_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.derived_status not in {ClaimStatus.PROVED, ClaimStatus.DISPROVED}:
            raise SchemaValidationError(
                "ClosureRouteSubject.derived_status must be proved or disproved"
            )
        _require_digests(
            self,
            "digest",
            "problem_manifest_digest",
            "claim_digest",
            "supporting_edge_digest",
            "dependency_closure_digest",
            "acceptance_policy_digest",
            "closure_validator_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AttemptRecord(StrictModel):
    schema_version: int = SCHEMA_VERSION
    attempt_id: str
    campaign_id: str
    campaign_spec_digest: str
    campaign_activation_digest: str
    parent_attempt_ids: tuple[str, ...]
    node_spec_digest: str
    configuration_digest: str
    input_artifact_digests: tuple[str, ...]
    environment_digest: str
    scheduled_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "attempt_id", "campaign_id", "scheduled_at")
        _require_utc_timestamp(self, "scheduled_at")
        _require_digests(
            self,
            "campaign_spec_digest",
            "campaign_activation_digest",
            "node_spec_digest",
            "configuration_digest",
            "environment_digest",
        )
        _require_digest_array(self, "input_artifact_digests")


@dataclass(frozen=True, slots=True, kw_only=True)
class AttemptEvent(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    attempt_id: str
    sequence_number: int
    event_type: str
    timestamp: str
    exit_status: str | None = None
    output_blob_digests: tuple[str, ...] | None = None
    diagnostic_blob_digests: tuple[str, ...] | None = None
    imported_artifact_digests: tuple[str, ...] | None = None
    resource_usage: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "attempt_id", "event_type", "timestamp")
        _require_utc_timestamp(self, "timestamp")
        if self.sequence_number < 0:
            raise SchemaValidationError("AttemptEvent.sequence_number must be nonnegative")
        _require_digests(self, "digest")
        for name in (
            "output_blob_digests",
            "diagnostic_blob_digests",
            "imported_artifact_digests",
        ):
            if getattr(self, name) is not None:
                _require_digest_array(self, name)


@dataclass(frozen=True, slots=True, kw_only=True)
class Artifact(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "artifact_digest"

    schema_version: int = SCHEMA_VERSION
    artifact_digest: str = ""
    payload_digest: str
    kind: str
    problem_version: str
    domain_pack_and_version: str
    logical_scope: ScopeRef | None = None
    producer_attempt: str
    parent_artifact_digests: tuple[str, ...]
    declared_trust_requirements: Mapping[str, Any]
    provenance: Mapping[str, Any]
    media_type: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(
            self,
            "problem_version",
            "domain_pack_and_version",
            "producer_attempt",
            "media_type",
        )
        validate_artifact_kind(self.kind)
        _require_digests(self, "artifact_digest", "payload_digest")
        _require_digest_array(self, "parent_artifact_digests")


ResultValue = bool | str


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidationRecord(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    artifact_digest: str
    validator_digest: str
    logical_scope: ScopeRef
    result: ResultValue
    supported_trust_classification: TrustClassification
    toolchain_digest: str
    acceptance_policy_digest: str
    timestamp: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "timestamp")
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "digest",
            "artifact_digest",
            "validator_digest",
            "toolchain_digest",
            "acceptance_policy_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorInputBinding(StrictModel):
    """One exact byte input materialized into a validator's fixed layout."""

    role: str
    relative_path: str
    blob_digest: str
    storage_class: ValidatorStorageClass

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_validator_token(self, "role")
        _validate_safe_relative_path(
            self.relative_path, path="ValidatorInputBinding.relative_path"
        )
        _require_digests(self, "blob_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorUpstreamBinding(StrictModel):
    """A role filled from an exact channel of an earlier workflow stage."""

    stage: str
    channel: ValidatorUpstreamChannel

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_validator_token(self, "stage")


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorCommandSpec(StrictModel):
    """Immutable executable and byte-layout specification for one stage."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    stage: str
    stage_implementation_digest: str
    stage_toolchain_digest: str
    executable_alias: str
    executable_digest: str
    argv_template: tuple[str, ...]
    input_layout: Mapping[str, str]
    fixed_input_digests: Mapping[str, str]
    dynamic_input_roles: tuple[str, ...]
    required_upstream_bindings: Mapping[str, ValidatorUpstreamBinding]
    passive_input_roles: tuple[str, ...]
    result_channel: ValidatorResultChannel
    result_protocol: ValidatorResultProtocol
    expected_exit_code: int
    environment: Mapping[str, str]
    resource_limits: Mapping[str, Any]
    network_policy: Mapping[str, Any]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_validator_token(self, "stage")
        _require_digests(
            self,
            "digest",
            "stage_implementation_digest",
            "stage_toolchain_digest",
            "executable_digest",
        )
        if (
            _EXECUTABLE_ALIAS_RE.fullmatch(self.executable_alias) is None
            or "/" in self.executable_alias
        ):
            raise SchemaValidationError(
                "ValidatorCommandSpec.executable_alias must be a safe command alias"
            )
        if not self.argv_template or self.argv_template[0] != self.executable_alias:
            raise SchemaValidationError(
                "ValidatorCommandSpec.argv_template must begin with executable_alias"
            )
        for index, argument in enumerate(self.argv_template):
            if not argument or "\x00" in argument:
                raise SchemaValidationError(
                    f"ValidatorCommandSpec.argv_template[{index}] must be nonempty and NUL-free"
                )

        layout_roles = set(self.input_layout)
        if not layout_roles:
            raise SchemaValidationError(
                "ValidatorCommandSpec.input_layout must not be empty"
            )
        layout_paths: list[str] = []
        for role, relative_path in self.input_layout.items():
            if _VALIDATOR_ROLE_RE.fullmatch(role) is None:
                raise SchemaValidationError(
                    "ValidatorCommandSpec.input_layout keys must be lowercase validator tokens"
                )
            layout_paths.append(
                _validate_safe_relative_path(
                    relative_path,
                    path=f"ValidatorCommandSpec.input_layout.{role}",
                )
            )
        _require_unique_nonoverlapping_paths(
            self, "input_layout", tuple(layout_paths)
        )

        passive_roles = set(self.passive_input_roles)
        if (
            len(passive_roles) != len(self.passive_input_roles)
            or tuple(sorted(passive_roles)) != self.passive_input_roles
            or not passive_roles.issubset(layout_roles)
        ):
            raise SchemaValidationError(
                "ValidatorCommandSpec.passive_input_roles must be a sorted unique subset of input_layout"
            )
        for role in self.passive_input_roles:
            if _VALIDATOR_ROLE_RE.fullmatch(role) is None:
                raise SchemaValidationError(
                    "ValidatorCommandSpec.passive_input_roles must contain lowercase validator tokens"
                )

        placeholder_roles: list[str] = []
        for index, argument in enumerate(self.argv_template[1:], start=1):
            if "{" not in argument and "}" not in argument:
                continue
            if not (argument.startswith("{") and argument.endswith("}")):
                raise SchemaValidationError(
                    f"ValidatorCommandSpec.argv_template[{index}] has an unsafe placeholder"
                )
            role = argument[1:-1]
            if role not in layout_roles:
                raise SchemaValidationError(
                    f"ValidatorCommandSpec.argv_template[{index}] references an undeclared role"
                )
            placeholder_roles.append(role)
        active_roles = layout_roles - passive_roles
        if set(placeholder_roles) != active_roles or len(placeholder_roles) != len(
            active_roles
        ):
            raise SchemaValidationError(
                "ValidatorCommandSpec.argv_template must reference every non-passive input role exactly once and no passive role"
            )

        fixed_roles = set(self.fixed_input_digests)
        dynamic_roles = set(self.dynamic_input_roles)
        upstream_roles = set(self.required_upstream_bindings)
        if (
            len(dynamic_roles) != len(self.dynamic_input_roles)
            or fixed_roles & dynamic_roles
            or fixed_roles & upstream_roles
            or dynamic_roles & upstream_roles
        ):
            raise SchemaValidationError(
                "ValidatorCommandSpec fixed, dynamic, and upstream roles must be unique and disjoint"
            )
        for role in self.dynamic_input_roles:
            if _VALIDATOR_ROLE_RE.fullmatch(role) is None:
                raise SchemaValidationError(
                    "ValidatorCommandSpec.dynamic_input_roles must contain lowercase validator tokens"
                )
        if fixed_roles | dynamic_roles | upstream_roles != layout_roles:
            raise SchemaValidationError(
                "ValidatorCommandSpec every input role must be fixed, dynamic, or upstream-bound"
            )
        for role, digest in self.fixed_input_digests.items():
            if role not in layout_roles:
                raise SchemaValidationError(
                    "ValidatorCommandSpec.fixed_input_digests contains an undeclared role"
                )
            validate_digest(digest)
        for role, binding in self.required_upstream_bindings.items():
            if role not in layout_roles:
                raise SchemaValidationError(
                    "ValidatorCommandSpec.required_upstream_bindings contains an undeclared role"
                )
            if binding.stage == self.stage:
                raise SchemaValidationError(
                    "ValidatorCommandSpec cannot consume its own stage"
                )
        if self.stage == "artifact_binding" and not {
            "artifact_envelope",
            "artifact_payload",
        }.issubset(dynamic_roles):
            raise SchemaValidationError(
                "artifact_binding requires dynamic artifact_envelope and artifact_payload roles"
            )
        if not 0 <= self.expected_exit_code <= 255:
            raise SchemaValidationError(
                "ValidatorCommandSpec.expected_exit_code must be between 0 and 255"
            )
        for key, value in self.environment.items():
            if (
                _SAFE_EXECUTION_ENVIRONMENT_KEY_RE.fullmatch(key) is None
                or key in _BLOCKED_EXECUTION_ENVIRONMENT_KEYS
                or not isinstance(value, str)
                or "\x00" in value
            ):
                raise SchemaValidationError(
                    "ValidatorCommandSpec.environment must contain safe string bindings"
                )
        if set(self.resource_limits) != _VALIDATOR_RESOURCE_LIMIT_KEYS:
            raise SchemaValidationError(
                "ValidatorCommandSpec.resource_limits must contain exactly timeout_seconds, memory_bytes, and process_limit"
            )
        timeout = self.resource_limits["timeout_seconds"]
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or timeout <= 0
        ):
            raise SchemaValidationError(
                "ValidatorCommandSpec.resource_limits.timeout_seconds must be a positive finite number"
            )
        for key in ("memory_bytes", "process_limit"):
            value = self.resource_limits[key]
            if type(value) is not int or value <= 0:
                raise SchemaValidationError(
                    f"ValidatorCommandSpec.resource_limits.{key} must be a positive integer"
                )
        if self.resource_limits["process_limit"] != 1:
            raise SchemaValidationError(
                "ValidatorCommandSpec.resource_limits.process_limit must be 1 in Phase 1"
            )
        if self.network_policy != {"mode": "disabled"}:
            raise SchemaValidationError(
                "ValidatorCommandSpec.network_policy must be exactly {'mode': 'disabled'}"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorWorkflowSpec(StrictModel):
    """Resolvable implementation identity for an ordered validator stage DAG."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    validator_digest: str
    toolchain_digest: str
    command_spec_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_digests(self, "digest", "validator_digest", "toolchain_digest")
        if not self.command_spec_digests:
            raise SchemaValidationError(
                "ValidatorWorkflowSpec.command_spec_digests must not be empty"
            )
        _require_digest_array(self, "command_spec_digests")
        if len(self.command_spec_digests) != len(set(self.command_spec_digests)):
            raise SchemaValidationError(
                "ValidatorWorkflowSpec.command_spec_digests must be unique"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorExecutionRecord(StrictModel):
    """Immutable authority chain from a ValidationRecord to one local stage."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    validation_record_digest: str
    stage: str
    artifact_digest: str
    capability: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    validator_digest: str
    validator_implementation_digest: str
    validator_toolchain_digest: str
    workflow_spec_digest: str
    command_spec_digest: str
    stage_implementation_digest: str
    stage_toolchain_digest: str
    executable_alias: str
    executable_digest: str
    resolved_executable_path: str
    attempt_id: str
    attempt_record_digest: str
    terminal_event_digest: str
    input_bindings: tuple[ValidatorInputBinding, ...]
    upstream_execution_digests: tuple[str, ...]
    result_blob_digest: str
    stdout_digest: str
    stderr_digest: str
    executor_authority_digest: str
    executor_interface_version: str
    isolation_backend: str
    timestamp: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_validator_token(self, "stage")
        _require_trimmed_nonempty(
            self,
            "capability",
            "attempt_id",
            "resolved_executable_path",
            "executor_interface_version",
            "isolation_backend",
            "timestamp",
        )
        if (
            _EXECUTABLE_ALIAS_RE.fullmatch(self.executable_alias) is None
            or "/" in self.executable_alias
        ):
            raise SchemaValidationError(
                "ValidatorExecutionRecord.executable_alias must be a safe command alias"
            )
        resolved = PurePosixPath(self.resolved_executable_path)
        if (
            not resolved.is_absolute()
            or self.resolved_executable_path != resolved.as_posix()
            or any(part in {".", ".."} for part in resolved.parts)
        ):
            raise SchemaValidationError(
                "ValidatorExecutionRecord.resolved_executable_path must be a canonical absolute POSIX path"
            )
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "digest",
            "validation_record_digest",
            "artifact_digest",
            "acceptance_policy_digest",
            "validator_registry_digest",
            "validator_digest",
            "validator_implementation_digest",
            "validator_toolchain_digest",
            "workflow_spec_digest",
            "command_spec_digest",
            "stage_implementation_digest",
            "stage_toolchain_digest",
            "executable_digest",
            "attempt_record_digest",
            "terminal_event_digest",
            "result_blob_digest",
            "stdout_digest",
            "stderr_digest",
            "executor_authority_digest",
        )
        if self.workflow_spec_digest != self.validator_implementation_digest:
            raise SchemaValidationError(
                "ValidatorExecutionRecord workflow and validator implementation digests must match"
            )
        roles = tuple(binding.role for binding in self.input_bindings)
        paths = tuple(binding.relative_path for binding in self.input_bindings)
        if not roles or len(roles) != len(set(roles)):
            raise SchemaValidationError(
                "ValidatorExecutionRecord.input_bindings must have unique nonempty roles"
            )
        if roles != tuple(sorted(roles)):
            raise SchemaValidationError(
                "ValidatorExecutionRecord.input_bindings must be ordered by role"
            )
        _require_unique_nonoverlapping_paths(self, "input_bindings", paths)
        _require_digest_array(self, "upstream_execution_digests")
        if len(self.upstream_execution_digests) != len(
            set(self.upstream_execution_digests)
        ):
            raise SchemaValidationError(
                "ValidatorExecutionRecord.upstream_execution_digests must be unique"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproductionRecord(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    subject_digest: str
    acceptance_policy_digest: str
    level: ReproductionLevel
    result: ResultValue
    bundle_digest: str
    runner_digest: str
    command_digest: str
    log_digest: str
    exit_code: int
    environment_digest: str
    toolchain_digest: str
    timestamp: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "timestamp")
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "digest",
            "subject_digest",
            "acceptance_policy_digest",
            "bundle_digest",
            "runner_digest",
            "command_digest",
            "log_digest",
            "environment_digest",
            "toolchain_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproductionExecutionRecord(StrictModel):
    """Authority receipt binding a reproduction record to one exact local run.

    ``ReproductionRecord`` remains the stable Phase-1 publication record.  This
    companion record closes over the byte channels and trusted-core execution
    identities needed to decide whether that publication record came from the
    reference reproduction runner.
    """

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    reproduction_record_digest: str
    route_subject_digest: str
    problem_manifest_digest: str
    bundle_digest: str
    level: ReproductionLevel
    command_digest: str
    executable_digest: str
    resolved_executable_path: str
    runner_digest: str
    runner_implementation_digest: str
    toolchain_digest: str
    acceptance_policy_digest: str
    exit_code: int
    exit_status: str
    result: ResultValue
    stdout_digest: str
    stderr_digest: str
    output_blob_digests: tuple[str, ...]
    output_manifest_digest: str
    log_digest: str
    environment_digest: str
    executor_authority_digest: str
    issuer_authority_digest: str
    executor_interface_version: str
    isolation_backend: str
    timestamp: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_trimmed_nonempty(
            self,
            "resolved_executable_path",
            "exit_status",
            "executor_interface_version",
            "isolation_backend",
            "timestamp",
        )
        resolved = PurePosixPath(self.resolved_executable_path)
        if (
            not resolved.is_absolute()
            or self.resolved_executable_path != resolved.as_posix()
            or any(part in {".", ".."} for part in resolved.parts)
        ):
            raise SchemaValidationError(
                "ReproductionExecutionRecord.resolved_executable_path must be a canonical absolute POSIX path"
            )
        if isinstance(self.result, str) and (
            not self.result or self.result.strip() != self.result
        ):
            raise SchemaValidationError(
                "ReproductionExecutionRecord.result must be a nonempty trimmed string or boolean"
            )
        if type(self.exit_code) is not int or not 0 <= self.exit_code <= 255:
            raise SchemaValidationError(
                "ReproductionExecutionRecord.exit_code must be between 0 and 255"
            )
        if self.exit_status not in {"succeeded", "failed"}:
            raise SchemaValidationError(
                "ReproductionExecutionRecord.exit_status must be succeeded or failed"
            )
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "digest",
            "reproduction_record_digest",
            "route_subject_digest",
            "problem_manifest_digest",
            "bundle_digest",
            "command_digest",
            "executable_digest",
            "runner_digest",
            "runner_implementation_digest",
            "toolchain_digest",
            "acceptance_policy_digest",
            "stdout_digest",
            "stderr_digest",
            "output_manifest_digest",
            "log_digest",
            "environment_digest",
            "executor_authority_digest",
            "issuer_authority_digest",
        )
        _require_digest_array(self, "output_blob_digests")
        if len(self.output_blob_digests) != len(set(self.output_blob_digests)):
            raise SchemaValidationError(
                "ReproductionExecutionRecord.output_blob_digests must be unique"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class AuditRecord(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    subject_digest: str
    acceptance_policy_digest: str
    check_results: tuple[Any, ...]
    findings: tuple[Any, ...]
    result: AuditStatus
    auditor_digest: str
    toolchain_digest: str
    environment_digest: str
    timestamp: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "timestamp")
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "digest",
            "subject_digest",
            "acceptance_policy_digest",
            "auditor_digest",
            "toolchain_digest",
            "environment_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class HumanDecision(StrictModel):
    """An immutable human action bound to exact records and context."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    subject_digest: str
    action: str
    reason: str
    bindings: Mapping[str, str]
    decided_by: str
    timestamp: str
    supersedes_decision_digest: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_trimmed_nonempty(
            self, "action", "reason", "decided_by", "timestamp"
        )
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self, "digest", "subject_digest", "supersedes_decision_digest"
        )
        _require_digest_bindings(self)


@dataclass(frozen=True, slots=True, kw_only=True)
class PolicyVersionRecord(StrictModel):
    """An immutable, non-retroactive policy-version declaration."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    policy_digest: str
    version: str
    action: str
    reason: str
    bindings: Mapping[str, str]
    timestamp: str
    supersedes_policy_digest: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_trimmed_nonempty(
            self, "version", "action", "reason", "timestamp"
        )
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self, "digest", "policy_digest", "supersedes_policy_digest"
        )
        if self.supersedes_policy_digest == self.policy_digest:
            raise SchemaValidationError(
                "PolicyVersionRecord cannot supersede the same policy digest"
            )
        _require_digest_bindings(self)


@dataclass(frozen=True, slots=True, kw_only=True)
class StalenessRecord(StrictModel):
    """An immutable declaration that an exact subject is stale or replaced."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    subject_digest: str
    cause_digest: str
    action: str
    reason: str
    bindings: Mapping[str, str]
    timestamp: str
    supersedes_staleness_digest: str | None = None
    replacement_digest: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_trimmed_nonempty(self, "action", "reason", "timestamp")
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "digest",
            "subject_digest",
            "cause_digest",
            "supersedes_staleness_digest",
            "replacement_digest",
        )
        if self.replacement_digest == self.subject_digest:
            raise SchemaValidationError(
                "StalenessRecord replacement_digest must differ from subject_digest"
            )
        _require_digest_bindings(self)


_TRACE_LABEL_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignTraceRecordRef(StrictModel):
    """An exact typed ledger-envelope reference in a campaign trace."""

    label: str
    kind: str
    record_id: str
    envelope_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_trimmed_nonempty(self, "label", "kind")
        if _TRACE_LABEL_RE.fullmatch(self.label) is None:
            raise SchemaValidationError(
                "CampaignTraceRecordRef.label has invalid syntax"
            )
        _require_digests(self, "record_id", "envelope_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignTraceBlobRef(StrictModel):
    """An exact content-addressed blob reference in a campaign trace."""

    label: str
    digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_trimmed_nonempty(self, "label")
        if _TRACE_LABEL_RE.fullmatch(self.label) is None:
            raise SchemaValidationError(
                "CampaignTraceBlobRef.label has invalid syntax"
            )
        _require_digests(self, "digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignTraceIndex(StrictModel):
    """Canonical root index for a durable, reopenable campaign trace."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_spec_digest: str
    semantic_approval_digest: str
    record_refs: tuple[CampaignTraceRecordRef, ...]
    blob_refs: tuple[CampaignTraceBlobRef, ...]
    created_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_utc_timestamp(self, "created_at")
        _require_digests(
            self, "digest", "campaign_spec_digest", "semantic_approval_digest"
        )
        if not self.record_refs:
            raise SchemaValidationError(
                "CampaignTraceIndex.record_refs must not be empty"
            )
        labels = tuple(ref.label for ref in (*self.record_refs, *self.blob_refs))
        if len(labels) != len(set(labels)):
            raise SchemaValidationError(
                "CampaignTraceIndex labels must be unique across record_refs and blob_refs"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactValidationRequirement(StrictModel):
    artifact_kind: str
    required_capabilities: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_artifact_kind(self.artifact_kind)


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorEntry(StrictModel):
    capability: str
    validator_digest: str
    implementation_digest: str
    toolchain_digest: str
    supported_trust_classification: TrustClassification

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "capability")
        _require_digests(
            self, "validator_digest", "implementation_digest", "toolchain_digest"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproducerEntry(StrictModel):
    level: ReproductionLevel
    runner_digest: str
    allowed_command_digests: tuple[str, ...]
    implementation_digest: str
    toolchain_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_digests(
            self, "runner_digest", "implementation_digest", "toolchain_digest"
        )
        _require_digest_array(self, "allowed_command_digests")


@dataclass(frozen=True, slots=True, kw_only=True)
class ValidatorRegistry(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    validator_entries: tuple[ValidatorEntry, ...]
    reproducer_entries: tuple[ReproducerEntry, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_digests(self, "digest")
        capabilities = [entry.capability for entry in self.validator_entries]
        if len(capabilities) != len(set(capabilities)):
            raise SchemaValidationError(
                "ValidatorRegistry.validator_entries contains duplicate capabilities"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class AcceptancePolicy(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    version: str
    validator_registry_digest: str
    required_validation_capabilities: tuple[str, ...]
    artifact_validation_requirements: tuple[ArtifactValidationRequirement, ...]
    minimum_trust_classification: TrustClassification
    allowed_axioms: tuple[str, ...]
    native_decide: NativeDecidePolicy
    lean_version: str
    mathlib_revision: str
    result_verification_required: bool
    build_reproduction_required: bool
    independent_second_check_required: bool

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "version", "lean_version", "mathlib_revision")
        _require_digests(self, "digest", "validator_registry_digest")
        kinds = [entry.artifact_kind for entry in self.artifact_validation_requirements]
        if len(kinds) != len(set(kinds)):
            raise SchemaValidationError(
                "AcceptancePolicy.artifact_validation_requirements contains duplicate kinds"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class PolicyComparisonRecord(StrictModel):
    """Immutable fieldwise policy-comparison result described by the plan."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    baseline_policy_digest: str
    candidate_policy_digest: str
    comparison: PolicyComparison
    field_comparisons: Mapping[str, PolicyComparison]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_digests(
            self, "digest", "baseline_policy_digest", "candidate_policy_digest"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class NodeSpec(StrictModel):
    schema_version: int = SCHEMA_VERSION
    id: str
    version: str
    implementation_digest: str
    domain_pack_and_version: str
    input_types: tuple[str, ...]
    output_types: tuple[str, ...]
    deterministic: bool
    resource_limits: Mapping[str, Any]
    network_policy: Mapping[str, Any]
    required_validation_capabilities: tuple[str, ...]
    retry_policy: Mapping[str, Any]
    toolchain_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "id", "version", "domain_pack_and_version")
        _require_digests(self, "implementation_digest", "toolchain_digest")
        for artifact_kind in (*self.input_types, *self.output_types):
            validate_artifact_kind(artifact_kind)


@dataclass(frozen=True, slots=True, kw_only=True)
class ProblemManifest(StrictModel):
    schema_version: int = SCHEMA_VERSION
    id: str
    version: str
    source: Mapping[str, Any]
    parameters: Mapping[str, Any]
    formal_target: Mapping[str, Any]
    acceptance_policy_digest: str
    models: Mapping[str, Any]
    symmetries: tuple[Any, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "id", "version")
        _require_digests(self, "acceptance_policy_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignSpec(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_id: str
    version: str
    problem_version: str
    root_claim: Mapping[str, Any]
    knowledge_snapshot: Mapping[str, Any]
    budget: Mapping[str, Any]
    stop_policy: Mapping[str, Any]
    acceptance_policy_digest: str
    tool_and_model_policy: Mapping[str, Any]
    network_policy: Mapping[str, Any]
    human_approval_policy: Mapping[str, Any]
    publication_policy: Mapping[str, Any]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(self, "campaign_id", "version", "problem_version")
        _require_digests(self, "digest", "acceptance_policy_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignActivationRecord(StrictModel):
    """Immutable proof that an exact campaign passed its activation gate."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_spec_digest: str
    problem_manifest_digest: str
    semantic_approval_digest: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    policy_comparison_digest: str
    activated_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_utc_timestamp(self, "activated_at")
        _require_digests(
            self,
            "digest",
            "campaign_spec_digest",
            "problem_manifest_digest",
            "semantic_approval_digest",
            "acceptance_policy_digest",
            "validator_registry_digest",
            "policy_comparison_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AttemptTelemetry(StrictModel):
    schema_version: int = SCHEMA_VERSION
    timestamp: str
    attempt_id: str
    campaign_id: str
    campaign_spec_digest: str
    problem_version: str
    claim_digest: str
    domain_pack_and_version: str
    problem_features: Mapping[str, Any]
    problem_feature_extractor_digest: str
    claim_features: Mapping[str, Any]
    claim_feature_extractor_digest: str
    representation_ids: tuple[str, ...]
    strategy_id: str
    scheduler_policy_digest: str
    candidate_action_digests: tuple[str, ...]
    selected_action_digest: str
    selection_probability: float
    budget_state_before: Mapping[str, Any]
    budget_state_after: Mapping[str, Any]
    node_spec_digest: str
    tool_and_model_versions: Mapping[str, Any]
    validator_digest: str
    random_seed: int
    input_digests: tuple[str, ...]
    output_digests: tuple[str, ...]
    outcome: str
    diagnostic_class: str
    diagnostic_classifier_digest: str
    raw_diagnostic_digest: str
    coverage_delta: Mapping[str, Any]
    reused_artifacts: tuple[str, ...]
    human_interventions: tuple[Any, ...]
    token_cost: int
    compute_cost: float
    wall_time: float
    peak_memory: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _require_nonempty(
            self,
            "timestamp",
            "attempt_id",
            "campaign_id",
            "problem_version",
            "domain_pack_and_version",
            "strategy_id",
            "outcome",
            "diagnostic_class",
        )
        _require_utc_timestamp(self, "timestamp")
        _require_digests(
            self,
            "campaign_spec_digest",
            "claim_digest",
            "problem_feature_extractor_digest",
            "claim_feature_extractor_digest",
            "scheduler_policy_digest",
            "selected_action_digest",
            "node_spec_digest",
            "validator_digest",
            "diagnostic_classifier_digest",
            "raw_diagnostic_digest",
        )
        for name in (
            "candidate_action_digests",
            "input_digests",
            "output_digests",
        ):
            _require_digest_array(self, name)
        if not 0.0 <= self.selection_probability <= 1.0:
            raise SchemaValidationError(
                "AttemptTelemetry.selection_probability must be between 0 and 1"
            )
        if min(self.token_cost, self.compute_cost, self.wall_time, self.peak_memory) < 0:
            raise SchemaValidationError("AttemptTelemetry costs must be nonnegative")


__all__ = [
    "AcceptancePolicy",
    "Artifact",
    "ArtifactValidationRequirement",
    "AttemptEvent",
    "AttemptRecord",
    "AttemptTelemetry",
    "AuditRecord",
    "AuditStatus",
    "CampaignOutcome",
    "CampaignActivationRecord",
    "CampaignSpec",
    "CampaignTraceBlobRef",
    "CampaignTraceIndex",
    "CampaignTraceRecordRef",
    "Claim",
    "ClaimStatus",
    "ClosureRecord",
    "ClosureRouteSubject",
    "CoverageCertificate",
    "CoverageObligation",
    "EvidenceEdge",
    "HumanDecision",
    "NativeDecidePolicy",
    "NodeSpec",
    "PolicyComparison",
    "PolicyComparisonRecord",
    "PolicyVersionRecord",
    "ProblemManifest",
    "ReproducerEntry",
    "ReproductionLevel",
    "ReproductionExecutionRecord",
    "ReproductionRecord",
    "ScopeRef",
    "StalenessRecord",
    "StrictModel",
    "TrustClassification",
    "ValidationRecord",
    "ValidatorCommandSpec",
    "ValidatorEntry",
    "ValidatorExecutionRecord",
    "ValidatorInputBinding",
    "ValidatorRegistry",
    "ValidatorResultChannel",
    "ValidatorResultProtocol",
    "ValidatorStorageClass",
    "ValidatorUpstreamBinding",
    "ValidatorUpstreamChannel",
    "ValidatorWorkflowSpec",
]
