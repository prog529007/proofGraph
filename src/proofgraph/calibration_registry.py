"""Strict, descriptive records for the ProofGraph calibration catalog.

The catalog is deliberately outside ProofGraph's authority-bearing record
graph.  Parsing one of these records cannot approve a problem package, admit
evidence, issue a closure, or establish that a rehearsed outcome is true.
It only gives tooling a canonical vocabulary for comparing calibration
packages and their declared isolation boundaries.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
from pathlib import PurePosixPath
import re
from typing import Any, ClassVar

from .canonical import (
    DigestValidationError,
    SchemaValidationError,
    canonical_json_bytes,
    require_record_digest,
    validate_digest,
)
from .models import StrictModel


REGISTRY_TYPE = "proofgraph.calibration-registry/1"
REGISTRY_AUTHORITY_EFFECT = "none"
MAX_REGISTRY_BYTES = 1_048_576
MAX_REGISTRY_DEPTH = 20
MAX_REGISTRY_NODES = 50_000

_TOKEN_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,127}\Z")
_VERSION_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+){0,3}\Z")


class CalibrationRegistryError(SchemaValidationError):
    """The descriptive calibration registry is malformed or noncanonical."""


class CalibrationClassification(str, Enum):
    GOLDEN_REPLAY = "golden_replay"
    REPOSITORY_WITHHELD = "repository_withheld"


class RehearsedStatus(str, Enum):
    PROVED = "proved"
    DISPROVED = "disproved"


class RoutePolarity(str, Enum):
    COMPOUND = "compound"
    VERIFIED_BY = "verified_by"
    REFUTES = "refutes"


class ProducerReceiptProtocol(str, Enum):
    NONE = "none"
    PRODUCER_ISOLATION_V1 = "producer_isolation_v1"
    PRODUCER_ISOLATION_V2 = "producer_isolation_v2"


class ImplementationLockScope(str, Enum):
    LEGACY_EXPLICIT_INVENTORY = "legacy_explicit_inventory"
    TRANSITIVE_LOCAL_IMPORT_CLOSED = "transitive_local_import_closed"


class FailureDisposition(str, Enum):
    UNRESOLVED_RESULT = "unresolved_result"
    REJECTED_NON_AUTHORIZING = "rejected_non_authorizing"
    QUARANTINED_NON_AUTHORIZING = "quarantined_non_authorizing"


def _require_token(value: str, *, label: str) -> None:
    if not isinstance(value, str) or _TOKEN_RE.fullmatch(value) is None:
        raise CalibrationRegistryError(
            f"{label} must be a lowercase calibration token"
        )


def _require_trimmed(value: str, *, label: str) -> None:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise CalibrationRegistryError(f"{label} must be a nonempty trimmed string")


def _require_sorted_unique(values: tuple[str, ...], *, label: str) -> None:
    if tuple(sorted(set(values))) != values:
        raise CalibrationRegistryError(f"{label} must be sorted and duplicate-free")
    for value in values:
        _require_trimmed(value, label=f"{label} item")


def _require_safe_relative_path(value: str, *, label: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or "\\" in value
        or "\x00" in value
    ):
        raise CalibrationRegistryError(
            f"{label} must be a normalized repository-relative POSIX path"
        )
    candidate = PurePosixPath(value)
    if (
        candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise CalibrationRegistryError(
            f"{label} must be a normalized repository-relative POSIX path"
        )


def _require_digest_or_draft(value: str, *, label: str) -> None:
    if value == "":
        return
    try:
        validate_digest(value)
    except (DigestValidationError, TypeError) as exc:
        raise CalibrationRegistryError(f"{label} must be an exact SHA-256 digest") from exc


@dataclass(frozen=True, kw_only=True)
class NamedDigest(StrictModel):
    schema_version: int
    name: str
    digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_token(self.name, label="NamedDigest.name")
        _require_digest_or_draft(self.digest, label=f"NamedDigest[{self.name}].digest")
        if not self.digest:
            raise CalibrationRegistryError("NamedDigest.digest must not be empty")


@dataclass(frozen=True, kw_only=True)
class PackageFileBinding(StrictModel):
    schema_version: int
    role: str
    relative_path: str
    payload_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_token(self.role, label="PackageFileBinding.role")
        _require_safe_relative_path(
            self.relative_path, label=f"PackageFileBinding[{self.role}].relative_path"
        )
        _require_digest_or_draft(
            self.payload_digest,
            label=f"PackageFileBinding[{self.role}].payload_digest",
        )
        if not self.payload_digest:
            raise CalibrationRegistryError(
                "PackageFileBinding.payload_digest must not be empty"
            )


@dataclass(frozen=True, kw_only=True)
class PackageBinding(StrictModel):
    schema_version: int
    package_path: str
    package_id: str
    package_version: str
    semantic_fingerprint: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    validator_lock_digest: str
    reproduction_lock_digest: str
    implementation_lock_scope: ImplementationLockScope
    files: tuple[PackageFileBinding, ...]
    auxiliary_bindings: tuple[NamedDigest, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_safe_relative_path(self.package_path, label="PackageBinding.package_path")
        _require_token(self.package_id, label="PackageBinding.package_id")
        if not isinstance(self.package_version, str) or _VERSION_RE.fullmatch(
            self.package_version
        ) is None:
            raise CalibrationRegistryError(
                "PackageBinding.package_version must be a dotted numeric version"
            )
        for label, value in (
            ("semantic_fingerprint", self.semantic_fingerprint),
            ("acceptance_policy_digest", self.acceptance_policy_digest),
            ("validator_registry_digest", self.validator_registry_digest),
            ("validator_lock_digest", self.validator_lock_digest),
            ("reproduction_lock_digest", self.reproduction_lock_digest),
        ):
            _require_digest_or_draft(value, label=f"PackageBinding.{label}")
            if not value:
                raise CalibrationRegistryError(f"PackageBinding.{label} must not be empty")
        file_roles = tuple(item.role for item in self.files)
        if tuple(sorted(file_roles)) != file_roles or len(set(file_roles)) != len(file_roles):
            raise CalibrationRegistryError(
                "PackageBinding.files must be sorted by unique role"
            )
        file_paths = tuple(item.relative_path for item in self.files)
        if len(set(file_paths)) != len(file_paths):
            raise CalibrationRegistryError(
                "PackageBinding.files must bind distinct relative paths"
            )
        required_roles = (
            "acceptance_policy",
            "problem_manifest",
            "reproduction_lock",
            "toolchain_lock",
            "validator_lock",
            "validator_registry",
        )
        if file_roles != required_roles:
            raise CalibrationRegistryError(
                "PackageBinding.files must bind exactly the six calibration authority files"
            )
        auxiliary_names = tuple(item.name for item in self.auxiliary_bindings)
        if tuple(sorted(auxiliary_names)) != auxiliary_names or len(
            set(auxiliary_names)
        ) != len(auxiliary_names):
            raise CalibrationRegistryError(
                "PackageBinding.auxiliary_bindings must be sorted by unique name"
            )


@dataclass(frozen=True, kw_only=True)
class ProducerBoundary(StrictModel):
    schema_version: int
    receipt_protocol: ProducerReceiptProtocol
    declared_artifact_input_count: int
    expected_process_result: str
    network_mode: str
    process_limit: int
    visible_context: tuple[str, ...]
    withheld_context: tuple[str, ...]
    repository_package_withheld: bool
    ambient_runtime_content_frozen: bool
    originality_claimed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.declared_artifact_input_count < 0:
            raise CalibrationRegistryError(
                "ProducerBoundary.declared_artifact_input_count must be nonnegative"
            )
        if self.expected_process_result not in {
            "failed/20",
            "stage-specific",
            "succeeded/0",
        }:
            raise CalibrationRegistryError(
                "ProducerBoundary.expected_process_result has an unknown value"
            )
        if self.network_mode != "disabled":
            raise CalibrationRegistryError(
                "ProducerBoundary.network_mode must be disabled in registry v1"
            )
        if self.process_limit != 1:
            raise CalibrationRegistryError(
                "ProducerBoundary.process_limit must be exactly one in registry v1"
            )
        _require_sorted_unique(self.visible_context, label="ProducerBoundary.visible_context")
        _require_sorted_unique(
            self.withheld_context, label="ProducerBoundary.withheld_context"
        )
        overlap = set(self.visible_context) & set(self.withheld_context)
        if overlap:
            raise CalibrationRegistryError(
                "ProducerBoundary visible and withheld context must be disjoint"
            )
        if self.ambient_runtime_content_frozen:
            raise CalibrationRegistryError(
                "registry v1 has no fully content-frozen ambient runtime"
            )
        if self.originality_claimed:
            raise CalibrationRegistryError(
                "a calibration registry cannot claim producer originality"
            )


@dataclass(frozen=True, kw_only=True)
class ValidationSummary(StrictModel):
    schema_version: int
    minimum_trust_classification: str
    independent_second_check_required: bool
    native_decide: str
    validator_capabilities: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.minimum_trust_classification not in {
            "external_checked",
            "lean_kernel_verified",
            "lean_native_verified",
        }:
            raise CalibrationRegistryError(
                "ValidationSummary.minimum_trust_classification is unknown"
            )
        if self.native_decide not in {"allowed", "forbidden"}:
            raise CalibrationRegistryError("ValidationSummary.native_decide is unknown")
        if not self.validator_capabilities:
            raise CalibrationRegistryError(
                "ValidationSummary.validator_capabilities must not be empty"
            )
        _require_sorted_unique(
            self.validator_capabilities,
            label="ValidationSummary.validator_capabilities",
        )
        for capability in self.validator_capabilities:
            _require_token(capability, label="validator capability")


@dataclass(frozen=True, kw_only=True)
class ReproductionSummary(StrictModel):
    schema_version: int
    closure_required_levels: tuple[str, ...]
    non_authorizing_levels: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_sorted_unique(
            self.closure_required_levels,
            label="ReproductionSummary.closure_required_levels",
        )
        _require_sorted_unique(
            self.non_authorizing_levels,
            label="ReproductionSummary.non_authorizing_levels",
        )
        if set(self.closure_required_levels) & set(self.non_authorizing_levels):
            raise CalibrationRegistryError(
                "closure and non-authorizing reproduction levels must be disjoint"
            )
        allowed_closure = {"build_reproduction", "result_verification"}
        if not set(self.closure_required_levels) <= allowed_closure:
            raise CalibrationRegistryError("unknown closure reproduction level")
        if not set(self.non_authorizing_levels) <= {
            "post_discovery_exact_output_v2"
        }:
            raise CalibrationRegistryError("unknown non-authorizing reproduction level")


@dataclass(frozen=True, kw_only=True)
class LifecycleSummary(StrictModel):
    schema_version: int
    state: str
    approval_supplied_to_check: bool
    eligible_for_search: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.state != "preapproval":
            raise CalibrationRegistryError(
                "registry v1 lifecycle must be the declared preapproval state"
            )
        if self.approval_supplied_to_check or self.eligible_for_search:
            raise CalibrationRegistryError(
                "registry checking must not supply approval or confer search eligibility"
            )


@dataclass(frozen=True, kw_only=True)
class FailureControl(StrictModel):
    schema_version: int
    control_id: str
    disposition: FailureDisposition

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_token(self.control_id, label="FailureControl.control_id")


@dataclass(frozen=True, kw_only=True)
class CalibrationNonclaims(StrictModel):
    schema_version: int
    registry_confers_authority: bool
    mathematical_novelty_claimed: bool
    real_semantic_approval_claimed: bool
    fully_capsuled_claimed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        if any(
            (
                self.registry_confers_authority,
                self.mathematical_novelty_claimed,
                self.real_semantic_approval_claimed,
                self.fully_capsuled_claimed,
            )
        ):
            raise CalibrationRegistryError(
                "all calibration registry nonclaim flags must be false"
            )


@dataclass(frozen=True, kw_only=True)
class CalibrationEntry(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "entry_digest"

    schema_version: int
    entry_digest: str
    calibration_id: str
    family_id: str
    calibration_level: int
    title: str
    classification: CalibrationClassification
    lifecycle: LifecycleSummary
    rehearsed_status: RehearsedStatus
    route_polarity: RoutePolarity
    package_binding: PackageBinding
    producer_boundary: ProducerBoundary
    validation: ValidationSummary
    reproduction: ReproductionSummary
    failure_controls: tuple[FailureControl, ...]
    nonclaims: CalibrationNonclaims

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest_or_draft(self.entry_digest, label="CalibrationEntry.entry_digest")
        _require_token(self.calibration_id, label="CalibrationEntry.calibration_id")
        _require_token(self.family_id, label="CalibrationEntry.family_id")
        if self.calibration_level < 1:
            raise CalibrationRegistryError(
                "CalibrationEntry.calibration_level must be positive"
            )
        _require_trimmed(self.title, label="CalibrationEntry.title")
        control_ids = tuple(item.control_id for item in self.failure_controls)
        if tuple(sorted(control_ids)) != control_ids or len(set(control_ids)) != len(
            control_ids
        ):
            raise CalibrationRegistryError(
                "CalibrationEntry.failure_controls must be sorted by unique control_id"
            )
        if self.route_polarity is RoutePolarity.REFUTES:
            expected = RehearsedStatus.DISPROVED
        else:
            expected = RehearsedStatus.PROVED
        if self.rehearsed_status is not expected:
            raise CalibrationRegistryError(
                "route polarity and rehearsed status are inconsistent"
            )
        golden = self.classification is CalibrationClassification.GOLDEN_REPLAY
        if golden:
            if (
                self.producer_boundary.receipt_protocol
                is not ProducerReceiptProtocol.NONE
                or self.producer_boundary.repository_package_withheld
            ):
                raise CalibrationRegistryError(
                    "golden replay must not claim a repository-withheld receipt"
                )
            if (
                self.package_binding.implementation_lock_scope
                is not ImplementationLockScope.LEGACY_EXPLICIT_INVENTORY
            ):
                raise CalibrationRegistryError(
                    "golden replay must retain its legacy inventory classification"
                )
            if self.route_polarity is not RoutePolarity.COMPOUND:
                raise CalibrationRegistryError(
                    "golden replay must retain its compound route classification"
                )
        else:
            if (
                self.producer_boundary.receipt_protocol
                is ProducerReceiptProtocol.NONE
                or not self.producer_boundary.repository_package_withheld
            ):
                raise CalibrationRegistryError(
                    "repository-withheld calibration requires an isolation receipt claim"
                )
            if (
                self.package_binding.implementation_lock_scope
                is not ImplementationLockScope.TRANSITIVE_LOCAL_IMPORT_CLOSED
            ):
                raise CalibrationRegistryError(
                    "repository-withheld calibration must bind transitive import closure"
                )
            if self.route_polarity is RoutePolarity.COMPOUND:
                raise CalibrationRegistryError(
                    "repository-withheld leaf calibration cannot claim a compound route"
                )


@dataclass(frozen=True, kw_only=True)
class CalibrationRegistry(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "registry_digest"

    schema_version: int
    registry_digest: str
    type: str
    authority_effect: str
    required_outcome_coverage: tuple[str, ...]
    entries: tuple[CalibrationEntry, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest_or_draft(
            self.registry_digest, label="CalibrationRegistry.registry_digest"
        )
        if self.type != REGISTRY_TYPE:
            raise CalibrationRegistryError(f"registry type must be {REGISTRY_TYPE!r}")
        if self.authority_effect != REGISTRY_AUTHORITY_EFFECT:
            raise CalibrationRegistryError("calibration registry authority_effect must be none")
        if self.required_outcome_coverage != (
            "disproved",
            "proved",
            "unresolved",
        ):
            raise CalibrationRegistryError(
                "required_outcome_coverage must be exactly disproved/proved/unresolved"
            )
        ids = tuple(entry.calibration_id for entry in self.entries)
        if tuple(sorted(ids)) != ids or len(set(ids)) != len(ids):
            raise CalibrationRegistryError(
                "CalibrationRegistry.entries must be sorted by unique calibration_id"
            )
        package_paths = tuple(entry.package_binding.package_path for entry in self.entries)
        package_ids = tuple(entry.package_binding.package_id for entry in self.entries)
        if len(set(package_paths)) != len(package_paths):
            raise CalibrationRegistryError("calibration package paths must be unique")
        if len(set(package_ids)) != len(package_ids):
            raise CalibrationRegistryError("calibration package ids must be unique")
        outcomes = {entry.rehearsed_status.value for entry in self.entries}
        if any(
            control.disposition is FailureDisposition.UNRESOLVED_RESULT
            for entry in self.entries
            for control in entry.failure_controls
        ):
            outcomes.add("unresolved")
        if outcomes != set(self.required_outcome_coverage):
            raise CalibrationRegistryError(
                "registry entries do not provide the required rehearsal/control coverage"
            )


def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CalibrationRegistryError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _measure_json(value: Any, *, depth: int = 0) -> int:
    if depth > MAX_REGISTRY_DEPTH:
        raise CalibrationRegistryError("calibration registry exceeds maximum JSON depth")
    if isinstance(value, dict):
        return 1 + sum(_measure_json(item, depth=depth + 1) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_measure_json(item, depth=depth + 1) for item in value)
    return 1


def parse_calibration_registry(payload: bytes) -> CalibrationRegistry:
    """Strictly parse one canonical, LF-terminated calibration registry."""

    if not isinstance(payload, bytes):
        raise TypeError("calibration registry payload must be bytes")
    if not payload or len(payload) > MAX_REGISTRY_BYTES:
        raise CalibrationRegistryError(
            f"calibration registry must contain 1..{MAX_REGISTRY_BYTES} bytes"
        )
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise CalibrationRegistryError(
            "calibration registry must end in exactly one LF"
        )
    body = payload[:-1]
    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise CalibrationRegistryError("calibration registry must be UTF-8") from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                CalibrationRegistryError(f"non-finite JSON token {token!r} is forbidden")
            ),
        )
    except CalibrationRegistryError:
        raise
    except (json.JSONDecodeError, RecursionError, TypeError, ValueError) as exc:
        raise CalibrationRegistryError(f"invalid calibration registry JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise CalibrationRegistryError("calibration registry must be a JSON object")
    if _measure_json(value) > MAX_REGISTRY_NODES:
        raise CalibrationRegistryError("calibration registry exceeds maximum JSON size")
    try:
        canonical = canonical_json_bytes(value)
    except (SchemaValidationError, ValueError, TypeError) as exc:
        raise CalibrationRegistryError(str(exc)) from exc
    if body != canonical:
        raise CalibrationRegistryError(
            "calibration registry is not canonical JSON plus one LF"
        )
    try:
        registry = CalibrationRegistry.from_dict(value)
        assert isinstance(registry, CalibrationRegistry)
        require_record_digest(registry)
        for entry in registry.entries:
            require_record_digest(entry)
    except (SchemaValidationError, DigestValidationError, TypeError, ValueError) as exc:
        if isinstance(exc, CalibrationRegistryError):
            raise
        raise CalibrationRegistryError(str(exc)) from exc
    return registry


__all__ = [
    "CalibrationClassification",
    "CalibrationEntry",
    "CalibrationNonclaims",
    "CalibrationRegistry",
    "CalibrationRegistryError",
    "FailureControl",
    "FailureDisposition",
    "ImplementationLockScope",
    "LifecycleSummary",
    "NamedDigest",
    "PackageBinding",
    "PackageFileBinding",
    "ProducerBoundary",
    "ProducerReceiptProtocol",
    "REGISTRY_AUTHORITY_EFFECT",
    "REGISTRY_TYPE",
    "RehearsedStatus",
    "ReproductionSummary",
    "RoutePolarity",
    "ValidationSummary",
    "parse_calibration_registry",
]
