"""Tiered production-verifier authority records and resolver.

This module is additive.  In particular, it does not widen any V1 authority
gate and it does not grant authority to the experimental executor or VM
contracts merely because one of their digests occurs in a profile.

Profiles describe stable verifier identities.  Qualification binds one exact
deployment and its environment to retained evidence.  Approval certifies that
qualification for one exact scope, while activation selects an exact run
configuration.  Persisted records are evidence of those decisions, not the
trust roots themselves.  A resolver accepts only an authenticated,
process-sealed, complete-replacement authority-state store.  Every digest
selected by that state must have an exact materialized record before any chain
can resolve.

Historical evidence is evaluated against its retained issuance timestamp.
Live issuance never accepts a caller clock: the authority-state store observes
non-regressing UTC inside its bounded lease at resolution and again after the
execution has completed, immediately before raw evidence construction.

The active context is a same-process capability, not a serialization format.
Its identity seal prevents accidental or adversarial structural copies from
crossing an authority gate.  Protecting against arbitrary code already running
inside the trusted Python interpreter (which could monkeypatch module globals
or call private implementation functions) is outside this boundary; such code
must instead be confined by the verifier process/executor isolation boundary.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import re
import threading
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar, TypeVar
import weakref

from .canonical import SCHEMA_VERSION, SchemaValidationError, validate_digest
from .errors import IntegrityError
from .models import StrictModel
from .verification_authority_state_v2 import (
    TrustedVerifierAuthorityStateStoreV2,
    TrustedVerifierAuthorityStateV2,
    require_trusted_verifier_authority_state_store_v2,
    require_trusted_verifier_authority_state_v2,
)

if TYPE_CHECKING:
    from .verification_deployment_review_v2 import ReviewedVerifierDeploymentV4


VERIFIER_PROFILE_V2_RECORD_TYPE = "proofgraph.verifier-profile/2"
VERIFIER_QUALIFICATION_V2_RECORD_TYPE = "proofgraph.verifier-qualification/2"
VERIFIER_APPROVAL_V2_RECORD_TYPE = "proofgraph.verifier-approval/2"
VERIFIER_ACTIVATION_V2_RECORD_TYPE = "proofgraph.verifier-activation/2"
VERIFIER_REVOCATION_V2_RECORD_TYPE = "proofgraph.verifier-revocation/2"
VERIFIER_APPROVAL_V2_DECISION = "approve-for-verification"


class VerifierAssuranceTier(str, Enum):
    """Closed production-verifier assurance tiers."""

    BASELINE = "baseline"
    HIGH_ASSURANCE = "high-assurance"


class VerifierOperatingSystem(str, Enum):
    """Operating systems supported by this authority schema."""

    LINUX = "linux"
    DARWIN = "darwin"


# Baseline is intentionally portable.  It requires the safety properties that
# can be evidenced by qualified Linux and macOS implementations without
# pretending that the two kernels expose identical mechanisms.  High assurance
# adds the stronger host, memory, socket, sandbox-interface, and recovery
# properties that must be demonstrated before that label is usable.
BASELINE_VERIFIER_CAPABILITIES: tuple[str, ...] = (
    "capability.self-test-fail-closed-run-bound",
    "checker.initial-executable-exact-identity",
    "checker.operational-semantic-corpus-qualified",
    "environment.clean-fixed",
    "execution.fresh-run",
    "file-descriptors.inherited-closed",
    "filesystem.staged-inputs-read-only",
    "filesystem.undeclared-read-denied",
    "filesystem.undeclared-write-denied",
    "launch.pre-input-isolated",
    "network.external-bind-denied",
    "network.external-connect-denied",
    "output.files-byte-bounded",
    "output.stderr-byte-bounded",
    "output.stdout-byte-bounded",
    "process.child-creation-denied",
    "resource.cpu-time-enforced",
    "resource.declared-memory-budget-enforced",
    "resource.open-files-enforced",
    "resource.wall-time-enforced",
    "signal.external-process-denied",
    "toolchain.critical-closure-exact",
)
HIGH_ASSURANCE_VERIFIER_CAPABILITIES: tuple[str, ...] = tuple(
    sorted(
        {
            *BASELINE_VERIFIER_CAPABILITIES,
            "host.immutable-attestation",
            "memory.aggregate-kernel-enforced",
            "network.socket-capability-denied",
            "recovery.fail-closed-qualified",
            "sandbox.supported-interface",
        }
    )
)


_CAPABILITY_REQUIREMENTS: Mapping[VerifierAssuranceTier, frozenset[str]] = (
    MappingProxyType(
        {
            VerifierAssuranceTier.BASELINE: frozenset(
                BASELINE_VERIFIER_CAPABILITIES
            ),
            VerifierAssuranceTier.HIGH_ASSURANCE: frozenset(
                HIGH_ASSURANCE_VERIFIER_CAPABILITIES
            ),
        }
    )
)
_TIER_RANK: Mapping[VerifierAssuranceTier, int] = MappingProxyType(
    {
        VerifierAssuranceTier.BASELINE: 1,
        VerifierAssuranceTier.HIGH_ASSURANCE: 2,
    }
)
_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_TOKEN_RE = re.compile(r"\A[a-z0-9][a-z0-9._+-]{0,127}(?:/[1-9][0-9]*)?\Z")
_CAPABILITY_RE = re.compile(r"\A[a-z][a-z0-9]*(?:[.-][a-z0-9]+)+\Z")
_SUPPORTED_ARCHITECTURES: Mapping[VerifierOperatingSystem, frozenset[str]] = (
    MappingProxyType(
        {
            VerifierOperatingSystem.LINUX: frozenset({"aarch64", "x86_64"}),
            VerifierOperatingSystem.DARWIN: frozenset({"arm64", "x86_64"}),
        }
    )
)
_ACTIVE_VERIFIER_FACTORY_TOKEN = object()
_RecordT = TypeVar("_RecordT", bound=StrictModel)


class VerifierAuthorityError(IntegrityError):
    """A record chain is not eligible to authorize verifier execution."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_record_type(value: object, expected: str, *, field: str) -> None:
    if type(value) is not str or value != expected:
        raise _schema_error(field, f"must be exactly {expected!r}")


def _require_text(value: object, *, field: str, maximum: int = 256) -> None:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value.encode("utf-8")) > maximum
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise _schema_error(field, "must be a bounded nonempty trimmed string")


def _require_token(value: object, *, field: str) -> None:
    if type(value) is not str or _TOKEN_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical lowercase identity token")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_digest_tuple(
    values: object,
    *,
    field: str,
    nonempty: bool = True,
) -> None:
    if type(values) is not tuple:
        raise _schema_error(field, "must be an immutable digest array")
    if nonempty and not values:
        raise _schema_error(field, "must not be empty")
    if tuple(sorted(set(values))) != values:
        raise _schema_error(field, "must be sorted and contain no duplicates")
    for value in values:
        _require_digest(value, field=field)


def _require_capabilities(values: object, *, field: str) -> None:
    if type(values) is not tuple:
        raise _schema_error(field, "must be an immutable capability array")
    if tuple(sorted(set(values))) != values:
        raise _schema_error(field, "must be sorted and contain no duplicates")
    for value in values:
        if type(value) is not str or _CAPABILITY_RE.fullmatch(value) is None:
            raise _schema_error(field, "contains a non-canonical capability name")


def _parse_timestamp(
    value: object,
    *,
    field: str,
    error_type: type[Exception] = SchemaValidationError,
) -> datetime:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise error_type(
            f"{field} must be a canonical RFC 3339 UTC timestamp ending in Z"
        )
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise error_type(f"{field} is not a valid UTC timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise error_type(f"{field} must use UTC")
    return parsed


def _require_platform(
    operating_system: VerifierOperatingSystem,
    architecture: str,
    isolation_backend: str,
    *,
    record_name: str,
) -> None:
    _require_token(architecture, field=f"{record_name}.architecture")
    _require_token(isolation_backend, field=f"{record_name}.isolation_backend")
    if architecture not in _SUPPORTED_ARCHITECTURES[operating_system]:
        allowed = ", ".join(sorted(_SUPPORTED_ARCHITECTURES[operating_system]))
        raise _schema_error(
            f"{record_name}.architecture",
            f"must be one of {allowed} for {operating_system.value}",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierProfileV2(StrictModel):
    """Stable identity of one platform/architecture/backend verifier profile."""

    IDENTITY_FIELD: ClassVar[str] = "profile_digest"

    schema_version: int = SCHEMA_VERSION
    profile_digest: str = ""
    record_type: str = VERIFIER_PROFILE_V2_RECORD_TYPE
    profile_id: str
    profile_version: int
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    executor_interface_digest: str
    executor_implementation_digest: str
    runner_implementation_digest: str
    critical_component_digests: tuple[str, ...]
    toolchain_manifest_digest: str
    checker_identity_digests: tuple[str, ...]
    validator_registry_digest: str
    verification_policy_digest: str
    isolation_policy_digest: str
    resource_policy_digest: str
    network_policy_digest: str
    required_capabilities: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_record_type(
            self.record_type,
            VERIFIER_PROFILE_V2_RECORD_TYPE,
            field=f"{name}.record_type",
        )
        _require_digest(self.profile_digest, field=f"{name}.profile_digest", draft=True)
        _require_token(self.profile_id, field=f"{name}.profile_id")
        if type(self.profile_version) is not int or self.profile_version < 1:
            raise _schema_error(
                f"{name}.profile_version", "must be a positive integer"
            )
        _require_platform(
            self.operating_system,
            self.architecture,
            self.isolation_backend,
            record_name=name,
        )
        for field in (
            "executor_interface_digest",
            "executor_implementation_digest",
            "runner_implementation_digest",
            "toolchain_manifest_digest",
            "validator_registry_digest",
            "verification_policy_digest",
            "isolation_policy_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        _require_digest_tuple(
            self.critical_component_digests,
            field=f"{name}.critical_component_digests",
        )
        _require_digest_tuple(
            self.checker_identity_digests,
            field=f"{name}.checker_identity_digests",
        )
        _require_capabilities(
            self.required_capabilities,
            field=f"{name}.required_capabilities",
        )
        missing = _CAPABILITY_REQUIREMENTS[self.assurance_tier].difference(
            self.required_capabilities
        )
        if missing:
            raise _schema_error(
                f"{name}.required_capabilities",
                f"is missing {self.assurance_tier.value} requirements: "
                + ", ".join(sorted(missing)),
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierQualificationV2(StrictModel):
    """Evidence-backed qualification of one exact profile deployment."""

    IDENTITY_FIELD: ClassVar[str] = "qualification_digest"

    schema_version: int = SCHEMA_VERSION
    qualification_digest: str = ""
    record_type: str = VERIFIER_QUALIFICATION_V2_RECORD_TYPE
    profile_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    deployment_review_digest: str
    candidate_digest: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    qualification_archive_digest: str
    qualification_archive_manifest_digest: str
    qualification_report_digest: str
    operational_corpus_digest: str
    operational_qualification_report_digest: str
    operational_qualification_archive_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    runtime_closure_digest: str
    capability_report_digest: str
    qualification_suite_digest: str
    evidence_digests: tuple[str, ...]
    verified_capabilities: tuple[str, ...]
    qualified_by: str
    qualified_at: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_record_type(
            self.record_type,
            VERIFIER_QUALIFICATION_V2_RECORD_TYPE,
            field=f"{name}.record_type",
        )
        for field in (
            "qualification_digest",
            "profile_digest",
            "deployment_review_digest",
            "candidate_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "qualification_archive_digest",
            "qualification_archive_manifest_digest",
            "qualification_report_digest",
            "operational_corpus_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "runtime_closure_digest",
            "capability_report_digest",
            "qualification_suite_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "qualification_digest",
            )
        _require_platform(
            self.operating_system,
            self.architecture,
            self.isolation_backend,
            record_name=name,
        )
        _require_digest_tuple(
            self.evidence_digests, field=f"{name}.evidence_digests"
        )
        _require_digest_tuple(
            self.operational_validator_checker_identity_digests,
            field=f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        _require_digest_tuple(
            self.reproduction_only_checker_identity_digests,
            field=f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        if set(self.operational_validator_checker_identity_digests).intersection(
            self.reproduction_only_checker_identity_digests
        ):
            raise _schema_error(
                f"{name}.operational_validator_checker_identity_digests",
                "must be disjoint from reproduction-only checker identities",
            )
        _require_capabilities(
            self.verified_capabilities,
            field=f"{name}.verified_capabilities",
        )
        _require_text(self.qualified_by, field=f"{name}.qualified_by")
        _parse_timestamp(self.qualified_at, field=f"{name}.qualified_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierApprovalV2(StrictModel):
    """Scoped certification record; authority still requires external trust."""

    IDENTITY_FIELD: ClassVar[str] = "approval_digest"

    schema_version: int = SCHEMA_VERSION
    approval_digest: str = ""
    record_type: str = VERIFIER_APPROVAL_V2_RECORD_TYPE
    decision: str = VERIFIER_APPROVAL_V2_DECISION
    profile_digest: str
    qualification_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    certification_scope_digest: str
    approved_by: str
    approved_at: str
    valid_from: str
    valid_until: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_record_type(
            self.record_type,
            VERIFIER_APPROVAL_V2_RECORD_TYPE,
            field=f"{name}.record_type",
        )
        if self.decision != VERIFIER_APPROVAL_V2_DECISION:
            raise _schema_error(
                f"{name}.decision",
                f"must be exactly {VERIFIER_APPROVAL_V2_DECISION!r}",
            )
        for field in (
            "approval_digest",
            "profile_digest",
            "qualification_digest",
            "certification_scope_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "approval_digest",
            )
        _require_platform(
            self.operating_system,
            self.architecture,
            self.isolation_backend,
            record_name=name,
        )
        _require_text(self.approved_by, field=f"{name}.approved_by")
        approved = _parse_timestamp(self.approved_at, field=f"{name}.approved_at")
        valid_from = _parse_timestamp(self.valid_from, field=f"{name}.valid_from")
        valid_until = _parse_timestamp(self.valid_until, field=f"{name}.valid_until")
        if not approved <= valid_from < valid_until:
            raise _schema_error(
                name,
                "requires approved_at <= valid_from < valid_until",
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierActivationV2(StrictModel):
    """Exact deployment/run selection; enablement remains external state."""

    IDENTITY_FIELD: ClassVar[str] = "activation_digest"

    schema_version: int = SCHEMA_VERSION
    activation_digest: str = ""
    record_type: str = VERIFIER_ACTIVATION_V2_RECORD_TYPE
    profile_digest: str
    qualification_digest: str
    approval_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    certification_scope_digest: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    run_configuration_digest: str
    activated_by: str
    activated_at: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_record_type(
            self.record_type,
            VERIFIER_ACTIVATION_V2_RECORD_TYPE,
            field=f"{name}.record_type",
        )
        for field in (
            "activation_digest",
            "profile_digest",
            "qualification_digest",
            "approval_digest",
            "certification_scope_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "run_configuration_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "activation_digest",
            )
        _require_platform(
            self.operating_system,
            self.architecture,
            self.isolation_backend,
            record_name=name,
        )
        _require_text(self.activated_by, field=f"{name}.activated_by")
        _parse_timestamp(self.activated_at, field=f"{name}.activated_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierRevocationV2(StrictModel):
    """Explicit revocation of an approval or one activation beneath it."""

    IDENTITY_FIELD: ClassVar[str] = "revocation_digest"

    schema_version: int = SCHEMA_VERSION
    revocation_digest: str = ""
    record_type: str = VERIFIER_REVOCATION_V2_RECORD_TYPE
    approval_digest: str
    activation_digest: str | None = None
    reason: str
    revoked_by: str
    revoked_at: str
    effective_at: str
    retroactive: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_record_type(
            self.record_type,
            VERIFIER_REVOCATION_V2_RECORD_TYPE,
            field=f"{name}.record_type",
        )
        _require_digest(
            self.revocation_digest, field=f"{name}.revocation_digest", draft=True
        )
        _require_digest(self.approval_digest, field=f"{name}.approval_digest")
        if self.activation_digest is not None:
            _require_digest(
                self.activation_digest, field=f"{name}.activation_digest"
            )
        _require_text(self.reason, field=f"{name}.reason", maximum=4096)
        _require_text(self.revoked_by, field=f"{name}.revoked_by")
        revoked = _parse_timestamp(self.revoked_at, field=f"{name}.revoked_at")
        effective = _parse_timestamp(self.effective_at, field=f"{name}.effective_at")
        if self.retroactive:
            if effective > revoked:
                raise _schema_error(
                    name, "a retroactive revocation cannot take effect in the future"
                )
        elif effective < revoked:
            raise _schema_error(
                name,
                "a non-retroactive revocation cannot predate its issuance",
            )


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class ActiveVerifierV2:
    """Factory-sealed context proving an exact verifier chain was resolved."""

    profile: VerifierProfileV2
    deployment_review: ReviewedVerifierDeploymentV4
    qualification: VerifierQualificationV2
    approval: VerifierApprovalV2
    activation: VerifierActivationV2
    authority_timestamp: str
    historical_resolution: bool

    def __init__(
        self,
        *,
        _factory_token: object,
        profile: VerifierProfileV2,
        deployment_review: ReviewedVerifierDeploymentV4,
        qualification: VerifierQualificationV2,
        approval: VerifierApprovalV2,
        activation: VerifierActivationV2,
        authority_timestamp: str,
        historical_resolution: bool,
    ) -> None:
        if _factory_token is not _ACTIVE_VERIFIER_FACTORY_TOKEN:
            raise TypeError(
                "ActiveVerifierV2 can only be created by VerifierAuthorityResolverV2"
            )
        object.__setattr__(self, "profile", profile)
        object.__setattr__(self, "deployment_review", deployment_review)
        object.__setattr__(self, "qualification", qualification)
        object.__setattr__(self, "approval", approval)
        object.__setattr__(self, "activation", activation)
        object.__setattr__(self, "authority_timestamp", authority_timestamp)
        object.__setattr__(self, "historical_resolution", historical_resolution)

    @property
    def assurance_tier(self) -> VerifierAssuranceTier:
        return self.profile.assurance_tier

    def require_execution_binding(
        self,
        *,
        operating_system: VerifierOperatingSystem | str,
        architecture: str,
        isolation_backend: str,
        deployment_configuration_digest: str,
        environment_manifest_digest: str,
        run_configuration_digest: str,
    ) -> None:
        """Reject substitution after authority resolution."""

        try:
            observed_os = VerifierOperatingSystem(operating_system)
        except (TypeError, ValueError) as exc:
            raise VerifierAuthorityError(
                "execution operating_system is unsupported"
            ) from exc
        expected = {
            "operating_system": self.profile.operating_system,
            "architecture": self.profile.architecture,
            "isolation_backend": self.profile.isolation_backend,
            "deployment_configuration_digest": (
                self.activation.deployment_configuration_digest
            ),
            "environment_manifest_digest": self.activation.environment_manifest_digest,
            "run_configuration_digest": self.activation.run_configuration_digest,
        }
        observed = {
            "operating_system": observed_os,
            "architecture": architecture,
            "isolation_backend": isolation_backend,
            "deployment_configuration_digest": deployment_configuration_digest,
            "environment_manifest_digest": environment_manifest_digest,
            "run_configuration_digest": run_configuration_digest,
        }
        for field, expected_value in expected.items():
            if observed[field] != expected_value:
                raise VerifierAuthorityError(
                    f"execution {field} does not match the active verifier"
                )


@dataclass(slots=True)
class _ActiveVerifierIdentitySeal:
    """Private identity snapshot with a lock-serialized lifecycle field."""

    reference: weakref.ReferenceType[ActiveVerifierV2]
    profile: VerifierProfileV2
    deployment_review: ReviewedVerifierDeploymentV4
    qualification: VerifierQualificationV2
    approval: VerifierApprovalV2
    activation: VerifierActivationV2
    profile_digest: str
    deployment_review_digest: str
    qualification_digest: str
    approval_digest: str
    activation_digest: str
    authority_timestamp: str
    historical_resolution: bool
    resolver: VerifierAuthorityResolverV2
    authority_state_store: TrustedVerifierAuthorityStateStoreV2
    lifecycle: str


_ACTIVE_VERIFIER_PENDING = "pending"
_ACTIVE_VERIFIER_CLAIMED = "claimed"
_ACTIVE_VERIFIER_FINALIZED = "finalized"
_ACTIVE_VERIFIER_SPENT = "spent"
_ACTIVE_VERIFIER_HISTORICAL = "historical"
_ISSUED_ACTIVE_VERIFIER_LOCK = threading.RLock()
_ISSUED_ACTIVE_VERIFIERS: dict[int, _ActiveVerifierIdentitySeal] = {}


def _register_active_verifier(
    active: ActiveVerifierV2,
    *,
    resolver: VerifierAuthorityResolverV2,
    authority_state_store: TrustedVerifierAuthorityStateStoreV2,
    lifecycle: str,
) -> ActiveVerifierV2:
    """Register one resolver-created object without equality-based membership."""

    identity = id(active)

    def discard(reference: weakref.ReferenceType[ActiveVerifierV2]) -> None:
        # The identity comparison also handles the theoretical case where an
        # object id is reused before a delayed weakref callback acquires the
        # lock: an older callback must never remove a newer seal.
        with _ISSUED_ACTIVE_VERIFIER_LOCK:
            current = _ISSUED_ACTIVE_VERIFIERS.get(identity)
            if current is not None and current.reference is reference:
                del _ISSUED_ACTIVE_VERIFIERS[identity]

    reference = weakref.ref(active, discard)
    seal = _ActiveVerifierIdentitySeal(
        reference=reference,
        profile=active.profile,
        deployment_review=active.deployment_review,
        qualification=active.qualification,
        approval=active.approval,
        activation=active.activation,
        profile_digest=active.profile.profile_digest,
        deployment_review_digest=active.deployment_review.deployment_review_digest,
        qualification_digest=active.qualification.qualification_digest,
        approval_digest=active.approval.approval_digest,
        activation_digest=active.activation.activation_digest,
        authority_timestamp=active.authority_timestamp,
        historical_resolution=active.historical_resolution,
        resolver=resolver,
        authority_state_store=authority_state_store,
        lifecycle=lifecycle,
    )
    with _ISSUED_ACTIVE_VERIFIER_LOCK:
        existing = _ISSUED_ACTIVE_VERIFIERS.get(identity)
        if existing is not None and existing.reference() is not None:
            raise AssertionError("live ActiveVerifierV2 identity collision")
        _ISSUED_ACTIVE_VERIFIERS[identity] = seal
    return active


def _require_active_integrity_locked(
    active: object,
) -> tuple[ActiveVerifierV2, _ActiveVerifierIdentitySeal]:
    if type(active) is not ActiveVerifierV2:
        raise VerifierAuthorityError(
            "runtime requires an exact resolver-issued ActiveVerifierV2"
        )
    seal = _ISSUED_ACTIVE_VERIFIERS.get(id(active))
    if seal is None or seal.reference() is not active:
        raise VerifierAuthorityError(
            "ActiveVerifierV2 identity was not issued by the authority resolver"
        )

    exact_objects = (
        ("profile", active.profile, seal.profile),
        ("deployment_review", active.deployment_review, seal.deployment_review),
        ("qualification", active.qualification, seal.qualification),
        ("approval", active.approval, seal.approval),
        ("activation", active.activation, seal.activation),
    )
    for field, observed, expected in exact_objects:
        if observed is not expected:
            raise VerifierAuthorityError(
                f"resolver-issued ActiveVerifierV2 {field} identity was mutated"
            )
    exact_scalars = (
        ("profile_digest", active.profile.profile_digest, seal.profile_digest),
        (
            "deployment_review_digest",
            active.deployment_review.deployment_review_digest,
            seal.deployment_review_digest,
        ),
        (
            "qualification_digest",
            active.qualification.qualification_digest,
            seal.qualification_digest,
        ),
        ("approval_digest", active.approval.approval_digest, seal.approval_digest),
        (
            "activation_digest",
            active.activation.activation_digest,
            seal.activation_digest,
        ),
        (
            "authority_timestamp",
            active.authority_timestamp,
            seal.authority_timestamp,
        ),
        (
            "historical_resolution",
            active.historical_resolution,
            seal.historical_resolution,
        ),
    )
    for field, observed, expected in exact_scalars:
        if type(observed) is not type(expected) or observed != expected:
            raise VerifierAuthorityError(
                f"resolver-issued ActiveVerifierV2 {field} was mutated"
            )
    for record in (
        active.profile,
        active.deployment_review,
        active.qualification,
        active.approval,
        active.activation,
    ):
        try:
            record.require_valid_digest()
        except (TypeError, ValueError) as exc:
            raise VerifierAuthorityError(
                "resolver-issued ActiveVerifierV2 contains a mutated record"
            ) from exc
    if type(seal.resolver) is not VerifierAuthorityResolverV2 or type(
        seal.authority_state_store
    ) is not TrustedVerifierAuthorityStateStoreV2:
        raise VerifierAuthorityError(
            "resolver-issued ActiveVerifierV2 authority binding was mutated"
        )
    if seal.historical_resolution:
        if seal.lifecycle != _ACTIVE_VERIFIER_HISTORICAL:
            raise VerifierAuthorityError(
                "historical ActiveVerifierV2 has an invalid lifecycle"
            )
    elif seal.lifecycle not in {
        _ACTIVE_VERIFIER_PENDING,
        _ACTIVE_VERIFIER_CLAIMED,
        _ACTIVE_VERIFIER_FINALIZED,
        _ACTIVE_VERIFIER_SPENT,
    }:
        raise VerifierAuthorityError("live ActiveVerifierV2 has an invalid lifecycle")
    if (
        seal.lifecycle in {_ACTIVE_VERIFIER_PENDING, _ACTIVE_VERIFIER_CLAIMED}
        and active.authority_timestamp != ""
    ):
        raise VerifierAuthorityError(
            "unfinalized ActiveVerifierV2 has a forged authority timestamp"
        )
    if (
        seal.lifecycle == _ACTIVE_VERIFIER_FINALIZED
        and active.authority_timestamp == ""
    ):
        raise VerifierAuthorityError(
            "finalized ActiveVerifierV2 lacks its authority timestamp"
        )
    return active, seal


def require_resolver_issued_active_verifier(active: object) -> ActiveVerifierV2:
    """Require a finalized live or reusable historical authority capability.

    Pending, claimed, and spent live capabilities are deliberately rejected by
    this general downstream gate.  Execution runtimes must atomically claim a
    pending capability and finalize it only after all execution validation.
    """

    with _ISSUED_ACTIVE_VERIFIER_LOCK:
        checked, seal = _require_active_integrity_locked(active)
        if seal.lifecycle not in {
            _ACTIVE_VERIFIER_FINALIZED,
            _ACTIVE_VERIFIER_HISTORICAL,
        }:
            raise VerifierAuthorityError(
                "live ActiveVerifierV2 is not finalized for downstream use"
            )
        return checked


def claim_resolver_issued_live_active_verifier(
    active: object,
) -> ActiveVerifierV2:
    """Atomically consume one pending live capability for one execution attempt."""

    with _ISSUED_ACTIVE_VERIFIER_LOCK:
        checked, seal = _require_active_integrity_locked(active)
        if checked.historical_resolution:
            raise VerifierAuthorityError(
                "historical ActiveVerifierV2 cannot issue a new execution"
            )
        if seal.lifecycle != _ACTIVE_VERIFIER_PENDING:
            raise VerifierAuthorityError(
                "live ActiveVerifierV2 was already claimed or consumed"
            )
        seal.lifecycle = _ACTIVE_VERIFIER_CLAIMED
        return checked


def finalize_claimed_live_active_verifier(
    active: object,
) -> ActiveVerifierV2:
    """Recheck current authority and finalize one claimed live capability.

    The store observation is the authority decision's linearization point.  A
    state transition completed before that observation is seen; a concurrent
    or later transition is ordered after the issued evidence.  Any failed
    recheck irreversibly spends the capability.
    """

    with _ISSUED_ACTIVE_VERIFIER_LOCK:
        checked, seal = _require_active_integrity_locked(active)
        if seal.lifecycle != _ACTIVE_VERIFIER_CLAIMED:
            raise VerifierAuthorityError(
                "only one claimed live ActiveVerifierV2 can be finalized"
            )
        resolver = seal.resolver
        authority_state_store = seal.authority_state_store

    try:
        authority_timestamp = resolver._finalize_live_active_verifier(
            checked,
            authority_state_store=authority_state_store,
        )
    except BaseException:
        with _ISSUED_ACTIVE_VERIFIER_LOCK:
            current = _ISSUED_ACTIVE_VERIFIERS.get(id(checked))
            if (
                current is seal
                and current.reference() is checked
                and current.lifecycle == _ACTIVE_VERIFIER_CLAIMED
            ):
                current.lifecycle = _ACTIVE_VERIFIER_SPENT
        raise

    with _ISSUED_ACTIVE_VERIFIER_LOCK:
        try:
            checked_again, current = _require_active_integrity_locked(checked)
            if (
                current is not seal
                or current.resolver is not resolver
                or current.authority_state_store is not authority_state_store
                or current.lifecycle != _ACTIVE_VERIFIER_CLAIMED
            ):
                raise VerifierAuthorityError(
                    "claimed ActiveVerifierV2 changed during authority finalization"
                )
            object.__setattr__(
                checked_again, "authority_timestamp", authority_timestamp
            )
            current.authority_timestamp = authority_timestamp
            current.lifecycle = _ACTIVE_VERIFIER_FINALIZED
            return checked_again
        except BaseException:
            current = _ISSUED_ACTIVE_VERIFIERS.get(id(checked))
            if (
                current is seal
                and current.reference() is checked
                and current.lifecycle == _ACTIVE_VERIFIER_CLAIMED
            ):
                current.lifecycle = _ACTIVE_VERIFIER_SPENT
            raise


def spend_claimed_live_active_verifier(active: object) -> None:
    """Burn a claimed/finalized live capability after a failed issuance attempt."""

    with _ISSUED_ACTIVE_VERIFIER_LOCK:
        checked, seal = _require_active_integrity_locked(active)
        if checked.historical_resolution:
            raise VerifierAuthorityError(
                "historical ActiveVerifierV2 is reusable and cannot be spent"
            )
        if seal.lifecycle not in {
            _ACTIVE_VERIFIER_CLAIMED,
            _ACTIVE_VERIFIER_FINALIZED,
        }:
            raise VerifierAuthorityError(
                "only a claimed or finalized live ActiveVerifierV2 can be spent"
            )
        seal.lifecycle = _ACTIVE_VERIFIER_SPENT


class VerifierAuthorityResolverV2:
    """Resolve exact records against externally trusted authority state."""

    __slots__ = (
        "_profiles",
        "_deployment_reviews",
        "_qualifications",
        "_approvals",
        "_activations",
        "_revocations",
        "_authority_state_store",
    )

    def __init__(
        self,
        *,
        profiles: Iterable[VerifierProfileV2],
        deployment_reviews: Iterable[ReviewedVerifierDeploymentV4],
        qualifications: Iterable[VerifierQualificationV2],
        approvals: Iterable[VerifierApprovalV2],
        activations: Iterable[VerifierActivationV2],
        authority_state_store: TrustedVerifierAuthorityStateStoreV2,
        revocations: Iterable[VerifierRevocationV2] = (),
    ) -> None:
        # Local import avoids a module cycle: reviewed deployments use the
        # authority enums and construct the qualification record defined here.
        from .verification_deployment_review_v2 import ReviewedVerifierDeploymentV4

        self._profiles = _index_records(
            profiles, VerifierProfileV2, "profile_digest"
        )
        self._deployment_reviews = _index_records(
            deployment_reviews,
            ReviewedVerifierDeploymentV4,
            "deployment_review_digest",
        )
        self._qualifications = _index_records(
            qualifications, VerifierQualificationV2, "qualification_digest"
        )
        self._approvals = _index_records(
            approvals, VerifierApprovalV2, "approval_digest"
        )
        self._activations = _index_records(
            activations, VerifierActivationV2, "activation_digest"
        )
        self._revocations = _index_records(
            revocations, VerifierRevocationV2, "revocation_digest"
        )
        try:
            self._authority_state_store = (
                require_trusted_verifier_authority_state_store_v2(
                    authority_state_store
                )
            )
            initial_state = self._authority_state_store.current_state
        except Exception as exc:
            raise VerifierAuthorityError(
                "resolver requires an exact authenticated authority-state store"
            ) from exc
        self._require_complete_authority_state_materialized(initial_state)

        logical_profiles: dict[tuple[str, int], str] = {}
        for profile in self._profiles.values():
            logical_id = (profile.profile_id, profile.profile_version)
            existing = logical_profiles.setdefault(logical_id, profile.profile_digest)
            if existing != profile.profile_digest:
                raise VerifierAuthorityError(
                    "one profile_id/profile_version cannot substitute multiple "
                    "platform, architecture, or backend profiles"
                )

    def _require_authority_state_store_identity(
        self,
        authority_state_store: TrustedVerifierAuthorityStateStoreV2,
    ) -> TrustedVerifierAuthorityStateStoreV2:
        """Require the exact process-sealed store bound at resolver creation."""

        if type(self) is not VerifierAuthorityResolverV2:
            raise VerifierAuthorityError("authority resolver has an inexact type")
        try:
            checked = require_trusted_verifier_authority_state_store_v2(
                authority_state_store
            )
            bound = require_trusted_verifier_authority_state_store_v2(
                self._authority_state_store
            )
        except Exception as exc:
            raise VerifierAuthorityError(
                "authority resolver state-store binding is invalid"
            ) from exc
        if checked is not bound:
            raise VerifierAuthorityError(
                "authority resolver state-store identity was substituted"
            )
        return checked

    def _require_complete_authority_state_materialized(
        self,
        state: TrustedVerifierAuthorityStateV2,
    ) -> TrustedVerifierAuthorityStateV2:
        """Fail closed unless every selected authority record is present."""

        try:
            checked = require_trusted_verifier_authority_state_v2(state)
        except Exception as exc:
            raise VerifierAuthorityError(
                "resolver authority state is not an authenticated exact state"
            ) from exc
        missing = (
            (
                "trusted approval record",
                set(checked.trusted_approval_digests).difference(self._approvals),
            ),
            (
                "current or historical activation record",
                set(checked.ever_enabled_activation_digests).difference(
                    self._activations
                ),
            ),
            (
                "trusted revocation record",
                set(checked.trusted_revocation_digests).difference(
                    self._revocations
                ),
            ),
        )
        for label, digests in missing:
            if digests:
                raise VerifierAuthorityError(
                    f"{label} is unavailable ({len(digests)} missing)"
                )
        return checked

    def resolve_for_issuance(
        self,
        activation_digest: str,
        *,
        minimum_assurance_tier: VerifierAssuranceTier | str,
        certification_scope_digest: str,
        operating_system: VerifierOperatingSystem | str,
        architecture: str,
        isolation_backend: str,
        deployment_configuration_digest: str,
        environment_manifest_digest: str,
        run_configuration_digest: str,
    ) -> ActiveVerifierV2:
        """Issue one pending live capability using internally observed UTC."""

        try:
            authority_state, observed_at = (
                self._authority_state_store.observe_current_live_state()
            )
        except Exception as exc:
            raise VerifierAuthorityError(
                "live authority state is unavailable or outside its lease"
            ) from exc

        return self._resolve(
            activation_digest,
            authority_state=authority_state,
            authority_timestamp=observed_at,
            historical_resolution=False,
            minimum_assurance_tier=minimum_assurance_tier,
            certification_scope_digest=certification_scope_digest,
            operating_system=operating_system,
            architecture=architecture,
            isolation_backend=isolation_backend,
            deployment_configuration_digest=deployment_configuration_digest,
            environment_manifest_digest=environment_manifest_digest,
            run_configuration_digest=run_configuration_digest,
        )

    def resolve_historical(
        self,
        activation_digest: str,
        *,
        evidence_issued_at: str,
        minimum_assurance_tier: VerifierAssuranceTier | str,
        certification_scope_digest: str,
        operating_system: VerifierOperatingSystem | str,
        architecture: str,
        isolation_backend: str,
        deployment_configuration_digest: str,
        environment_manifest_digest: str,
        run_configuration_digest: str,
    ) -> ActiveVerifierV2:
        """Resolve retained evidence using its issuance time, not today's time."""

        try:
            authority_state = self._authority_state_store.current_state
        except Exception as exc:
            raise VerifierAuthorityError(
                "historical resolution requires the current complete authority state"
            ) from exc

        return self._resolve(
            activation_digest,
            authority_state=authority_state,
            authority_timestamp=evidence_issued_at,
            historical_resolution=True,
            minimum_assurance_tier=minimum_assurance_tier,
            certification_scope_digest=certification_scope_digest,
            operating_system=operating_system,
            architecture=architecture,
            isolation_backend=isolation_backend,
            deployment_configuration_digest=deployment_configuration_digest,
            environment_manifest_digest=environment_manifest_digest,
            run_configuration_digest=run_configuration_digest,
        )

    def _resolve(
        self,
        activation_digest: str,
        *,
        authority_state: TrustedVerifierAuthorityStateV2,
        authority_timestamp: str,
        historical_resolution: bool,
        minimum_assurance_tier: VerifierAssuranceTier | str,
        certification_scope_digest: str,
        operating_system: VerifierOperatingSystem | str,
        architecture: str,
        isolation_backend: str,
        deployment_configuration_digest: str,
        environment_manifest_digest: str,
        run_configuration_digest: str,
        existing_active: ActiveVerifierV2 | None = None,
    ) -> ActiveVerifierV2:
        state = self._require_complete_authority_state_materialized(authority_state)
        _authority_digest(activation_digest, "activation_digest")
        activation_enabled = (
            state.historically_enabled_activation(activation_digest)
            if historical_resolution
            else state.enables_activation(activation_digest)
        )
        if not activation_enabled:
            raise VerifierAuthorityError(
                "activation digest is not selected by complete authority state"
            )
        activation = self._activations.get(activation_digest)
        if activation is None:
            raise VerifierAuthorityError("enabled activation record is unavailable")

        approval = self._approvals.get(activation.approval_digest)
        if approval is None:
            raise VerifierAuthorityError("activation approval record is unavailable")
        if not state.trusts_approval(approval.approval_digest):
            raise VerifierAuthorityError(
                "approval digest is not selected by complete authority state"
            )
        qualification = self._qualifications.get(activation.qualification_digest)
        if qualification is None:
            raise VerifierAuthorityError(
                "activation qualification record is unavailable"
            )
        deployment_review = self._deployment_reviews.get(
            qualification.deployment_review_digest
        )
        if deployment_review is None:
            raise VerifierAuthorityError(
                "qualification deployment-review record is unavailable"
            )
        profile = self._profiles.get(activation.profile_digest)
        if profile is None:
            raise VerifierAuthorityError("activation profile record is unavailable")

        try:
            required_tier = VerifierAssuranceTier(minimum_assurance_tier)
        except (TypeError, ValueError) as exc:
            raise VerifierAuthorityError(
                "minimum_assurance_tier is unsupported"
            ) from exc
        try:
            observed_os = VerifierOperatingSystem(operating_system)
        except (TypeError, ValueError) as exc:
            raise VerifierAuthorityError("operating_system is unsupported") from exc
        for field, value in (
            ("certification_scope_digest", certification_scope_digest),
            ("deployment_configuration_digest", deployment_configuration_digest),
            ("environment_manifest_digest", environment_manifest_digest),
            ("run_configuration_digest", run_configuration_digest),
        ):
            _authority_digest(value, field)
        _require_authority_token(architecture, "architecture")
        _require_authority_token(isolation_backend, "isolation_backend")
        authority_time = _parse_timestamp(
            authority_timestamp,
            field="authority_timestamp",
            error_type=VerifierAuthorityError,
        )

        _require_equal(
            "approval.profile_digest", approval.profile_digest, profile.profile_digest
        )
        _require_equal(
            "qualification.profile_digest",
            qualification.profile_digest,
            profile.profile_digest,
        )
        _require_equal(
            "deployment_review.profile_digest",
            deployment_review.profile_digest,
            profile.profile_digest,
        )
        _require_equal(
            "qualification.deployment_review_digest",
            qualification.deployment_review_digest,
            deployment_review.deployment_review_digest,
        )
        _require_equal(
            "approval.qualification_digest",
            approval.qualification_digest,
            qualification.qualification_digest,
        )
        _require_equal(
            "activation.qualification_digest",
            activation.qualification_digest,
            qualification.qualification_digest,
        )

        for field in (
            "assurance_tier",
            "operating_system",
            "architecture",
            "isolation_backend",
        ):
            expected = getattr(profile, field)
            _require_equal(
                f"deployment_review.{field}",
                getattr(deployment_review, field),
                expected,
            )
            _require_equal(f"qualification.{field}", getattr(qualification, field), expected)
            _require_equal(f"approval.{field}", getattr(approval, field), expected)
            _require_equal(f"activation.{field}", getattr(activation, field), expected)

        _require_equal(
            "activation.certification_scope_digest",
            activation.certification_scope_digest,
            approval.certification_scope_digest,
        )
        _require_equal(
            "requested certification_scope_digest",
            certification_scope_digest,
            approval.certification_scope_digest,
        )
        _require_equal(
            "activation.deployment_configuration_digest",
            activation.deployment_configuration_digest,
            qualification.deployment_configuration_digest,
        )
        for field in (
            "candidate_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "qualification_archive_digest",
            "qualification_archive_manifest_digest",
            "qualification_report_digest",
            "operational_corpus_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "runtime_closure_digest",
            "capability_report_digest",
            "qualification_suite_digest",
        ):
            _require_equal(
                f"qualification.{field}",
                getattr(qualification, field),
                getattr(deployment_review, field),
            )
        _require_equal(
            "qualification.evidence_digests",
            qualification.evidence_digests,
            deployment_review.qualification_evidence_digests,
        )
        _require_equal(
            "qualification.operational_validator_checker_identity_digests",
            qualification.operational_validator_checker_identity_digests,
            deployment_review.operational_validator_checker_identity_digests,
        )
        _require_equal(
            "qualification.reproduction_only_checker_identity_digests",
            qualification.reproduction_only_checker_identity_digests,
            deployment_review.reproduction_only_checker_identity_digests,
        )
        _require_equal(
            "qualification.verified_capabilities",
            qualification.verified_capabilities,
            deployment_review.verified_capabilities,
        )
        _require_equal(
            "activation.environment_manifest_digest",
            activation.environment_manifest_digest,
            qualification.environment_manifest_digest,
        )
        for field, observed, expected in (
            ("operating_system", observed_os, profile.operating_system),
            ("architecture", architecture, profile.architecture),
            ("isolation_backend", isolation_backend, profile.isolation_backend),
            (
                "deployment_configuration_digest",
                deployment_configuration_digest,
                activation.deployment_configuration_digest,
            ),
            (
                "environment_manifest_digest",
                environment_manifest_digest,
                activation.environment_manifest_digest,
            ),
            (
                "run_configuration_digest",
                run_configuration_digest,
                activation.run_configuration_digest,
            ),
        ):
            _require_equal(f"requested {field}", observed, expected)

        if _TIER_RANK[profile.assurance_tier] < _TIER_RANK[required_tier]:
            raise VerifierAuthorityError(
                f"{profile.assurance_tier.value} verifier does not satisfy "
                f"the {required_tier.value} requirement"
            )
        missing = set(profile.required_capabilities).difference(
            qualification.verified_capabilities
        )
        if missing:
            raise VerifierAuthorityError(
                "qualification did not verify required capabilities: "
                + ", ".join(sorted(missing))
            )

        qualified_at = _authority_record_time(
            qualification.qualified_at, "qualification.qualified_at"
        )
        reviewed_at = _authority_record_time(
            deployment_review.reviewed_at, "deployment_review.reviewed_at"
        )
        approved_at = _authority_record_time(
            approval.approved_at, "approval.approved_at"
        )
        valid_from = _authority_record_time(approval.valid_from, "approval.valid_from")
        valid_until = _authority_record_time(
            approval.valid_until, "approval.valid_until"
        )
        activated_at = _authority_record_time(
            activation.activated_at, "activation.activated_at"
        )
        if reviewed_at > qualified_at:
            raise VerifierAuthorityError("deployment review postdates qualification")
        if qualified_at > approved_at:
            raise VerifierAuthorityError("qualification postdates approval")
        # The independently trusted approval and activation selections do not
        # make a self-issued record chain safe.  Enforce the same separation at
        # consumption as the offline authority controller enforces at authoring,
        # so hand-built but selected records cannot bypass governance policy.
        decision_roles = (
            ("reviewer", deployment_review.reviewed_by),
            ("qualifier", qualification.qualified_by),
            ("approver", approval.approved_by),
            ("activator", activation.activated_by),
        )
        for index, (left_role, left_identity) in enumerate(decision_roles):
            for right_role, right_identity in decision_roles[index + 1 :]:
                if left_identity == right_identity:
                    raise VerifierAuthorityError(
                        "authority decision roles must be pairwise distinct: "
                        f"{left_role} and {right_role} share an identity"
                    )
        if not valid_from <= activated_at < valid_until:
            raise VerifierAuthorityError(
                "activation is outside the approval validity interval"
            )
        if not activated_at <= authority_time < valid_until:
            raise VerifierAuthorityError(
                "authority timestamp is before activation or at/after approval expiry"
            )

        for revocation_digest in state.trusted_revocation_digests:
            revocation = self._revocations[revocation_digest]
            if revocation.approval_digest != approval.approval_digest:
                continue
            if (
                revocation.activation_digest is not None
                and revocation.activation_digest != activation.activation_digest
            ):
                continue
            revoked_at = _authority_record_time(
                revocation.revoked_at, "revocation.revoked_at"
            )
            if revoked_at < approved_at:
                raise VerifierAuthorityError("trusted revocation predates its approval")
            if revocation.activation_digest is not None and revoked_at < activated_at:
                raise VerifierAuthorityError("trusted revocation predates its activation")
            effective_at = _authority_record_time(
                revocation.effective_at, "revocation.effective_at"
            )
            if revocation.retroactive or authority_time >= effective_at:
                raise VerifierAuthorityError(
                    f"verifier authority was explicitly revoked by "
                    f"{revocation.revocation_digest}"
                )

        if existing_active is not None:
            if type(existing_active) is not ActiveVerifierV2:
                raise VerifierAuthorityError(
                    "authority finalization requires the exact claimed active"
                )
            exact_chain = (
                (existing_active.profile, profile),
                (existing_active.deployment_review, deployment_review),
                (existing_active.qualification, qualification),
                (existing_active.approval, approval),
                (existing_active.activation, activation),
            )
            if any(observed is not expected for observed, expected in exact_chain):
                raise VerifierAuthorityError(
                    "authority chain changed during live finalization"
                )
            return existing_active

        active = ActiveVerifierV2(
                _factory_token=_ACTIVE_VERIFIER_FACTORY_TOKEN,
                profile=profile,
                deployment_review=deployment_review,
                qualification=qualification,
                approval=approval,
                activation=activation,
                authority_timestamp=(authority_timestamp if historical_resolution else ""),
                historical_resolution=historical_resolution,
            )
        return _register_active_verifier(
            active,
            resolver=self,
            authority_state_store=self._authority_state_store,
            lifecycle=(
                _ACTIVE_VERIFIER_HISTORICAL
                if historical_resolution
                else _ACTIVE_VERIFIER_PENDING
            ),
        )

    def _finalize_live_active_verifier(
        self,
        active: ActiveVerifierV2,
        *,
        authority_state_store: TrustedVerifierAuthorityStateStoreV2,
    ) -> str:
        """Linearize one post-execution authority recheck against current state."""

        authority_state_store = self._require_authority_state_store_identity(
            authority_state_store
        )
        try:
            authority_state, observed_at = (
                authority_state_store.observe_current_live_state()
            )
        except Exception as exc:
            raise VerifierAuthorityError(
                "live authority state is unavailable or outside its lease"
            ) from exc
        self._resolve(
            active.activation.activation_digest,
            authority_state=authority_state,
            authority_timestamp=observed_at,
            historical_resolution=False,
            minimum_assurance_tier=active.profile.assurance_tier,
            certification_scope_digest=(
                active.activation.certification_scope_digest
            ),
            operating_system=active.profile.operating_system,
            architecture=active.profile.architecture,
            isolation_backend=active.profile.isolation_backend,
            deployment_configuration_digest=(
                active.activation.deployment_configuration_digest
            ),
            environment_manifest_digest=(
                active.activation.environment_manifest_digest
            ),
            run_configuration_digest=active.activation.run_configuration_digest,
            existing_active=active,
        )
        return observed_at


def _index_records(
    records: Iterable[_RecordT],
    expected_type: type[_RecordT],
    identity_field: str,
) -> Mapping[str, _RecordT]:
    if isinstance(records, (str, bytes)):
        raise VerifierAuthorityError(
            f"{expected_type.__name__} records must be an iterable of records"
        )
    indexed: dict[str, _RecordT] = {}
    for record in records:
        if type(record) is not expected_type:
            raise VerifierAuthorityError(
                f"authority input must contain exact {expected_type.__name__} records"
            )
        try:
            record.require_valid_digest()
            reparsed = expected_type.from_dict(record.to_dict())
        except (TypeError, ValueError) as exc:
            raise VerifierAuthorityError(
                f"invalid persisted {expected_type.__name__} record"
            ) from exc
        if reparsed != record:
            raise VerifierAuthorityError(
                f"{expected_type.__name__} is not its canonical exact record"
            )
        identity = getattr(record, identity_field)
        if identity in indexed:
            raise VerifierAuthorityError(
                f"duplicate {expected_type.__name__} identity {identity}"
            )
        indexed[identity] = record
    return MappingProxyType(indexed)


def _authority_digest(value: object, field: str) -> None:
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise VerifierAuthorityError(f"{field} must be a canonical digest") from exc


def _require_authority_token(value: object, field: str) -> None:
    try:
        _require_token(value, field=field)
    except SchemaValidationError as exc:
        raise VerifierAuthorityError(str(exc)) from exc


def _authority_record_time(value: str, field: str) -> datetime:
    return _parse_timestamp(
        value, field=field, error_type=VerifierAuthorityError
    )


def _require_equal(field: str, observed: object, expected: object) -> None:
    if observed != expected:
        raise VerifierAuthorityError(f"{field} does not match its authority chain")


__all__ = [
    "ActiveVerifierV2",
    "BASELINE_VERIFIER_CAPABILITIES",
    "HIGH_ASSURANCE_VERIFIER_CAPABILITIES",
    "VERIFIER_ACTIVATION_V2_RECORD_TYPE",
    "VERIFIER_APPROVAL_V2_DECISION",
    "VERIFIER_APPROVAL_V2_RECORD_TYPE",
    "VERIFIER_PROFILE_V2_RECORD_TYPE",
    "VERIFIER_QUALIFICATION_V2_RECORD_TYPE",
    "VERIFIER_REVOCATION_V2_RECORD_TYPE",
    "VerifierActivationV2",
    "VerifierApprovalV2",
    "VerifierAssuranceTier",
    "VerifierAuthorityError",
    "VerifierAuthorityResolverV2",
    "VerifierOperatingSystem",
    "VerifierProfileV2",
    "VerifierQualificationV2",
    "VerifierRevocationV2",
    "claim_resolver_issued_live_active_verifier",
    "finalize_claimed_live_active_verifier",
    "require_resolver_issued_active_verifier",
    "spend_claimed_live_active_verifier",
]
