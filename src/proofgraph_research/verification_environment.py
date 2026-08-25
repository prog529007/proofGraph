"""Capability-neutral provenance for experimental distributed verification.

The frozen :class:`ResearchWorkOrder` and :class:`ResearchWorkCompletion`
profile-2 records remain unchanged.  The records in this module are companion
material with three deliberately separate meanings:

* :class:`WorkerExecutionEnvironmentIdentity` is a stable identity workers can
  advertise before receiving work;
* :class:`WorkerExecutionEnvironmentRequirement` binds that identity to one
  authority-inert worker execution;
* :class:`DeclaredWorkerEnvironmentClaim` is the worker/transport's
  unauthenticated statement that one lease ran under that requirement; and
* :class:`ConfiguredVerificationBoundary` aggregates the coordinator identity
  with the environment and runner requirements configured for checker replay.

The supported coordinator composition constructs
:class:`CoordinatorAcceptanceReceipt` only after trusted checker replay and
journal acceptance.  The receipt itself proves only canonical cross-binding
and derivable semantic consistency among the supplied replay result, terminal,
and configured verification boundary; it cannot prove caller identity,
ordering, journal existence, or that replay ran under the named configuration.
Those properties require the coordinator composition plus an identity-bearing
runner or isolation boundary and separate authentication/attestation.

No record here grants graph, promotion, closure, or mathematical authority.
Operating systems, architectures, and isolation backends are bounded labels,
not a Linux/x86-64 allowlist, so a qualified Darwin verifier can use the same
contract without weakening its policies.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import ClassVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from ._schema_cache import resolve_strict_model_annotations
from .distributed_contract import ResearchWorkCompletion, ResearchWorkOrder
from .journal import ResearchStepOutcome, ResearchStepTerminal
from .models import (
    CheckedResearchAttempt,
    ResearchCheckResult,
    ResearchCheckVerdict,
)


WORKER_EXECUTION_ENVIRONMENT_REQUIREMENT_PROFILE = (
    "proofgraph.research.worker-execution-environment-requirement/1"
)
WORKER_EXECUTION_ENVIRONMENT_IDENTITY_PROFILE = (
    "proofgraph.research.worker-execution-environment-identity/1"
)
DECLARED_WORKER_ENVIRONMENT_CLAIM_PROFILE = (
    "proofgraph.research.declared-worker-environment-claim/1"
)
CONFIGURED_VERIFICATION_BOUNDARY_PROFILE = (
    "proofgraph.research.configured-verification-boundary/1"
)
COORDINATOR_ACCEPTANCE_RECEIPT_PROFILE = (
    "proofgraph.research.coordinator-acceptance-receipt/1"
)

_CONSUMER_ID = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
_ENVIRONMENT_LABEL = re.compile(r"\A[a-z0-9][a-z0-9_.:+-]{0,127}\Z")
_MAX_LEASE_GENERATION = (1 << 63) - 1


class VerificationEnvironmentContractError(ValueError):
    """Valid environment records are not exactly cross-bound."""


def _digest(value: object, label: str, *, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"{label} must be a canonical digest") from exc


def _optional_digest(value: object, label: str) -> None:
    if value is not None:
        _digest(value, label)


def _digest_tuple(value: object, label: str) -> tuple[str, ...]:
    if type(value) is not tuple or not value:
        raise SchemaValidationError(f"{label} must be a nonempty exact tuple")
    checked = tuple(
        _digest(item, f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if checked != tuple(sorted(set(checked))):
        raise SchemaValidationError(f"{label} must be digest-sorted and unique")
    return checked


def _consumer_id(value: object, label: str) -> str:
    if type(value) is not str or _CONSUMER_ID.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} must be a bounded broker label")
    return value


def _lease_generation(value: object, label: str) -> int:
    if type(value) is not int or not 1 <= value <= _MAX_LEASE_GENERATION:
        raise SchemaValidationError(
            f"{label} must be a positive SQLite integer"
        )
    return value


def _environment_label(value: object, label: str) -> str:
    if type(value) is not str or _ENVIRONMENT_LABEL.fullmatch(value) is None:
        raise SchemaValidationError(
            f"{label} must be a bounded lowercase environment label"
        )
    return value


def _authority_constants(
    *,
    profile: object,
    expected_profile: str,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if profile != expected_profile or authority_effect != NO_AUTHORITY:
        raise SchemaValidationError(
            "verification-environment authority/profile constants changed"
        )
    if type(closure_created) is not bool or closure_created:
        raise SchemaValidationError(
            "verification-environment records cannot create closure"
        )
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        raise SchemaValidationError(
            "verification-environment records cannot create authoritative status"
        )


def _decode_canonical(payload: bytes, label: str) -> object:
    if type(payload) is not bytes:
        raise TypeError(f"{label} payload must be exact bytes")
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SchemaValidationError(f"{label} payload is not canonical JSON") from exc
    if canonical_json_bytes(decoded) != payload:
        raise SchemaValidationError(f"{label} payload is not canonically encoded")
    return decoded


def _to_bytes(record: StrictModel) -> bytes:
    record.require_valid_digest()
    return canonical_json_bytes(record.to_dict())


@dataclass(frozen=True, slots=True, kw_only=True)
class WorkerExecutionEnvironmentIdentity(StrictModel):
    """Stable, capability-neutral identity advertised by a worker pool.

    The digest is derived only from reusable execution policy and component
    manifests.  It contains no work, lease, host, or timestamp facts, so a
    broker can route against it before a worker sees a particular order.
    """

    IDENTITY_FIELD: ClassVar[str] = "worker_environment_identity_digest"

    schema_version: int = SCHEMA_VERSION
    worker_environment_identity_digest: str = ""
    environment_manifest_digest: str
    executor_identity_digest: str
    isolation_policy_digest: str
    resource_policy_digest: str
    network_policy_digest: str
    profile: str = WORKER_EXECUTION_ENVIRONMENT_IDENTITY_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "worker_environment_identity_digest",
            "environment_manifest_digest",
            "executor_identity_digest",
            "isolation_policy_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            _digest(
                getattr(self, name),
                f"WorkerExecutionEnvironmentIdentity.{name}",
                draft=name == "worker_environment_identity_digest",
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=WORKER_EXECUTION_ENVIRONMENT_IDENTITY_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "WorkerExecutionEnvironmentIdentity":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class WorkerExecutionEnvironmentRequirement(StrictModel):
    """Exact execution policy selected for one untrusted worker delivery.

    The opaque manifests may describe any operating system or architecture.
    This record deliberately says nothing about the environment that owns the
    coordinator or trusted checker.
    """

    IDENTITY_FIELD: ClassVar[str] = "worker_environment_requirement_digest"

    schema_version: int = SCHEMA_VERSION
    worker_environment_requirement_digest: str = ""
    work_digest: str
    worker_identity_digest: str
    worker_environment_identity_digest: str
    profile: str = WORKER_EXECUTION_ENVIRONMENT_REQUIREMENT_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "worker_environment_requirement_digest",
            "work_digest",
            "worker_identity_digest",
            "worker_environment_identity_digest",
        ):
            _digest(
                getattr(self, name),
                f"WorkerExecutionEnvironmentRequirement.{name}",
                draft=name == "worker_environment_requirement_digest",
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=WORKER_EXECUTION_ENVIRONMENT_REQUIREMENT_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        work: ResearchWorkOrder,
        worker_environment: WorkerExecutionEnvironmentIdentity,
    ) -> "WorkerExecutionEnvironmentRequirement":
        if type(work) is not ResearchWorkOrder:
            raise VerificationEnvironmentContractError(
                "worker environment requirement work has wrong type"
            )
        work.require_valid_digest()
        if type(worker_environment) is not WorkerExecutionEnvironmentIdentity:
            raise VerificationEnvironmentContractError(
                "worker environment requirement identity has wrong type"
            )
        worker_environment.require_valid_digest()
        return cls(
            work_digest=work.work_digest,
            worker_identity_digest=work.worker_identity_digest,
            worker_environment_identity_digest=(
                worker_environment.worker_environment_identity_digest
            ),
        ).with_digest()

    def require_for(
        self,
        work: ResearchWorkOrder,
        worker_environment: WorkerExecutionEnvironmentIdentity,
    ) -> None:
        self.require_valid_digest()
        expected = type(self).bind(work, worker_environment)
        if self != expected:
            raise VerificationEnvironmentContractError(
                "worker environment requirement differs from its work"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "WorkerExecutionEnvironmentRequirement":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class DeclaredWorkerEnvironmentClaim(StrictModel):
    """Unauthenticated claim about one worker lease's execution environment.

    Exact equality with the requirement means only that the worker declared
    the requested values.  It is not capability proof, remote attestation, or
    evidence that those values describe the process which produced a result.
    """

    IDENTITY_FIELD: ClassVar[str] = "worker_environment_claim_digest"

    schema_version: int = SCHEMA_VERSION
    worker_environment_claim_digest: str = ""
    worker_environment_requirement_digest: str
    worker_environment_identity_digest: str
    work_digest: str
    worker_identity_digest: str
    capability_report_digest: str
    lease_consumer_id: str
    lease_generation: int
    profile: str = DECLARED_WORKER_ENVIRONMENT_CLAIM_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "worker_environment_claim_digest",
            "worker_environment_requirement_digest",
            "worker_environment_identity_digest",
            "work_digest",
            "worker_identity_digest",
            "capability_report_digest",
        ):
            _digest(
                getattr(self, name),
                f"DeclaredWorkerEnvironmentClaim.{name}",
                draft=name == "worker_environment_claim_digest",
            )
        _consumer_id(
            self.lease_consumer_id,
            "DeclaredWorkerEnvironmentClaim.lease_consumer_id",
        )
        _lease_generation(
            self.lease_generation,
            "DeclaredWorkerEnvironmentClaim.lease_generation",
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=DECLARED_WORKER_ENVIRONMENT_CLAIM_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        requirement: WorkerExecutionEnvironmentRequirement,
        worker_environment: WorkerExecutionEnvironmentIdentity,
        *,
        capability_report_digest: str,
        lease_consumer_id: str,
        lease_generation: int,
    ) -> "DeclaredWorkerEnvironmentClaim":
        if type(requirement) is not WorkerExecutionEnvironmentRequirement:
            raise VerificationEnvironmentContractError(
                "worker environment claim requirement has wrong type"
            )
        requirement.require_valid_digest()
        if type(worker_environment) is not WorkerExecutionEnvironmentIdentity:
            raise VerificationEnvironmentContractError(
                "worker environment claim identity has wrong type"
            )
        worker_environment.require_valid_digest()
        if (
            requirement.worker_environment_identity_digest
            != worker_environment.worker_environment_identity_digest
        ):
            raise VerificationEnvironmentContractError(
                "worker environment claim identity differs from its requirement"
            )
        return cls(
            worker_environment_requirement_digest=(
                requirement.worker_environment_requirement_digest
            ),
            worker_environment_identity_digest=(
                worker_environment.worker_environment_identity_digest
            ),
            work_digest=requirement.work_digest,
            worker_identity_digest=requirement.worker_identity_digest,
            capability_report_digest=capability_report_digest,
            lease_consumer_id=lease_consumer_id,
            lease_generation=lease_generation,
        ).with_digest()

    def require_for(
        self,
        requirement: WorkerExecutionEnvironmentRequirement,
        worker_environment: WorkerExecutionEnvironmentIdentity,
        *,
        lease_consumer_id: str,
        lease_generation: int,
    ) -> None:
        self.require_valid_digest()
        expected = type(self).bind(
            requirement,
            worker_environment,
            capability_report_digest=self.capability_report_digest,
            lease_consumer_id=lease_consumer_id,
            lease_generation=lease_generation,
        )
        if self != expected:
            raise VerificationEnvironmentContractError(
                "declared worker environment differs from its requirement or lease"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DeclaredWorkerEnvironmentClaim":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ConfiguredVerificationBoundary(StrictModel):
    """Declarative aggregate around coordinator-owned checker replay.

    This record binds the configured coordinator identity together with the
    intended checker runner, platform, toolchain, sandbox, checker set, and
    policies.  It is not execution evidence, a host identity, or proof that the
    configured isolation boundary actually ran.  A future out-of-process
    verifier may split these concerns under a new profile.
    """

    IDENTITY_FIELD: ClassVar[str] = "configured_verification_boundary_digest"

    schema_version: int = SCHEMA_VERSION
    configured_verification_boundary_digest: str = ""
    operating_system: str
    architecture: str
    operating_system_manifest_digest: str
    runtime_manifest_digest: str
    toolchain_manifest_digest: str
    sandbox_manifest_digest: str
    coordinator_identity_digest: str
    checker_runner_identity_digest: str
    isolation_backend: str
    checker_identity_digests: tuple[str, ...]
    resource_policy_digest: str
    network_policy_digest: str
    profile: str = CONFIGURED_VERIFICATION_BOUNDARY_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "configured_verification_boundary_digest",
            "operating_system_manifest_digest",
            "runtime_manifest_digest",
            "toolchain_manifest_digest",
            "sandbox_manifest_digest",
            "coordinator_identity_digest",
            "checker_runner_identity_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            _digest(
                getattr(self, name),
                f"ConfiguredVerificationBoundary.{name}",
                draft=name == "configured_verification_boundary_digest",
            )
        _environment_label(
            self.operating_system,
            "ConfiguredVerificationBoundary.operating_system",
        )
        _environment_label(
            self.architecture,
            "ConfiguredVerificationBoundary.architecture",
        )
        _environment_label(
            self.isolation_backend,
            "ConfiguredVerificationBoundary.isolation_backend",
        )
        _digest_tuple(
            self.checker_identity_digests,
            "ConfiguredVerificationBoundary.checker_identity_digests",
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=CONFIGURED_VERIFICATION_BOUNDARY_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def require_checker(self, checker_identity_digest: str) -> None:
        checker = _digest(checker_identity_digest, "checker_identity_digest")
        self.require_valid_digest()
        if checker not in self.checker_identity_digests:
            raise VerificationEnvironmentContractError(
                "verification boundary does not bind the requested checker identity"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ConfiguredVerificationBoundary":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class CoordinatorAcceptanceReceipt(StrictModel):
    """Post-replay provenance linked to an accepted journal terminal.

    ``bind`` requires the exact trusted checker result and terminal already
    returned by the coordinator's acceptance path.  The canonical record thus
    distinguishes post-replay acceptance from pre-replay transport material.
    The configured verification-boundary digest remains declarative: this is
    not execution evidence, a host signature, or attestation and creates no
    authority itself.
    """

    IDENTITY_FIELD: ClassVar[str] = "acceptance_receipt_digest"

    schema_version: int = SCHEMA_VERSION
    acceptance_receipt_digest: str = ""
    work_digest: str
    completion_digest: str
    worker_environment_requirement_digest: str
    worker_environment_identity_digest: str
    worker_environment_claim_digest: str
    configured_verification_boundary_digest: str
    terminal_digest: str
    worker_identity_digest: str
    checker_identity_digest: str
    submission_digest: str | None = None
    telemetry_digest: str
    worker_reported_check_result_digest: str | None = None
    trusted_check_result_digest: str | None = None
    profile: str = COORDINATOR_ACCEPTANCE_RECEIPT_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "acceptance_receipt_digest",
            "work_digest",
            "completion_digest",
            "worker_environment_requirement_digest",
            "worker_environment_identity_digest",
            "worker_environment_claim_digest",
            "configured_verification_boundary_digest",
            "terminal_digest",
            "worker_identity_digest",
            "checker_identity_digest",
            "telemetry_digest",
        ):
            _digest(
                getattr(self, name),
                f"CoordinatorAcceptanceReceipt.{name}",
                draft=name == "acceptance_receipt_digest",
            )
        _optional_digest(
            self.submission_digest,
            "CoordinatorAcceptanceReceipt.submission_digest",
        )
        _optional_digest(
            self.worker_reported_check_result_digest,
            "CoordinatorAcceptanceReceipt.worker_reported_check_result_digest",
        )
        _optional_digest(
            self.trusted_check_result_digest,
            "CoordinatorAcceptanceReceipt.trusted_check_result_digest",
        )
        if self.submission_digest is None and (
            self.worker_reported_check_result_digest is not None
            or self.trusted_check_result_digest is not None
        ):
            raise SchemaValidationError(
                "CoordinatorAcceptanceReceipt check results require a submission"
            )
        if (
            self.submission_digest is not None
            and self.trusted_check_result_digest is None
        ):
            raise SchemaValidationError(
                "CoordinatorAcceptanceReceipt accepted submission requires a "
                "trusted checker result"
            )
        if (
            self.worker_reported_check_result_digest
            != self.trusted_check_result_digest
        ):
            raise SchemaValidationError(
                "CoordinatorAcceptanceReceipt worker and trusted check results differ"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=COORDINATOR_ACCEPTANCE_RECEIPT_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        requirement: WorkerExecutionEnvironmentRequirement,
        worker_environment: WorkerExecutionEnvironmentIdentity,
        claim: DeclaredWorkerEnvironmentClaim,
        configured_verification_boundary: ConfiguredVerificationBoundary,
        work: ResearchWorkOrder,
        completion: ResearchWorkCompletion,
        attempt: CheckedResearchAttempt,
        trusted_check_result: ResearchCheckResult | None,
        terminal: ResearchStepTerminal,
    ) -> "CoordinatorAcceptanceReceipt":
        if type(requirement) is not WorkerExecutionEnvironmentRequirement:
            raise VerificationEnvironmentContractError(
                "acceptance receipt worker requirement has wrong type"
            )
        if type(worker_environment) is not WorkerExecutionEnvironmentIdentity:
            raise VerificationEnvironmentContractError(
                "acceptance receipt worker environment has wrong type"
            )
        if type(claim) is not DeclaredWorkerEnvironmentClaim:
            raise VerificationEnvironmentContractError(
                "acceptance receipt worker claim has wrong type"
            )
        if type(configured_verification_boundary) is not ConfiguredVerificationBoundary:
            raise VerificationEnvironmentContractError(
                "acceptance receipt verification boundary has wrong type"
            )
        if type(work) is not ResearchWorkOrder:
            raise VerificationEnvironmentContractError(
                "acceptance receipt work has wrong type"
            )
        if type(completion) is not ResearchWorkCompletion:
            raise VerificationEnvironmentContractError(
                "acceptance receipt completion has wrong type"
            )
        if type(attempt) is not CheckedResearchAttempt:
            raise VerificationEnvironmentContractError(
                "acceptance receipt attempt has wrong type"
            )
        if type(terminal) is not ResearchStepTerminal:
            raise VerificationEnvironmentContractError(
                "acceptance receipt terminal has wrong type"
            )
        try:
            requirement.require_for(work, worker_environment)
            claim.require_for(
                requirement,
                worker_environment,
                lease_consumer_id=claim.lease_consumer_id,
                lease_generation=claim.lease_generation,
            )
            configured_verification_boundary.require_checker(work.checker_identity_digest)
            completion.require_for(work, attempt)
            terminal.require_valid_digest()
        except (TypeError, ValueError) as exc:
            raise VerificationEnvironmentContractError(
                "acceptance receipt components are not exactly cross-bound"
            ) from exc

        if attempt.submission is None:
            if trusted_check_result is not None:
                raise VerificationEnvironmentContractError(
                    "acceptance receipt has a trusted check without a submission"
                )
        else:
            if type(trusted_check_result) is not ResearchCheckResult:
                raise VerificationEnvironmentContractError(
                    "accepted submission requires an exact trusted checker replay"
                )
            trusted_check_result.require_for(attempt.action, attempt.submission)
        if trusted_check_result != attempt.check_result:
            raise VerificationEnvironmentContractError(
                "trusted checker replay differs from the accepted attempt"
            )

        expected_terminal = (
            work.campaign_digest,
            work.ordinal,
            work.decision_digest,
            work.action_digest,
            completion.submission_digest,
            completion.telemetry_digest,
            None
            if trusted_check_result is None
            else trusted_check_result.check_digest,
        )
        actual_terminal = (
            terminal.campaign_digest,
            terminal.ordinal,
            terminal.decision_digest,
            terminal.action_digest,
            terminal.submission_digest,
            terminal.telemetry_digest,
            terminal.check_result_digest,
        )
        if actual_terminal != expected_terminal:
            raise VerificationEnvironmentContractError(
                "accepted journal terminal differs from work or trusted replay"
            )

        expected_outcome = ResearchStepOutcome.FAILED
        expected_promoted: tuple[str, ...] = ()
        if trusted_check_result is not None:
            if trusted_check_result.verdict is ResearchCheckVerdict.VALID_CANDIDATE:
                expected_outcome = ResearchStepOutcome.COMPLETED
                expected_promoted = trusted_check_result.checked_output_digests
            elif trusted_check_result.verdict is ResearchCheckVerdict.INCONCLUSIVE:
                expected_outcome = ResearchStepOutcome.INCONCLUSIVE
        if (
            expected_outcome is ResearchStepOutcome.FAILED
            and attempt.telemetry.outcome == "inconclusive"
        ):
            expected_outcome = ResearchStepOutcome.INCONCLUSIVE

        output_digests = (
            ()
            if attempt.submission is None
            else tuple(
                sorted({item.payload_digest for item in attempt.submission.outputs})
            )
        )
        submission_bytes = (
            0
            if attempt.submission is None
            else sum(item.size_bytes for item in attempt.submission.outputs)
        )
        expected_wall_time_ms = (
            attempt.action.envelope.budget.max_wall_time_ms
            if attempt.telemetry.wall_time_ms is None
            else attempt.telemetry.wall_time_ms
        )
        known_ordinary = {
            *work.input_blob_digests,
            *terminal.derived_blob_digests,
            *output_digests,
        }
        if (
            terminal.outcome is not expected_outcome
            or terminal.promoted_blob_digests != expected_promoted
            or terminal.quarantined_blob_digests != output_digests
            or terminal.charged_wall_time_ms != expected_wall_time_ms
            or not set(work.input_blob_digests).issubset(
                terminal.ordinary_blob_digests
            )
            or not set(terminal.ordinary_blob_digests).issubset(known_ordinary)
            or terminal.charged_output_bytes < submission_bytes
        ):
            raise VerificationEnvironmentContractError(
                "accepted terminal contradicts derivable attempt semantics"
            )

        return cls(
            work_digest=work.work_digest,
            completion_digest=completion.completion_digest,
            worker_environment_requirement_digest=(
                requirement.worker_environment_requirement_digest
            ),
            worker_environment_identity_digest=(
                worker_environment.worker_environment_identity_digest
            ),
            worker_environment_claim_digest=claim.worker_environment_claim_digest,
            configured_verification_boundary_digest=(
                configured_verification_boundary.configured_verification_boundary_digest
            ),
            terminal_digest=terminal.terminal_digest,
            worker_identity_digest=work.worker_identity_digest,
            checker_identity_digest=work.checker_identity_digest,
            submission_digest=completion.submission_digest,
            telemetry_digest=completion.telemetry_digest,
            worker_reported_check_result_digest=completion.check_result_digest,
            trusted_check_result_digest=(
                None
                if trusted_check_result is None
                else trusted_check_result.check_digest
            ),
        ).with_digest()

    def require_for(
        self,
        requirement: WorkerExecutionEnvironmentRequirement,
        worker_environment: WorkerExecutionEnvironmentIdentity,
        claim: DeclaredWorkerEnvironmentClaim,
        configured_verification_boundary: ConfiguredVerificationBoundary,
        work: ResearchWorkOrder,
        completion: ResearchWorkCompletion,
        attempt: CheckedResearchAttempt,
        trusted_check_result: ResearchCheckResult | None,
        terminal: ResearchStepTerminal,
    ) -> None:
        self.require_valid_digest()
        expected = type(self).bind(
            requirement,
            worker_environment,
            claim,
            configured_verification_boundary,
            work,
            completion,
            attempt,
            trusted_check_result,
            terminal,
        )
        if self != expected:
            raise VerificationEnvironmentContractError(
                "coordinator acceptance receipt differs from accepted provenance"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CoordinatorAcceptanceReceipt":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


resolve_strict_model_annotations(
    WorkerExecutionEnvironmentIdentity,
    WorkerExecutionEnvironmentRequirement,
    DeclaredWorkerEnvironmentClaim,
    ConfiguredVerificationBoundary,
    CoordinatorAcceptanceReceipt,
)


__all__ = [
    "COORDINATOR_ACCEPTANCE_RECEIPT_PROFILE",
    "DECLARED_WORKER_ENVIRONMENT_CLAIM_PROFILE",
    "CONFIGURED_VERIFICATION_BOUNDARY_PROFILE",
    "WORKER_EXECUTION_ENVIRONMENT_IDENTITY_PROFILE",
    "WORKER_EXECUTION_ENVIRONMENT_REQUIREMENT_PROFILE",
    "CoordinatorAcceptanceReceipt",
    "DeclaredWorkerEnvironmentClaim",
    "VerificationEnvironmentContractError",
    "ConfiguredVerificationBoundary",
    "WorkerExecutionEnvironmentIdentity",
    "WorkerExecutionEnvironmentRequirement",
]
