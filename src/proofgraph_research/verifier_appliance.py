"""Authority-inert companion records for an experimental verifier appliance.

The existing :class:`ResearchWorkOrder` and :class:`ResearchWorkCompletion`
profile-2 records are intentionally unchanged.  These records wrap that frozen
exchange with an exact appliance requirement, one capability observation, and
one deterministic run receipt.  They do not authenticate an appliance, prove
that code executed, grant promotion authority, or replace coordinator-owned
checking and journal mutation.  A future remote protocol needs a separately
designed authenticated or attested channel before these records can cross a
trust boundary.

Volatile host facts such as the Mac model, hypervisor, timestamps, and timings
are deliberately absent.  They belong in separate host-run provenance and
must not silently change the semantic appliance identity.  A receipt does bind
the broker consumer and positive lease generation because those facts fence
the exact delivery that produced it; they are not part of the reusable
appliance identity.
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
from .models import CheckedResearchAttempt


VERIFIER_APPLIANCE_IDENTITY_PROFILE = (
    "proofgraph.research.verifier-appliance-identity/1"
)
VERIFIER_APPLIANCE_WORK_BINDING_PROFILE = (
    "proofgraph.research.verifier-appliance-work-binding/1"
)
VERIFIER_APPLIANCE_OBSERVATION_PROFILE = (
    "proofgraph.research.verifier-appliance-observation/1"
)
VERIFIER_APPLIANCE_RUN_RECEIPT_PROFILE = (
    "proofgraph.research.verifier-appliance-run-receipt/1"
)

VERIFIER_APPLIANCE_SYSTEM = "linux"
VERIFIER_APPLIANCE_MACHINE = "x86_64"
VERIFIER_APPLIANCE_ISOLATION_BACKEND = "linux-landlock-seccomp/1"

_CONSUMER_ID = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
_MAX_LEASE_GENERATION = (1 << 63) - 1


class VerifierApplianceContractError(ValueError):
    """Appliance records are individually valid but not exactly cross-bound."""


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


def _consumer_id(value: object) -> str:
    if type(value) is not str or _CONSUMER_ID.fullmatch(value) is None:
        raise SchemaValidationError(
            "VerifierApplianceRunReceipt.lease_consumer_id must be a bounded "
            "broker label"
        )
    return value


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
            "verifier appliance authority/profile constants changed"
        )
    if type(closure_created) is not bool or closure_created:
        raise SchemaValidationError("verifier appliance records cannot create closure")
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        raise SchemaValidationError(
            "verifier appliance records cannot create authoritative status"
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
class VerifierApplianceIdentity(StrictModel):
    """Semantic identity of the current Linux/x86-64 verifier appliance.

    The manifest digests are expected to resolve to deployment-owned canonical
    inventories.  This contract binds their identities without claiming that a
    particular machine booted or measured them.
    """

    IDENTITY_FIELD: ClassVar[str] = "appliance_identity_digest"

    schema_version: int = SCHEMA_VERSION
    appliance_identity_digest: str = ""
    system: str
    machine: str
    image_manifest_digest: str
    kernel_manifest_digest: str
    runtime_manifest_digest: str
    toolchain_manifest_digest: str
    sandbox_manifest_digest: str
    executor_authority_digest: str
    isolation_backend: str
    checker_identity_digests: tuple[str, ...]
    resource_policy_digest: str
    network_policy_digest: str
    profile: str = VERIFIER_APPLIANCE_IDENTITY_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "appliance_identity_digest",
            "image_manifest_digest",
            "kernel_manifest_digest",
            "runtime_manifest_digest",
            "toolchain_manifest_digest",
            "sandbox_manifest_digest",
            "executor_authority_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            _digest(
                getattr(self, name),
                f"VerifierApplianceIdentity.{name}",
                draft=name == "appliance_identity_digest",
            )
        _digest_tuple(
            self.checker_identity_digests,
            "VerifierApplianceIdentity.checker_identity_digests",
        )
        if self.system != VERIFIER_APPLIANCE_SYSTEM:
            raise SchemaValidationError(
                "VerifierApplianceIdentity.system must be linux"
            )
        if self.machine != VERIFIER_APPLIANCE_MACHINE:
            raise SchemaValidationError(
                "VerifierApplianceIdentity.machine must be x86_64"
            )
        if self.isolation_backend != VERIFIER_APPLIANCE_ISOLATION_BACKEND:
            raise SchemaValidationError(
                "VerifierApplianceIdentity.isolation_backend differs from the "
                "current production verifier"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=VERIFIER_APPLIANCE_IDENTITY_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def require_checker(self, checker_identity_digest: str) -> None:
        checker = _digest(checker_identity_digest, "checker_identity_digest")
        self.require_valid_digest()
        if checker not in self.checker_identity_digests:
            raise VerifierApplianceContractError(
                "verifier appliance does not bind the requested checker identity"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "VerifierApplianceIdentity":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierApplianceWorkBinding(StrictModel):
    """Add one exact appliance requirement around a frozen profile-2 order."""

    IDENTITY_FIELD: ClassVar[str] = "work_binding_digest"

    schema_version: int = SCHEMA_VERSION
    work_binding_digest: str = ""
    work_digest: str
    appliance_identity_digest: str
    worker_identity_digest: str
    checker_identity_digest: str
    executor_authority_digest: str
    isolation_backend: str
    profile: str = VERIFIER_APPLIANCE_WORK_BINDING_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "work_binding_digest",
            "work_digest",
            "appliance_identity_digest",
            "worker_identity_digest",
            "checker_identity_digest",
            "executor_authority_digest",
        ):
            _digest(
                getattr(self, name),
                f"VerifierApplianceWorkBinding.{name}",
                draft=name == "work_binding_digest",
            )
        if self.isolation_backend != VERIFIER_APPLIANCE_ISOLATION_BACKEND:
            raise SchemaValidationError(
                "VerifierApplianceWorkBinding.isolation_backend differs from the "
                "current production verifier"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=VERIFIER_APPLIANCE_WORK_BINDING_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        work: ResearchWorkOrder,
        appliance: VerifierApplianceIdentity,
    ) -> "VerifierApplianceWorkBinding":
        if type(work) is not ResearchWorkOrder:
            raise VerifierApplianceContractError("appliance work has wrong type")
        if type(appliance) is not VerifierApplianceIdentity:
            raise VerifierApplianceContractError("appliance identity has wrong type")
        work.require_valid_digest()
        appliance.require_valid_digest()
        appliance.require_checker(work.checker_identity_digest)
        return cls(
            work_digest=work.work_digest,
            appliance_identity_digest=appliance.appliance_identity_digest,
            worker_identity_digest=work.worker_identity_digest,
            checker_identity_digest=work.checker_identity_digest,
            executor_authority_digest=appliance.executor_authority_digest,
            isolation_backend=appliance.isolation_backend,
        ).with_digest()

    def require_for(
        self,
        work: ResearchWorkOrder,
        appliance: VerifierApplianceIdentity,
    ) -> None:
        self.require_valid_digest()
        expected = type(self).bind(work, appliance)
        if self != expected:
            raise VerifierApplianceContractError(
                "appliance work binding differs from its work or appliance identity"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "VerifierApplianceWorkBinding":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierApplianceObservation(StrictModel):
    """One exact capability-report observation of an appliance identity.

    This is a declared observation, not remote attestation.  The capability
    report digest is retained separately so probing can evolve without adding
    volatile host facts to the appliance identity.
    """

    IDENTITY_FIELD: ClassVar[str] = "observation_digest"

    schema_version: int = SCHEMA_VERSION
    observation_digest: str = ""
    appliance_identity_digest: str
    system: str
    machine: str
    image_manifest_digest: str
    kernel_manifest_digest: str
    runtime_manifest_digest: str
    toolchain_manifest_digest: str
    sandbox_manifest_digest: str
    executor_authority_digest: str
    isolation_backend: str
    checker_identity_digests: tuple[str, ...]
    resource_policy_digest: str
    network_policy_digest: str
    capability_report_digest: str
    profile: str = VERIFIER_APPLIANCE_OBSERVATION_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "observation_digest",
            "appliance_identity_digest",
            "image_manifest_digest",
            "kernel_manifest_digest",
            "runtime_manifest_digest",
            "toolchain_manifest_digest",
            "sandbox_manifest_digest",
            "executor_authority_digest",
            "resource_policy_digest",
            "network_policy_digest",
            "capability_report_digest",
        ):
            _digest(
                getattr(self, name),
                f"VerifierApplianceObservation.{name}",
                draft=name == "observation_digest",
            )
        _digest_tuple(
            self.checker_identity_digests,
            "VerifierApplianceObservation.checker_identity_digests",
        )
        if self.system != VERIFIER_APPLIANCE_SYSTEM:
            raise SchemaValidationError(
                "VerifierApplianceObservation.system must be linux"
            )
        if self.machine != VERIFIER_APPLIANCE_MACHINE:
            raise SchemaValidationError(
                "VerifierApplianceObservation.machine must be x86_64"
            )
        if self.isolation_backend != VERIFIER_APPLIANCE_ISOLATION_BACKEND:
            raise SchemaValidationError(
                "VerifierApplianceObservation.isolation_backend differs from the "
                "current production verifier"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=VERIFIER_APPLIANCE_OBSERVATION_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        appliance: VerifierApplianceIdentity,
        *,
        capability_report_digest: str,
    ) -> "VerifierApplianceObservation":
        if type(appliance) is not VerifierApplianceIdentity:
            raise VerifierApplianceContractError("appliance identity has wrong type")
        appliance.require_valid_digest()
        _digest(capability_report_digest, "capability_report_digest")
        return cls(
            appliance_identity_digest=appliance.appliance_identity_digest,
            system=appliance.system,
            machine=appliance.machine,
            image_manifest_digest=appliance.image_manifest_digest,
            kernel_manifest_digest=appliance.kernel_manifest_digest,
            runtime_manifest_digest=appliance.runtime_manifest_digest,
            toolchain_manifest_digest=appliance.toolchain_manifest_digest,
            sandbox_manifest_digest=appliance.sandbox_manifest_digest,
            executor_authority_digest=appliance.executor_authority_digest,
            isolation_backend=appliance.isolation_backend,
            checker_identity_digests=appliance.checker_identity_digests,
            resource_policy_digest=appliance.resource_policy_digest,
            network_policy_digest=appliance.network_policy_digest,
            capability_report_digest=capability_report_digest,
        ).with_digest()

    def require_for(self, appliance: VerifierApplianceIdentity) -> None:
        self.require_valid_digest()
        expected = type(self).bind(
            appliance,
            capability_report_digest=self.capability_report_digest,
        )
        if self != expected:
            raise VerifierApplianceContractError(
                "appliance observation differs from its appliance identity"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "VerifierApplianceObservation":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierApplianceRunReceipt(StrictModel):
    """Cross-bind one worker completion to declared appliance provenance.

    The broker creates this structural link before coordinator-local trusted
    checker replay.  The record reports exact desired component identities,
    not evidence that the worker or checker ran under them.  In particular it
    has no signature, attestation statement, authority bit, or promotion
    effect.  Trusted code must still establish where the record came from
    before using it as provenance.
    """

    IDENTITY_FIELD: ClassVar[str] = "run_receipt_digest"

    schema_version: int = SCHEMA_VERSION
    run_receipt_digest: str = ""
    work_binding_digest: str
    work_digest: str
    appliance_identity_digest: str
    appliance_observation_digest: str
    completion_digest: str
    lease_consumer_id: str
    lease_generation: int
    worker_identity_digest: str
    checker_identity_digest: str
    submission_digest: str | None = None
    telemetry_digest: str
    check_result_digest: str | None = None
    executor_authority_digest: str
    isolation_backend: str
    profile: str = VERIFIER_APPLIANCE_RUN_RECEIPT_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "run_receipt_digest",
            "work_binding_digest",
            "work_digest",
            "appliance_identity_digest",
            "appliance_observation_digest",
            "completion_digest",
            "worker_identity_digest",
            "checker_identity_digest",
            "telemetry_digest",
            "executor_authority_digest",
        ):
            _digest(
                getattr(self, name),
                f"VerifierApplianceRunReceipt.{name}",
                draft=name == "run_receipt_digest",
            )
        _optional_digest(
            self.submission_digest,
            "VerifierApplianceRunReceipt.submission_digest",
        )
        _optional_digest(
            self.check_result_digest,
            "VerifierApplianceRunReceipt.check_result_digest",
        )
        if self.check_result_digest is not None and self.submission_digest is None:
            raise SchemaValidationError(
                "VerifierApplianceRunReceipt check result requires a submission"
            )
        _consumer_id(self.lease_consumer_id)
        if (
            type(self.lease_generation) is not int
            or not 1 <= self.lease_generation <= _MAX_LEASE_GENERATION
        ):
            raise SchemaValidationError(
                "VerifierApplianceRunReceipt.lease_generation must be a positive "
                "SQLite integer"
            )
        if self.isolation_backend != VERIFIER_APPLIANCE_ISOLATION_BACKEND:
            raise SchemaValidationError(
                "VerifierApplianceRunReceipt.isolation_backend differs from the "
                "current production verifier"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=VERIFIER_APPLIANCE_RUN_RECEIPT_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        work_binding: VerifierApplianceWorkBinding,
        appliance: VerifierApplianceIdentity,
        observation: VerifierApplianceObservation,
        work: ResearchWorkOrder,
        completion: ResearchWorkCompletion,
        attempt: CheckedResearchAttempt,
        *,
        lease_consumer_id: str,
        lease_generation: int,
    ) -> "VerifierApplianceRunReceipt":
        if type(work_binding) is not VerifierApplianceWorkBinding:
            raise VerifierApplianceContractError(
                "run receipt work binding has wrong type"
            )
        if type(appliance) is not VerifierApplianceIdentity:
            raise VerifierApplianceContractError(
                "run receipt appliance identity has wrong type"
            )
        if type(observation) is not VerifierApplianceObservation:
            raise VerifierApplianceContractError(
                "run receipt appliance observation has wrong type"
            )
        if type(work) is not ResearchWorkOrder:
            raise VerifierApplianceContractError("run receipt work has wrong type")
        if type(completion) is not ResearchWorkCompletion:
            raise VerifierApplianceContractError(
                "run receipt completion has wrong type"
            )
        if type(attempt) is not CheckedResearchAttempt:
            raise VerifierApplianceContractError("run receipt attempt has wrong type")
        try:
            work_binding.require_for(work, appliance)
            observation.require_for(appliance)
            completion.require_for(work, attempt)
        except (TypeError, ValueError) as exc:
            raise VerifierApplianceContractError(
                "run receipt components are not exactly cross-bound"
            ) from exc
        return cls(
            work_binding_digest=work_binding.work_binding_digest,
            work_digest=work.work_digest,
            appliance_identity_digest=appliance.appliance_identity_digest,
            appliance_observation_digest=observation.observation_digest,
            completion_digest=completion.completion_digest,
            lease_consumer_id=lease_consumer_id,
            lease_generation=lease_generation,
            worker_identity_digest=work.worker_identity_digest,
            checker_identity_digest=work.checker_identity_digest,
            submission_digest=completion.submission_digest,
            telemetry_digest=completion.telemetry_digest,
            check_result_digest=completion.check_result_digest,
            executor_authority_digest=appliance.executor_authority_digest,
            isolation_backend=appliance.isolation_backend,
        ).with_digest()

    def require_for(
        self,
        work_binding: VerifierApplianceWorkBinding,
        appliance: VerifierApplianceIdentity,
        observation: VerifierApplianceObservation,
        work: ResearchWorkOrder,
        completion: ResearchWorkCompletion,
        attempt: CheckedResearchAttempt,
        *,
        lease_consumer_id: str,
        lease_generation: int,
    ) -> None:
        self.require_valid_digest()
        expected = type(self).bind(
            work_binding,
            appliance,
            observation,
            work,
            completion,
            attempt,
            lease_consumer_id=lease_consumer_id,
            lease_generation=lease_generation,
        )
        if self != expected:
            raise VerifierApplianceContractError(
                "run receipt differs from its work, appliance, completion, or check"
            )

    def to_bytes(self) -> bytes:
        return _to_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "VerifierApplianceRunReceipt":
        result = cls.from_dict(  # type: ignore[arg-type]
            _decode_canonical(payload, cls.__name__)
        )
        assert type(result) is cls
        return result


resolve_strict_model_annotations(
    VerifierApplianceIdentity,
    VerifierApplianceWorkBinding,
    VerifierApplianceObservation,
    VerifierApplianceRunReceipt,
)


__all__ = [
    "VERIFIER_APPLIANCE_IDENTITY_PROFILE",
    "VERIFIER_APPLIANCE_ISOLATION_BACKEND",
    "VERIFIER_APPLIANCE_MACHINE",
    "VERIFIER_APPLIANCE_OBSERVATION_PROFILE",
    "VERIFIER_APPLIANCE_RUN_RECEIPT_PROFILE",
    "VERIFIER_APPLIANCE_SYSTEM",
    "VERIFIER_APPLIANCE_WORK_BINDING_PROFILE",
    "VerifierApplianceContractError",
    "VerifierApplianceIdentity",
    "VerifierApplianceObservation",
    "VerifierApplianceRunReceipt",
    "VerifierApplianceWorkBinding",
]
