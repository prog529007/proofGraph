"""Fenced, authority-inert control plane for the distributed research POC.

This module deliberately separates *operational* control from ProofGraph's
mathematical journal.  It models the coordinator-owned state needed for a
small dynamic fleet and for bounded UI steering without importing a broker,
mutating a broker row, appending a research step, or granting a claim any
mathematical authority.

The protocol has three mutation boundaries:

* an authenticated operator submits one of five typed commands (join, drain,
  pause, resume, or prioritize);
* a pending worker proves possession of its out-of-band enrollment credential
  and becomes active; and
* a draining worker acknowledges that it has stopped and becomes drained.

Private bearer/enrollment credentials are method arguments only.  The control
plane retains their SHA-256 digests for comparison, while canonical requests,
receipts, audit records, and UI snapshots contain public identities only.  All
accepted mutations execute under :class:`CoordinatorFence.guard`, use an
expected-revision comparison, and are idempotent by actor plus idempotency key.

This remains a single-coordinator research implementation.  The default is an
in-memory seam; an optional SQLite registry durably recovers control state and
shares claim arbitration with the private broker.  A separate private-mTLS
HTTP adapter wires it to workers and the operator UI.  It does not claim
failover, credential rotation/revocation, or broker-side preemption.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hmac
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Callable, ClassVar, Mapping, TypeAlias

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from .distributed_runtime import CoordinatorFence, CoordinatorTermFence
from .distributed_control_sqlite_schema import (
    DURABLE_CONTROL_REGISTRY_INTERFACE,
    DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION,
    DURABLE_CONTROL_SCHEMA,
    DURABLE_CONTROL_SCHEMA_OBJECT_NAMES,
    DURABLE_CONTROL_SCHEMA_OBJECTS,
    normalized_control_sql,
)
from .distributed_static import (
    DISTRIBUTED_PRINCIPAL_PATTERN,
    StaticWorkerEnrollment,
)
from .distributed_wire import _decode_canonical_object


EXPERIMENTAL_DISTRIBUTED_CONTROL_INTERFACE = (
    "proofgraph.research.experimental-distributed-control/1"
)
CONTROL_REQUEST_PROFILE = "proofgraph.research.operational-control-request/1"
CONTROL_RECEIPT_PROFILE = "proofgraph.research.operational-control-receipt/1"
CONTROL_AUDIT_PROFILE = "proofgraph.research.operational-control-audit/1"
WORKER_ACTIVATION_PROFILE = "proofgraph.research.worker-activation-request/1"
WORKER_DRAIN_ACK_PROFILE = "proofgraph.research.worker-drain-acknowledgement/1"
CONTROL_SNAPSHOT_PROFILE = "proofgraph.research.operational-control-snapshot/1"
WORKER_CONTROL_STATUS_PROFILE = "proofgraph.research.worker-control-status/1"

CONTROL_REQUEST_TYPE = "DistributedControlRequest@1"
CONTROL_RECEIPT_TYPE = "DistributedControlReceipt@1"
CONTROL_AUDIT_TYPE = "DistributedControlAudit@1"
WORKER_ACTIVATION_REQUEST_TYPE = "DistributedWorkerActivationRequest@1"
WORKER_DRAIN_ACK_TYPE = "DistributedWorkerDrainAcknowledgement@1"
CONTROL_SNAPSHOT_TYPE = "DistributedControlSnapshot@1"
WORKER_CONTROL_STATUS_TYPE = "DistributedWorkerControlStatus@1"
ACTIVE_CAMPAIGN_PRIORITY_VIEW_TYPE = "DistributedActiveCampaignPriorityView@1"
ACTIVE_CAMPAIGN_PRIORITY_VIEW_PROFILE = (
    "proofgraph.research.active-campaign-priority-view/1"
)

# Control records can cause operational effects, so they are not observations.
# They nevertheless have no mathematical authority and can never create a
# closure or authoritative research status.
OPERATIONAL_CONTROL_AUTHORITY = "operational_non_mathematical"

CONTROL_SCOPE_WORKERS_JOIN = "workers.join"
CONTROL_SCOPE_WORKERS_DRAIN = "workers.drain"
CONTROL_SCOPE_CAMPAIGNS_PAUSE = "campaigns.pause"
CONTROL_SCOPE_CAMPAIGNS_RESUME = "campaigns.resume"
CONTROL_SCOPE_CAMPAIGNS_PRIORITIZE = "campaigns.prioritize"
CONTROL_SCOPE_NODES_STEER = "nodes.steer"
# Keep this legacy grant set stable.  Node steering is a separate,
# explicitly opted-in service; adding it here would silently broaden callers
# that historically requested all distributed-control scopes.
CONTROL_SCOPES = frozenset(
    {
        CONTROL_SCOPE_WORKERS_JOIN,
        CONTROL_SCOPE_WORKERS_DRAIN,
        CONTROL_SCOPE_CAMPAIGNS_PAUSE,
        CONTROL_SCOPE_CAMPAIGNS_RESUME,
        CONTROL_SCOPE_CAMPAIGNS_PRIORITIZE,
    }
)
OPERATOR_SCOPES = CONTROL_SCOPES | {CONTROL_SCOPE_NODES_STEER}

MAX_CONTROL_RECORD_BYTES = 256 * 1024
MAX_CONTROL_REQUEST_TTL_MS = 10 * 60 * 1000
MAX_CONTROL_WORKERS = 256
# This is a structural decoding/storage guard, not a campaign scheduling
# budget.  The active adaptive fleet retains its separate 256-campaign bound
# and the local launcher normally exposes only three runnable campaigns.  A
# deadline-governed run may nevertheless accumulate more than 256 historical
# one-node campaigns, so durable registration must not recreate a hidden
# theorem-exploration ceiling.
MAX_CONTROL_CAMPAIGNS = 100_000
MAX_CONTROL_AUDITS = 16_384
MAX_CONTROL_SNAPSHOT_AUDITS = 256
MAX_CONTROL_PRIORITY = 1_000
_MAX_TIMESTAMP = (1 << 63) - 1

# Keep coordinator, operator, and worker principals interoperable with the
# static topology and HTTP consumer-label boundary.  Colons are reserved for
# the server's unambiguous ``principal:consumer`` composition.
_IDENTIFIER = re.compile(DISTRIBUTED_PRINCIPAL_PATTERN)
_IDEMPOTENCY_KEY = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
_BEARER_TOKEN = re.compile(r"\A[A-Za-z0-9_.~+-]{32,256}\Z")


class DistributedControlError(ValueError):
    """A control record or requested operational transition is invalid."""


class DistributedControlUnauthorized(DistributedControlError):
    """A bearer credential or its requested scope was not authorized."""


class DistributedControlConflict(DistributedControlError):
    """A revision, idempotency key, or state transition conflicts."""


class DistributedControlReplayRejected(DistributedControlError):
    """A request is stale, premature, expired, or bound to another epoch."""


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} is not a bounded identity")
    return value


def _idempotency_key(value: object) -> str:
    if type(value) is not str or _IDEMPOTENCY_KEY.fullmatch(value) is None:
        raise SchemaValidationError("idempotency_key is not a bounded token")
    return value


def _timestamp(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_TIMESTAMP:
        raise SchemaValidationError(f"{label} is outside its bound")
    return value


def _revision(value: object, label: str = "control revision") -> int:
    if type(value) is not int or not 0 <= value <= _MAX_TIMESTAMP:
        raise SchemaValidationError(f"{label} is outside its bound")
    return value


def _priority(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_CONTROL_PRIORITY:
        raise SchemaValidationError("campaign priority is outside its bound")
    return value


def _token_digest(token: object, label: str) -> str:
    if type(token) is not str or _BEARER_TOKEN.fullmatch(token) is None:
        raise DistributedControlUnauthorized(f"{label} is invalid")
    return sha256_digest(token.encode("ascii"))


def _authority_constants(
    *,
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
    operational_only: object,
) -> None:
    if (
        authority != OPERATIONAL_CONTROL_AUTHORITY
        or authority_effect != NO_AUTHORITY
        or closure_created is not False
        or authoritative_status_created is not False
        or operational_only is not True
    ):
        raise SchemaValidationError(
            "distributed control records cannot create mathematical authority"
        )


def _record_bytes(record: StrictModel) -> bytes:
    payload = canonical_json_bytes(record.to_dict())
    if not 0 < len(payload) <= MAX_CONTROL_RECORD_BYTES:
        raise DistributedControlError("control record exceeds its byte cap")
    return payload


def _record_object(payload: bytes, label: str) -> dict[str, Any]:
    try:
        return _decode_canonical_object(
            payload,
            label=label,
            maximum=MAX_CONTROL_RECORD_BYTES,
        )
    except (TypeError, ValueError) as exc:
        raise DistributedControlError(f"{label} is not strict canonical JSON") from exc


def _clock_ms(clock_ns: Callable[[], int]) -> int:
    value = clock_ns()
    if type(value) is not int or not 0 <= value <= _MAX_TIMESTAMP:
        raise DistributedControlError("control clock returned an invalid timestamp")
    return value // 1_000_000


def _require_request_window(
    *,
    issued_at_unix_ms: int,
    expires_at_unix_ms: int,
    now_unix_ms: int,
) -> None:
    if expires_at_unix_ms < issued_at_unix_ms:
        raise SchemaValidationError("control request expiration predates issuance")
    if expires_at_unix_ms - issued_at_unix_ms > MAX_CONTROL_REQUEST_TTL_MS:
        raise SchemaValidationError("control request lifetime exceeds its bound")
    if now_unix_ms < issued_at_unix_ms:
        raise DistributedControlReplayRejected("control request is not yet valid")
    if now_unix_ms > expires_at_unix_ms:
        raise DistributedControlReplayRejected("control request has expired")


@dataclass(frozen=True, slots=True, kw_only=True)
class ControlWorkerCapability(StrictModel):
    """One exact worker/checker implementation pair."""

    schema_version: int = SCHEMA_VERSION
    worker_identity_digest: str
    checker_identity_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_digest(self.worker_identity_digest)
        validate_digest(self.checker_identity_digest)


def _capabilities(
    value: tuple[ControlWorkerCapability, ...],
) -> tuple[ControlWorkerCapability, ...]:
    if type(value) is not tuple or not 1 <= len(value) <= 4_096:
        raise SchemaValidationError("worker capabilities are empty or unbounded")
    keys = tuple(
        (item.worker_identity_digest, item.checker_identity_digest) for item in value
    )
    if keys != tuple(sorted(set(keys))):
        raise SchemaValidationError(
            "worker capabilities must be sorted and duplicate-free"
        )
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class JoinWorkerCommand(StrictModel):
    schema_version: int = SCHEMA_VERSION
    command_kind: str = "join"
    principal_id: str
    bootstrap_manifest_digest: str
    client_certificate_digest: str
    capabilities: tuple[ControlWorkerCapability, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.command_kind != "join":
            raise SchemaValidationError("join command kind changed")
        _identifier(self.principal_id, "worker principal")
        validate_digest(self.bootstrap_manifest_digest)
        validate_digest(self.client_certificate_digest)
        _capabilities(self.capabilities)

    @property
    def enrollment_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True, kw_only=True)
class DrainWorkerCommand(StrictModel):
    schema_version: int = SCHEMA_VERSION
    command_kind: str = "drain"
    principal_id: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.command_kind != "drain":
            raise SchemaValidationError("drain command kind changed")
        _identifier(self.principal_id, "worker principal")


@dataclass(frozen=True, slots=True, kw_only=True)
class PauseCampaignCommand(StrictModel):
    schema_version: int = SCHEMA_VERSION
    command_kind: str = "pause"
    campaign_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.command_kind != "pause":
            raise SchemaValidationError("pause command kind changed")
        validate_digest(self.campaign_digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class ResumeCampaignCommand(StrictModel):
    schema_version: int = SCHEMA_VERSION
    command_kind: str = "resume"
    campaign_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.command_kind != "resume":
            raise SchemaValidationError("resume command kind changed")
        validate_digest(self.campaign_digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class PrioritizeCampaignCommand(StrictModel):
    schema_version: int = SCHEMA_VERSION
    command_kind: str = "prioritize"
    campaign_digest: str
    priority: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.command_kind != "prioritize":
            raise SchemaValidationError("prioritize command kind changed")
        validate_digest(self.campaign_digest)
        _priority(self.priority)


DistributedControlCommand: TypeAlias = (
    JoinWorkerCommand
    | DrainWorkerCommand
    | PauseCampaignCommand
    | ResumeCampaignCommand
    | PrioritizeCampaignCommand
)


_COMMAND_SCOPES: dict[type[StrictModel], str] = {
    JoinWorkerCommand: CONTROL_SCOPE_WORKERS_JOIN,
    DrainWorkerCommand: CONTROL_SCOPE_WORKERS_DRAIN,
    PauseCampaignCommand: CONTROL_SCOPE_CAMPAIGNS_PAUSE,
    ResumeCampaignCommand: CONTROL_SCOPE_CAMPAIGNS_RESUME,
    PrioritizeCampaignCommand: CONTROL_SCOPE_CAMPAIGNS_PRIORITIZE,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedControlRequest(StrictModel):
    """Digest-bound operator command with one bounded replay window."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = CONTROL_REQUEST_TYPE
    request_digest: str = ""
    profile: str = CONTROL_REQUEST_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    operator_principal_id: str
    idempotency_key: str
    expected_revision: int
    issued_at_unix_ms: int
    expires_at_unix_ms: int
    command: DistributedControlCommand

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != CONTROL_REQUEST_TYPE or self.profile != CONTROL_REQUEST_PROFILE:
            raise SchemaValidationError("control request type/profile changed")
        if self.request_digest != "":
            validate_digest(self.request_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        _identifier(self.operator_principal_id, "operator principal")
        _idempotency_key(self.idempotency_key)
        _revision(self.expected_revision, "expected control revision")
        _timestamp(self.issued_at_unix_ms, "request issue time")
        _timestamp(self.expires_at_unix_ms, "request expiration time")
        _require_request_window(
            issued_at_unix_ms=self.issued_at_unix_ms,
            expires_at_unix_ms=self.expires_at_unix_ms,
            now_unix_ms=self.issued_at_unix_ms,
        )
        if type(self.command) not in _COMMAND_SCOPES:
            raise SchemaValidationError("control command type is unsupported")

    @classmethod
    def bind(
        cls,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
        operator_principal_id: str,
        idempotency_key: str,
        expected_revision: int,
        issued_at_unix_ms: int,
        expires_at_unix_ms: int,
        command: DistributedControlCommand,
    ) -> "DistributedControlRequest":
        return cls(
            coordinator_id=coordinator_id,
            coordinator_epoch=coordinator_epoch,
            operator_principal_id=operator_principal_id,
            idempotency_key=idempotency_key,
            expected_revision=expected_revision,
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
            command=command,
        ).with_digest()

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedControlRequest":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "control request")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedWorkerActivationRequest(StrictModel):
    """Public half of pending-worker credential proof."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = WORKER_ACTIVATION_REQUEST_TYPE
    request_digest: str = ""
    profile: str = WORKER_ACTIVATION_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    worker_principal_id: str
    enrollment_digest: str
    idempotency_key: str
    expected_revision: int
    issued_at_unix_ms: int
    expires_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != WORKER_ACTIVATION_REQUEST_TYPE
            or self.profile != WORKER_ACTIVATION_PROFILE
        ):
            raise SchemaValidationError("worker activation type/profile changed")
        if self.request_digest != "":
            validate_digest(self.request_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        _identifier(self.worker_principal_id, "worker principal")
        validate_digest(self.enrollment_digest)
        _idempotency_key(self.idempotency_key)
        _revision(self.expected_revision, "expected control revision")
        _timestamp(self.issued_at_unix_ms, "activation issue time")
        _timestamp(self.expires_at_unix_ms, "activation expiration time")
        _require_request_window(
            issued_at_unix_ms=self.issued_at_unix_ms,
            expires_at_unix_ms=self.expires_at_unix_ms,
            now_unix_ms=self.issued_at_unix_ms,
        )

    @classmethod
    def bind(
        cls,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
        worker_principal_id: str,
        enrollment_digest: str,
        idempotency_key: str,
        expected_revision: int,
        issued_at_unix_ms: int,
        expires_at_unix_ms: int,
    ) -> "DistributedWorkerActivationRequest":
        return cls(
            coordinator_id=coordinator_id,
            coordinator_epoch=coordinator_epoch,
            worker_principal_id=worker_principal_id,
            enrollment_digest=enrollment_digest,
            idempotency_key=idempotency_key,
            expected_revision=expected_revision,
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
        ).with_digest()

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedWorkerActivationRequest":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "worker activation request")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedWorkerDrainAcknowledgement(StrictModel):
    """Public half of a draining worker's stopped-work acknowledgement."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = WORKER_DRAIN_ACK_TYPE
    request_digest: str = ""
    profile: str = WORKER_DRAIN_ACK_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    worker_principal_id: str
    enrollment_digest: str
    idempotency_key: str
    expected_revision: int
    issued_at_unix_ms: int
    expires_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != WORKER_DRAIN_ACK_TYPE or self.profile != WORKER_DRAIN_ACK_PROFILE:
            raise SchemaValidationError("worker drain acknowledgement type/profile changed")
        if self.request_digest != "":
            validate_digest(self.request_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        _identifier(self.worker_principal_id, "worker principal")
        validate_digest(self.enrollment_digest)
        _idempotency_key(self.idempotency_key)
        _revision(self.expected_revision, "expected control revision")
        _timestamp(self.issued_at_unix_ms, "drain acknowledgement issue time")
        _timestamp(self.expires_at_unix_ms, "drain acknowledgement expiration time")
        _require_request_window(
            issued_at_unix_ms=self.issued_at_unix_ms,
            expires_at_unix_ms=self.expires_at_unix_ms,
            now_unix_ms=self.issued_at_unix_ms,
        )

    @classmethod
    def bind(
        cls,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
        worker_principal_id: str,
        enrollment_digest: str,
        idempotency_key: str,
        expected_revision: int,
        issued_at_unix_ms: int,
        expires_at_unix_ms: int,
    ) -> "DistributedWorkerDrainAcknowledgement":
        return cls(
            coordinator_id=coordinator_id,
            coordinator_epoch=coordinator_epoch,
            worker_principal_id=worker_principal_id,
            enrollment_digest=enrollment_digest,
            idempotency_key=idempotency_key,
            expected_revision=expected_revision,
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
        ).with_digest()

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedWorkerDrainAcknowledgement":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "worker drain acknowledgement")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedControlAudit(StrictModel):
    """Immutable public audit fact for one accepted operational transition."""

    IDENTITY_FIELD: ClassVar[str] = "audit_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = CONTROL_AUDIT_TYPE
    audit_digest: str = ""
    profile: str = CONTROL_AUDIT_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    request_digest: str
    request_kind: str
    idempotency_key: str
    actor_kind: str
    actor_principal_id: str
    authorized_scope: str
    command_kind: str
    target_kind: str
    target_id: str
    prior_state: str
    new_state: str
    prior_revision: int
    new_revision: int
    occurred_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != CONTROL_AUDIT_TYPE or self.profile != CONTROL_AUDIT_PROFILE:
            raise SchemaValidationError("control audit type/profile changed")
        if self.audit_digest != "":
            validate_digest(self.audit_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        validate_digest(self.request_digest)
        if self.request_kind not in {"operator_command", "worker_activation", "worker_drain_ack"}:
            raise SchemaValidationError("control audit request kind is unsupported")
        _idempotency_key(self.idempotency_key)
        if self.actor_kind not in {"operator", "worker"}:
            raise SchemaValidationError("control audit actor kind is unsupported")
        _identifier(self.actor_principal_id, "audit actor")
        if self.authorized_scope not in CONTROL_SCOPES | {"worker.activate", "worker.drain_ack"}:
            raise SchemaValidationError("control audit scope is unsupported")
        if self.command_kind not in {
            "join",
            "drain",
            "pause",
            "resume",
            "prioritize",
            "activate",
            "drain_ack",
        }:
            raise SchemaValidationError("control audit command kind is unsupported")
        if self.target_kind not in {"worker", "campaign"}:
            raise SchemaValidationError("control audit target kind is unsupported")
        if self.target_kind == "worker":
            _identifier(self.target_id, "worker audit target")
        else:
            validate_digest(self.target_id)
        for value, label in (
            (self.prior_state, "prior state"),
            (self.new_state, "new state"),
        ):
            if type(value) is not str or not value or len(value.encode("utf-8")) > 128:
                raise SchemaValidationError(f"control audit {label} is invalid")
        _revision(self.prior_revision, "prior control revision")
        _revision(self.new_revision, "new control revision")
        if self.new_revision != self.prior_revision + 1:
            raise SchemaValidationError("control audit revision did not advance once")
        _timestamp(self.occurred_at_unix_ms, "control audit time")

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedControlAudit":
        return cls.from_dict(_record_object(payload, "control audit"))  # type: ignore[return-value]


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedControlReceipt(StrictModel):
    """Canonical response binding a request to its accepted public audit."""

    IDENTITY_FIELD: ClassVar[str] = "receipt_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = CONTROL_RECEIPT_TYPE
    receipt_digest: str = ""
    profile: str = CONTROL_RECEIPT_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    request_digest: str
    idempotency_key: str
    actor_principal_id: str
    command_kind: str
    target_kind: str
    target_id: str
    prior_state: str
    new_state: str
    prior_revision: int
    new_revision: int
    audit_digest: str
    accepted_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != CONTROL_RECEIPT_TYPE or self.profile != CONTROL_RECEIPT_PROFILE:
            raise SchemaValidationError("control receipt type/profile changed")
        if self.receipt_digest != "":
            validate_digest(self.receipt_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        validate_digest(self.request_digest)
        validate_digest(self.audit_digest)
        _idempotency_key(self.idempotency_key)
        _identifier(self.actor_principal_id, "receipt actor")
        if self.command_kind not in {
            "join",
            "drain",
            "pause",
            "resume",
            "prioritize",
            "activate",
            "drain_ack",
        }:
            raise SchemaValidationError("control receipt command kind is unsupported")
        if self.target_kind == "worker":
            _identifier(self.target_id, "worker receipt target")
        elif self.target_kind == "campaign":
            validate_digest(self.target_id)
        else:
            raise SchemaValidationError("control receipt target kind is unsupported")
        for value in (self.prior_state, self.new_state):
            if type(value) is not str or not value or len(value.encode("utf-8")) > 128:
                raise SchemaValidationError("control receipt state is invalid")
        _revision(self.prior_revision, "prior control revision")
        _revision(self.new_revision, "new control revision")
        if self.new_revision != self.prior_revision + 1:
            raise SchemaValidationError("control receipt revision did not advance once")
        _timestamp(self.accepted_at_unix_ms, "control receipt time")

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedControlReceipt":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "control receipt")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedControlOperator(StrictModel):
    """Public operator identity and its least-privilege control scopes."""

    schema_version: int = SCHEMA_VERSION
    principal_id: str
    scopes: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _identifier(self.principal_id, "operator principal")
        if (
            type(self.scopes) is not tuple
            or not self.scopes
            or self.scopes != tuple(sorted(set(self.scopes)))
            or any(scope not in OPERATOR_SCOPES for scope in self.scopes)
        ):
            raise SchemaValidationError(
                "operator scopes must be nonempty, sorted, unique, and known"
            )


class DistributedControlOperatorCredential:
    """Non-serializable operator authentication registration.

    Only a digest of the bearer is retained.  ``repr`` intentionally omits
    both the token and its digest so debug output cannot become a credential
    side channel.
    """

    __slots__ = ("principal", "_bearer_digest")

    def __init__(
        self,
        principal: DistributedControlOperator,
        bearer_token: str,
    ) -> None:
        if type(principal) is not DistributedControlOperator:
            raise TypeError("operator credential requires an exact principal")
        principal.__post_init__()
        self.principal = principal
        self._bearer_digest = _token_digest(bearer_token, "operator bearer token")

    def matches(self, bearer_token: object) -> bool:
        try:
            candidate = _token_digest(bearer_token, "operator bearer token")
        except DistributedControlUnauthorized:
            return False
        return hmac.compare_digest(candidate, self._bearer_digest)

    def __repr__(self) -> str:
        return (
            "DistributedControlOperatorCredential("
            f"principal={self.principal.principal_id!r}, bearer=<redacted>)"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedControlWorkerView(StrictModel):
    schema_version: int = SCHEMA_VERSION
    principal_id: str
    enrollment_digest: str
    enrollment_source: str
    bootstrap_manifest_digest: str
    client_certificate_digest: str
    capabilities: tuple[ControlWorkerCapability, ...]
    state: str
    credential_configured: bool
    joined_at_unix_ms: int | None = None
    activated_at_unix_ms: int | None = None
    drain_requested_at_unix_ms: int | None = None
    drained_at_unix_ms: int | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _identifier(self.principal_id, "worker principal")
        validate_digest(self.enrollment_digest)
        if self.enrollment_source not in {"static", "dynamic"}:
            raise SchemaValidationError("worker enrollment source is unsupported")
        validate_digest(self.bootstrap_manifest_digest)
        validate_digest(self.client_certificate_digest)
        _capabilities(self.capabilities)
        if self.state not in {"pending", "active", "drain_requested", "drained"}:
            raise SchemaValidationError("worker control state is unsupported")
        if type(self.credential_configured) is not bool:
            raise SchemaValidationError("worker credential marker must be boolean")
        for name in (
            "joined_at_unix_ms",
            "activated_at_unix_ms",
            "drain_requested_at_unix_ms",
            "drained_at_unix_ms",
        ):
            value = getattr(self, name)
            if value is not None:
                _timestamp(value, f"worker {name}")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedWorkerControlStatus(StrictModel):
    """Authenticated worker-local lifecycle view for a managed pull loop."""

    schema_version: int = SCHEMA_VERSION
    type: str = WORKER_CONTROL_STATUS_TYPE
    profile: str = WORKER_CONTROL_STATUS_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    revision: int
    observed_at_unix_ms: int
    worker: DistributedControlWorkerView

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != WORKER_CONTROL_STATUS_TYPE
            or self.profile != WORKER_CONTROL_STATUS_PROFILE
        ):
            raise SchemaValidationError("worker control status type/profile changed")
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        _revision(self.revision)
        _timestamp(self.observed_at_unix_ms, "worker control observation time")
        if type(self.worker) is not DistributedControlWorkerView:
            raise SchemaValidationError("worker control view has wrong type")
        self.worker.__post_init__()

    def to_bytes(self) -> bytes:
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedWorkerControlStatus":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "worker control status")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedControlCampaignView(StrictModel):
    schema_version: int = SCHEMA_VERSION
    campaign_digest: str
    state: str
    priority: int
    updated_at_unix_ms: int | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_digest(self.campaign_digest)
        if self.state not in {"active", "paused"}:
            raise SchemaValidationError("campaign control state is unsupported")
        _priority(self.priority)
        if self.updated_at_unix_ms is not None:
            _timestamp(self.updated_at_unix_ms, "campaign control update time")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedActiveCampaignPriority(StrictModel):
    """One active campaign exposed to a claim-time scheduling policy."""

    schema_version: int = SCHEMA_VERSION
    campaign_digest: str
    priority: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_digest(self.campaign_digest)
        _priority(self.priority)


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedActiveCampaignPriorityView(StrictModel):
    """Canonical claim-time projection, highest priority first."""

    schema_version: int = SCHEMA_VERSION
    type: str = ACTIVE_CAMPAIGN_PRIORITY_VIEW_TYPE
    profile: str = ACTIVE_CAMPAIGN_PRIORITY_VIEW_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    revision: int
    observed_at_unix_ms: int
    registered_campaign_count: int
    active_campaigns: tuple[DistributedActiveCampaignPriority, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != ACTIVE_CAMPAIGN_PRIORITY_VIEW_TYPE
            or self.profile != ACTIVE_CAMPAIGN_PRIORITY_VIEW_PROFILE
        ):
            raise SchemaValidationError(
                "active campaign priority view type/profile changed"
            )
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        _revision(self.revision)
        _timestamp(self.observed_at_unix_ms, "campaign priority observation time")
        if (
            type(self.registered_campaign_count) is not int
            or not 0 <= self.registered_campaign_count <= MAX_CONTROL_CAMPAIGNS
            or len(self.active_campaigns) > self.registered_campaign_count
        ):
            raise SchemaValidationError(
                "active campaign priority counts are inconsistent"
            )
        keys = tuple(
            (-entry.priority, entry.campaign_digest)
            for entry in self.active_campaigns
        )
        campaign_digests = tuple(
            entry.campaign_digest for entry in self.active_campaigns
        )
        if (
            keys != tuple(sorted(keys))
            or len(campaign_digests) != len(set(campaign_digests))
        ):
            raise SchemaValidationError(
                "active campaign priorities must be unique and priority-sorted"
            )

    def to_bytes(self) -> bytes:
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedActiveCampaignPriorityView":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "active campaign priority view")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedControlSnapshot(StrictModel):
    """Bounded immutable projection for an operator UI."""

    schema_version: int = SCHEMA_VERSION
    type: str = CONTROL_SNAPSHOT_TYPE
    profile: str = CONTROL_SNAPSHOT_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    revision: int
    observed_at_unix_ms: int
    worker_count: int
    campaign_count: int
    audit_count: int
    audit_limit: int
    audits_truncated: bool
    workers: tuple[DistributedControlWorkerView, ...]
    campaigns: tuple[DistributedControlCampaignView, ...]
    recent_audits: tuple[DistributedControlAudit, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != CONTROL_SNAPSHOT_TYPE or self.profile != CONTROL_SNAPSHOT_PROFILE:
            raise SchemaValidationError("control snapshot type/profile changed")
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator ID")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator epoch must be positive")
        _revision(self.revision)
        _timestamp(self.observed_at_unix_ms, "control observation time")
        for name in ("worker_count", "campaign_count", "audit_count", "audit_limit"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise SchemaValidationError(f"snapshot {name} must be nonnegative")
        if self.audit_limit > MAX_CONTROL_SNAPSHOT_AUDITS:
            raise SchemaValidationError("snapshot audit limit exceeds its bound")
        if self.worker_count != len(self.workers):
            raise SchemaValidationError("snapshot worker count is inconsistent")
        if self.campaign_count != len(self.campaigns):
            raise SchemaValidationError("snapshot campaign count is inconsistent")
        if len(self.recent_audits) > self.audit_limit:
            raise SchemaValidationError("snapshot audit page exceeds its limit")
        if self.audits_truncated != (self.audit_count > len(self.recent_audits)):
            raise SchemaValidationError("snapshot audit truncation marker is inconsistent")
        worker_ids = tuple(worker.principal_id for worker in self.workers)
        campaign_ids = tuple(campaign.campaign_digest for campaign in self.campaigns)
        if worker_ids != tuple(sorted(set(worker_ids))):
            raise SchemaValidationError("snapshot workers must be sorted and unique")
        if campaign_ids != tuple(sorted(set(campaign_ids))):
            raise SchemaValidationError("snapshot campaigns must be sorted and unique")
        if tuple(audit.new_revision for audit in self.recent_audits) != tuple(
            sorted((audit.new_revision for audit in self.recent_audits), reverse=True)
        ):
            raise SchemaValidationError("snapshot audits must be newest first")

    def to_bytes(self) -> bytes:
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DistributedControlSnapshot":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "control snapshot")
        )


@dataclass(frozen=True, slots=True)
class DistributedControlApplication:
    """Non-canonical API result; exact retries return the same receipt."""

    receipt: DistributedControlReceipt
    replayed: bool

    def __post_init__(self) -> None:
        if type(self.receipt) is not DistributedControlReceipt:
            raise TypeError("control application requires an exact receipt")
        self.receipt.require_valid_digest()
        if type(self.replayed) is not bool:
            raise TypeError("control replay marker must be boolean")


@dataclass(frozen=True, slots=True)
class _WorkerState:
    principal_id: str
    enrollment_digest: str
    enrollment_source: str
    bootstrap_manifest_digest: str
    client_certificate_digest: str
    capabilities: tuple[ControlWorkerCapability, ...]
    state: str
    credential_digest: str
    joined_at_unix_ms: int | None = None
    activated_at_unix_ms: int | None = None
    drain_requested_at_unix_ms: int | None = None
    drained_at_unix_ms: int | None = None

    def view(self) -> DistributedControlWorkerView:
        return DistributedControlWorkerView(
            principal_id=self.principal_id,
            enrollment_digest=self.enrollment_digest,
            enrollment_source=self.enrollment_source,
            bootstrap_manifest_digest=self.bootstrap_manifest_digest,
            client_certificate_digest=self.client_certificate_digest,
            capabilities=self.capabilities,
            state=self.state,
            credential_configured=True,
            joined_at_unix_ms=self.joined_at_unix_ms,
            activated_at_unix_ms=self.activated_at_unix_ms,
            drain_requested_at_unix_ms=self.drain_requested_at_unix_ms,
            drained_at_unix_ms=self.drained_at_unix_ms,
        )


@dataclass(frozen=True, slots=True)
class _CampaignState:
    campaign_digest: str
    state: str = "active"
    priority: int = 0
    updated_at_unix_ms: int | None = None

    def view(self) -> DistributedControlCampaignView:
        return DistributedControlCampaignView(
            campaign_digest=self.campaign_digest,
            state=self.state,
            priority=self.priority,
            updated_at_unix_ms=self.updated_at_unix_ms,
        )


@dataclass(frozen=True, slots=True)
class _Transition:
    request_digest: str
    request_kind: str
    idempotency_key: str
    actor_kind: str
    actor_principal_id: str
    authorized_scope: str
    command_kind: str
    target_kind: str
    target_id: str
    prior_state: str
    new_state: str
    occurred_at_unix_ms: int


@dataclass(frozen=True, slots=True)
class _DurableControlState:
    workers: dict[str, _WorkerState]
    campaigns: dict[str, _CampaignState]
    revision: int
    audits: tuple[DistributedControlAudit, ...]
    idempotency: dict[
        tuple[str, str, str], tuple[str, DistributedControlReceipt]
    ]


def _legacy_operator_configuration_digest(
    operators: Mapping[str, DistributedControlOperatorCredential],
) -> str:
    """Return the pre-registration operator-only deployment identity."""

    payload = {
        "operators": [
            {
                "bearer_digest": operators[principal_id]._bearer_digest,
                "principal": operators[principal_id].principal.to_dict(),
            }
            for principal_id in sorted(operators)
        ]
    }
    return sha256_digest(canonical_json_bytes(payload))


def _operator_configuration_digest(
    operators: Mapping[str, DistributedControlOperatorCredential],
    initial_campaign_digests: tuple[str, ...],
) -> str:
    """Bind operators and the immutable startup campaign inventory.

    Coordinator-created campaigns are deliberately absent. They are durable
    additions to this exact startup configuration, never a way to reinterpret
    which campaigns the deployment originally declared.
    """

    campaigns = tuple(validate_digest(item) for item in initial_campaign_digests)
    if campaigns != tuple(sorted(set(campaigns))):
        raise DistributedControlError(
            "initial campaign configuration must be sorted and unique"
        )
    payload = {
        "campaign_digests": list(campaigns),
        "operators": [
            {
                "bearer_digest": operators[principal_id]._bearer_digest,
                "principal": operators[principal_id].principal.to_dict(),
            }
            for principal_id in sorted(operators)
        ],
        "profile": "proofgraph.research.distributed-control-configuration/1",
    }
    return sha256_digest(canonical_json_bytes(payload))


class _SQLiteDistributedControlRegistry:
    """Small restart-safe registry sharing SQLite's writer arbitration.

    This is a single-coordinator durability boundary, not a failover service.
    Every accepted transition appends one audit and one idempotency receipt and
    replaces the bounded worker/campaign projection in the same transaction.
    """

    def __init__(
        self,
        database_path: str | Path,
        *,
        busy_timeout_ms: int,
    ) -> None:
        if type(busy_timeout_ms) is not int or not 0 <= busy_timeout_ms <= 300_000:
            raise DistributedControlError(
                "durable control busy timeout is outside its bound"
            )
        path = Path(database_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.database_path = path.resolve()
        self._lock = threading.RLock()
        self._closed = False
        try:
            self._connection = sqlite3.connect(
                self.database_path,
                timeout=busy_timeout_ms / 1000,
                isolation_level=None,
                check_same_thread=False,
            )
            self._connection.row_factory = sqlite3.Row
            self._connection.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA synchronous = FULL")
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._initialize_schema()
        except BaseException:
            connection = getattr(self, "_connection", None)
            if connection is not None:
                connection.close()
            self._closed = True
            raise

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def _begin(self) -> sqlite3.Connection:
        if self._closed:
            raise DistributedControlError("durable control registry is closed")
        self._connection.execute("BEGIN IMMEDIATE")
        return self._connection

    def _finish(self, *, failed: bool) -> None:
        if failed:
            if self._connection.in_transaction:
                self._connection.rollback()
        else:
            self._connection.commit()

    def _initialize_schema(self) -> None:
        with self._lock:
            connection = self._begin()
            failed = True
            try:
                present = {
                    row[0]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table' "
                        "AND name NOT LIKE 'sqlite_%'"
                    )
                }
                if "distributed_control_metadata" not in present:
                    partial = present & DURABLE_CONTROL_SCHEMA_OBJECT_NAMES
                    if partial:
                        raise DistributedControlError(
                            "durable control registry schema is partial"
                        )
                    for statement in DURABLE_CONTROL_SCHEMA.split(";"):
                        if statement.strip():
                            connection.execute(statement)
                self._require_schema(connection)
                failed = False
            finally:
                self._finish(failed=failed)

    @staticmethod
    def _require_schema(connection: sqlite3.Connection) -> None:
        actual = {
            row["name"]: (row["type"], normalized_control_sql(row["sql"]))
            for row in connection.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%'"
            )
            if row["name"] in DURABLE_CONTROL_SCHEMA_OBJECT_NAMES
            and type(row["sql"]) is str
        }
        if actual != DURABLE_CONTROL_SCHEMA_OBJECTS:
            raise DistributedControlError(
                "durable control registry schema differs"
            )

    @staticmethod
    def _worker_payload(worker: _WorkerState) -> bytes:
        return canonical_json_bytes(worker.view().to_dict())

    @staticmethod
    def _campaign_payload(campaign: _CampaignState) -> bytes:
        return canonical_json_bytes(campaign.view().to_dict())

    @classmethod
    def _write_projection(
        cls,
        connection: sqlite3.Connection,
        workers: Mapping[str, _WorkerState],
        campaigns: Mapping[str, _CampaignState],
    ) -> None:
        connection.execute("DELETE FROM distributed_control_workers")
        connection.execute("DELETE FROM distributed_control_campaigns")
        connection.executemany(
            "INSERT INTO distributed_control_workers "
            "(principal_id, state, state_payload, credential_digest) "
            "VALUES (?, ?, ?, ?)",
            (
                (
                    principal_id,
                    workers[principal_id].state,
                    cls._worker_payload(workers[principal_id]),
                    workers[principal_id].credential_digest,
                )
                for principal_id in sorted(workers)
            ),
        )
        connection.executemany(
            "INSERT INTO distributed_control_campaigns "
            "(campaign_digest, state, priority, state_payload) VALUES (?, ?, ?, ?)",
            (
                (
                    campaign_digest,
                    campaigns[campaign_digest].state,
                    campaigns[campaign_digest].priority,
                    cls._campaign_payload(campaigns[campaign_digest]),
                )
                for campaign_digest in sorted(campaigns)
            ),
        )

    def open(
        self,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
        operator_configuration_digest: str,
        legacy_operator_configuration_digest: str,
        initial_workers: Mapping[str, _WorkerState],
        initial_campaigns: Mapping[str, _CampaignState],
    ) -> _DurableControlState:
        """Create a new registry or strictly reconcile and restore one."""

        validate_digest(operator_configuration_digest)
        validate_digest(legacy_operator_configuration_digest)
        with self._lock:
            connection = self._begin()
            failed = True
            try:
                self._require_schema(connection)
                metadata = connection.execute(
                    "SELECT * FROM distributed_control_metadata WHERE singleton = 1"
                ).fetchone()
                if metadata is None:
                    connection.execute(
                        "INSERT INTO distributed_control_metadata "
                        "(singleton, schema_version, interface_version, "
                        "coordinator_id, current_epoch, revision, "
                        "operator_configuration_digest) VALUES (1, ?, ?, ?, ?, 0, ?)",
                        (
                            DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION,
                            DURABLE_CONTROL_REGISTRY_INTERFACE,
                            coordinator_id,
                            coordinator_epoch,
                            operator_configuration_digest,
                        ),
                    )
                    self._write_projection(
                        connection,
                        initial_workers,
                        initial_campaigns,
                    )
                    legacy_configuration = False
                else:
                    if (
                        metadata["schema_version"]
                        != DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION
                        or metadata["interface_version"]
                        != DURABLE_CONTROL_REGISTRY_INTERFACE
                        or metadata["coordinator_id"] != coordinator_id
                    ):
                        raise DistributedControlError(
                            "durable control registry configuration differs"
                        )
                    retained_configuration_digest = metadata[
                        "operator_configuration_digest"
                    ]
                    if retained_configuration_digest == operator_configuration_digest:
                        legacy_configuration = False
                    elif (
                        retained_configuration_digest
                        == legacy_operator_configuration_digest
                    ):
                        legacy_configuration = True
                    else:
                        raise DistributedControlError(
                            "durable control registry operator or campaign "
                            "configuration differs"
                        )
                    connection.execute(
                        "UPDATE distributed_control_metadata SET current_epoch = ? "
                        "WHERE singleton = 1",
                        (coordinator_epoch,),
                    )
                state = self._load_locked(connection)
                self._reconcile_initial_configuration(
                    state,
                    initial_workers=initial_workers,
                    initial_campaigns=initial_campaigns,
                    allow_dynamic_campaigns=not legacy_configuration,
                )
                if legacy_configuration:
                    connection.execute(
                        "UPDATE distributed_control_metadata SET "
                        "operator_configuration_digest = ? WHERE singleton = 1",
                        (operator_configuration_digest,),
                    )
                failed = False
                return state
            finally:
                self._finish(failed=failed)

    @staticmethod
    def _decode_worker(row: sqlite3.Row) -> _WorkerState:
        payload = row["state_payload"]
        if type(payload) is not bytes:
            raise DistributedControlError("durable worker state is not exact bytes")
        try:
            view = DistributedControlWorkerView.from_dict(
                _record_object(payload, "durable worker state")
            )
        except (TypeError, ValueError) as exc:
            raise DistributedControlError("durable worker state is invalid") from exc
        credential_digest = row["credential_digest"]
        try:
            validate_digest(credential_digest)
        except (TypeError, ValueError) as exc:
            raise DistributedControlError(
                "durable worker credential digest is invalid"
            ) from exc
        if (
            view.principal_id != row["principal_id"]
            or view.state != row["state"]
            or not view.credential_configured
        ):
            raise DistributedControlError("durable worker projection differs")
        return _WorkerState(
            principal_id=view.principal_id,
            enrollment_digest=view.enrollment_digest,
            enrollment_source=view.enrollment_source,
            bootstrap_manifest_digest=view.bootstrap_manifest_digest,
            client_certificate_digest=view.client_certificate_digest,
            capabilities=view.capabilities,
            state=view.state,
            credential_digest=credential_digest,
            joined_at_unix_ms=view.joined_at_unix_ms,
            activated_at_unix_ms=view.activated_at_unix_ms,
            drain_requested_at_unix_ms=view.drain_requested_at_unix_ms,
            drained_at_unix_ms=view.drained_at_unix_ms,
        )

    @staticmethod
    def _decode_campaign(row: sqlite3.Row) -> _CampaignState:
        payload = row["state_payload"]
        if type(payload) is not bytes:
            raise DistributedControlError(
                "durable campaign state is not exact bytes"
            )
        try:
            view = DistributedControlCampaignView.from_dict(
                _record_object(payload, "durable campaign state")
            )
        except (TypeError, ValueError) as exc:
            raise DistributedControlError("durable campaign state is invalid") from exc
        if (
            view.campaign_digest != row["campaign_digest"]
            or view.state != row["state"]
            or view.priority != row["priority"]
        ):
            raise DistributedControlError("durable campaign projection differs")
        return _CampaignState(
            campaign_digest=view.campaign_digest,
            state=view.state,
            priority=view.priority,
            updated_at_unix_ms=view.updated_at_unix_ms,
        )

    @classmethod
    def _load_locked(
        cls,
        connection: sqlite3.Connection,
    ) -> _DurableControlState:
        metadata = connection.execute(
            "SELECT * FROM distributed_control_metadata WHERE singleton = 1"
        ).fetchone()
        try:
            if metadata is not None:
                _identifier(metadata["coordinator_id"], "durable coordinator ID")
                _revision(metadata["current_epoch"], "durable coordinator epoch")
                if metadata["current_epoch"] == 0:
                    raise SchemaValidationError(
                        "durable coordinator epoch must be positive"
                    )
                validate_digest(metadata["operator_configuration_digest"])
        except (TypeError, ValueError) as exc:
            raise DistributedControlError("durable control metadata is invalid") from exc
        if (
            metadata is None
            or metadata["schema_version"]
            != DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION
            or metadata["interface_version"] != DURABLE_CONTROL_REGISTRY_INTERFACE
            or type(metadata["revision"]) is not int
            or not 0 <= metadata["revision"] <= _MAX_TIMESTAMP
        ):
            raise DistributedControlError("durable control metadata is invalid")
        workers: dict[str, _WorkerState] = {}
        for row in connection.execute(
            "SELECT * FROM distributed_control_workers ORDER BY principal_id"
        ):
            worker = cls._decode_worker(row)
            if worker.principal_id in workers:
                raise DistributedControlError("durable worker identity is duplicated")
            workers[worker.principal_id] = worker
        campaigns: dict[str, _CampaignState] = {}
        for row in connection.execute(
            "SELECT * FROM distributed_control_campaigns ORDER BY campaign_digest"
        ):
            campaign = cls._decode_campaign(row)
            if campaign.campaign_digest in campaigns:
                raise DistributedControlError(
                    "durable campaign identity is duplicated"
                )
            campaigns[campaign.campaign_digest] = campaign
        if len(workers) > MAX_CONTROL_WORKERS or len(campaigns) > MAX_CONTROL_CAMPAIGNS:
            raise DistributedControlError("durable control projection exceeds its bound")

        audits: list[DistributedControlAudit] = []
        for row in connection.execute(
            "SELECT * FROM distributed_control_audits ORDER BY new_revision"
        ):
            payload = row["audit_payload"]
            if type(payload) is not bytes:
                raise DistributedControlError("durable control audit is not exact bytes")
            try:
                audit = DistributedControlAudit.from_bytes(payload)
            except (TypeError, ValueError) as exc:
                raise DistributedControlError(
                    "durable control audit is invalid"
                ) from exc
            if (
                audit.new_revision != row["new_revision"]
                or audit.audit_digest != row["audit_digest"]
                or audit.coordinator_id != metadata["coordinator_id"]
            ):
                raise DistributedControlError("durable control audit row differs")
            audits.append(audit)
        revision = metadata["revision"]
        if (
            len(audits) != revision
            or len(audits) > MAX_CONTROL_AUDITS
            or tuple(audit.new_revision for audit in audits)
            != tuple(range(1, revision + 1))
        ):
            raise DistributedControlError(
                "durable control audit sequence differs from revision"
            )

        idempotency: dict[
            tuple[str, str, str], tuple[str, DistributedControlReceipt]
        ] = {}
        revision_keys: set[int] = set()
        for row in connection.execute(
            "SELECT * FROM distributed_control_idempotency "
            "ORDER BY new_revision"
        ):
            payload = row["receipt_payload"]
            if type(payload) is not bytes:
                raise DistributedControlError(
                    "durable control receipt is not exact bytes"
                )
            try:
                receipt = DistributedControlReceipt.from_bytes(payload)
            except (TypeError, ValueError) as exc:
                raise DistributedControlError(
                    "durable control receipt is invalid"
                ) from exc
            key = (
                row["actor_kind"],
                row["actor_principal_id"],
                row["idempotency_key"],
            )
            try:
                request_digest = validate_digest(row["request_digest"])
            except (TypeError, ValueError) as exc:
                raise DistributedControlError(
                    "durable idempotency request digest is invalid"
                ) from exc
            new_revision = row["new_revision"]
            if type(new_revision) is not int or not 1 <= new_revision <= revision:
                raise DistributedControlError(
                    "durable idempotency revision is invalid"
                )
            audit = audits[new_revision - 1]
            if (
                key in idempotency
                or new_revision in revision_keys
                or receipt.receipt_digest != row["receipt_digest"]
                or receipt.new_revision != new_revision
                or receipt.request_digest != request_digest
                or receipt.idempotency_key != row["idempotency_key"]
                or receipt.actor_principal_id != row["actor_principal_id"]
                or receipt.audit_digest != audit.audit_digest
                or receipt.coordinator_id != audit.coordinator_id
                or receipt.coordinator_epoch != audit.coordinator_epoch
                or receipt.command_kind != audit.command_kind
                or receipt.target_kind != audit.target_kind
                or receipt.target_id != audit.target_id
                or receipt.prior_state != audit.prior_state
                or receipt.new_state != audit.new_state
                or receipt.prior_revision != audit.prior_revision
                or receipt.accepted_at_unix_ms != audit.occurred_at_unix_ms
                or audit.actor_kind != row["actor_kind"]
                or audit.actor_principal_id != row["actor_principal_id"]
                or audit.idempotency_key != row["idempotency_key"]
                or audit.request_digest != request_digest
            ):
                raise DistributedControlError(
                    "durable idempotency receipt differs from its audit"
                )
            idempotency[key] = (request_digest, receipt)
            revision_keys.add(new_revision)
        if len(idempotency) != revision:
            raise DistributedControlError(
                "durable idempotency sequence differs from revision"
            )
        return _DurableControlState(
            workers=workers,
            campaigns=campaigns,
            revision=revision,
            audits=tuple(audits),
            idempotency=idempotency,
        )

    @staticmethod
    def _reconcile_initial_configuration(
        state: _DurableControlState,
        *,
        initial_workers: Mapping[str, _WorkerState],
        initial_campaigns: Mapping[str, _CampaignState],
        allow_dynamic_campaigns: bool,
    ) -> None:
        expected_static = {
            principal_id: worker
            for principal_id, worker in initial_workers.items()
            if worker.enrollment_source == "static"
        }
        observed_static = {
            principal_id: worker
            for principal_id, worker in state.workers.items()
            if worker.enrollment_source == "static"
        }
        if set(expected_static) != set(observed_static):
            raise DistributedControlError(
                "durable static worker configuration differs"
            )
        for principal_id, expected in expected_static.items():
            observed = observed_static[principal_id]
            if (
                observed.enrollment_digest != expected.enrollment_digest
                or observed.bootstrap_manifest_digest
                != expected.bootstrap_manifest_digest
                or observed.client_certificate_digest
                != expected.client_certificate_digest
                or observed.capabilities != expected.capabilities
                or observed.credential_digest != expected.credential_digest
            ):
                raise DistributedControlError(
                    "durable static worker enrollment differs"
                )
        retained_campaigns = set(state.campaigns)
        configured_campaigns = set(initial_campaigns)
        campaigns_match = (
            configured_campaigns.issubset(retained_campaigns)
            if allow_dynamic_campaigns
            else configured_campaigns == retained_campaigns
        )
        if not campaigns_match:
            raise DistributedControlError(
                "durable campaign configuration differs"
            )

    def persist_campaign_registration(
        self,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
        expected_revision: int,
        campaign: _CampaignState,
    ) -> _CampaignState:
        """Insert one coordinator-created campaign without operator revision churn.

        An existing row wins so a retry after a commit/process-publication gap
        returns its exact retained control state instead of reactivating or
        reprioritizing it.
        """

        if type(campaign) is not _CampaignState:
            raise TypeError("durable campaign registration has wrong state type")
        campaign_payload = self._campaign_payload(campaign)
        with self._lock:
            connection = self._begin()
            failed = True
            try:
                metadata = connection.execute(
                    "SELECT coordinator_id, current_epoch, revision FROM "
                    "distributed_control_metadata WHERE singleton = 1"
                ).fetchone()
                if metadata is None:
                    raise DistributedControlError(
                        "durable control metadata disappeared"
                    )
                if (
                    metadata["coordinator_id"] != coordinator_id
                    or metadata["current_epoch"] != coordinator_epoch
                ):
                    raise DistributedControlReplayRejected(
                        "durable control registry belongs to another coordinator epoch"
                    )
                if metadata["revision"] != expected_revision:
                    raise DistributedControlConflict(
                        "durable control registry advanced concurrently"
                    )
                existing = connection.execute(
                    "SELECT * FROM distributed_control_campaigns "
                    "WHERE campaign_digest = ?",
                    (campaign.campaign_digest,),
                ).fetchone()
                if existing is not None:
                    retained = self._decode_campaign(existing)
                else:
                    campaign_count = connection.execute(
                        "SELECT COUNT(*) FROM distributed_control_campaigns"
                    ).fetchone()[0]
                    if campaign_count >= MAX_CONTROL_CAMPAIGNS:
                        raise DistributedControlError(
                            "campaign control set reached its bound"
                        )
                    connection.execute(
                        "INSERT INTO distributed_control_campaigns "
                        "(campaign_digest, state, priority, state_payload) "
                        "VALUES (?, ?, ?, ?)",
                        (
                            campaign.campaign_digest,
                            campaign.state,
                            campaign.priority,
                            campaign_payload,
                        ),
                    )
                    retained = campaign
                failed = False
                return retained
            except sqlite3.IntegrityError as exc:
                raise DistributedControlError(
                    "durable campaign registration violated registry integrity"
                ) from exc
            finally:
                self._finish(failed=failed)

    def persist_transition(
        self,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
        prior_revision: int,
        workers: Mapping[str, _WorkerState],
        campaigns: Mapping[str, _CampaignState],
        audit: DistributedControlAudit,
        receipt: DistributedControlReceipt,
    ) -> None:
        """Commit projection, audit, and replay receipt as one SQLite write."""

        audit.require_valid_digest()
        receipt.require_valid_digest()
        if (
            audit.new_revision != prior_revision + 1
            or receipt.new_revision != audit.new_revision
            or receipt.audit_digest != audit.audit_digest
        ):
            raise DistributedControlError("durable transition records disagree")
        with self._lock:
            connection = self._begin()
            failed = True
            try:
                metadata = connection.execute(
                    "SELECT coordinator_id, current_epoch, revision FROM "
                    "distributed_control_metadata WHERE singleton = 1"
                ).fetchone()
                if metadata is None:
                    raise DistributedControlError(
                        "durable control metadata disappeared"
                    )
                if (
                    metadata["coordinator_id"] != coordinator_id
                    or metadata["current_epoch"] != coordinator_epoch
                ):
                    raise DistributedControlReplayRejected(
                        "durable control registry belongs to another coordinator epoch"
                    )
                if metadata["revision"] != prior_revision:
                    raise DistributedControlConflict(
                        "durable control registry advanced concurrently"
                    )
                self._write_projection(connection, workers, campaigns)
                connection.execute(
                    "INSERT INTO distributed_control_audits "
                    "(new_revision, audit_digest, audit_payload) VALUES (?, ?, ?)",
                    (audit.new_revision, audit.audit_digest, audit.to_bytes()),
                )
                connection.execute(
                    "INSERT INTO distributed_control_idempotency "
                    "(actor_kind, actor_principal_id, idempotency_key, "
                    "request_digest, receipt_digest, receipt_payload, new_revision) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        audit.actor_kind,
                        audit.actor_principal_id,
                        audit.idempotency_key,
                        audit.request_digest,
                        receipt.receipt_digest,
                        receipt.to_bytes(),
                        receipt.new_revision,
                    ),
                )
                changed = connection.execute(
                    "UPDATE distributed_control_metadata SET revision = ? "
                    "WHERE singleton = 1 AND revision = ?",
                    (audit.new_revision, prior_revision),
                ).rowcount
                if changed != 1:
                    raise DistributedControlConflict(
                        "durable control revision changed concurrently"
                    )
                failed = False
            except sqlite3.IntegrityError as exc:
                raise DistributedControlError(
                    "durable control transition violated registry integrity"
                ) from exc
            finally:
                self._finish(failed=failed)

    def check_integrity(self) -> _DurableControlState:
        with self._lock:
            if self._closed:
                raise DistributedControlError("durable control registry is closed")
            self._connection.execute("BEGIN")
            failed = True
            try:
                self._require_schema(self._connection)
                detail = self._connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0]
                if detail != "ok":
                    raise DistributedControlError(
                        f"durable control SQLite integrity failed: {detail}"
                    )
                if self._connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchone() is not None:
                    raise DistributedControlError(
                        "durable control SQLite foreign-key check failed"
                    )
                state = self._load_locked(self._connection)
                failed = False
                return state
            finally:
                self._finish(failed=failed)


class ExperimentalDistributedControlPlane:
    """One fenced application seam for fleet and UI control.

    Passing ``database_path`` selects the restart-safe single-coordinator
    registry.  Omitting it preserves the lightweight in-memory POC behavior.
    """

    interface_version = EXPERIMENTAL_DISTRIBUTED_CONTROL_INTERFACE

    def __init__(
        self,
        *,
        coordinator_id: str,
        fence: CoordinatorFence,
        operator_credentials: tuple[DistributedControlOperatorCredential, ...],
        static_enrollments: tuple[StaticWorkerEnrollment, ...] = (),
        static_worker_credentials: Mapping[str, str] | None = None,
        campaign_digests: tuple[str, ...] = (),
        clock_ns: Callable[[], int] = time.time_ns,
        database_path: str | Path | None = None,
        busy_timeout_ms: int = 30_000,
    ) -> None:
        self.coordinator_id = _identifier(coordinator_id, "coordinator ID")
        if not isinstance(fence, CoordinatorTermFence):
            raise TypeError("distributed control requires a coordinator term fence")
        fence.require_current()
        if not callable(clock_ns):
            raise TypeError("distributed control clock must be callable")
        if type(operator_credentials) is not tuple or not operator_credentials:
            raise DistributedControlError("control plane requires operator credentials")
        principals: dict[str, DistributedControlOperatorCredential] = {}
        operator_credential_digests: set[str] = set()
        for credential in operator_credentials:
            if type(credential) is not DistributedControlOperatorCredential:
                raise TypeError("control plane operator credential has wrong type")
            principal_id = credential.principal.principal_id
            if principal_id in principals:
                raise DistributedControlError("operator principal is duplicated")
            if credential._bearer_digest in operator_credential_digests:
                raise DistributedControlError(
                    "operator bearer credentials must be unique"
                )
            operator_credential_digests.add(credential._bearer_digest)
            principals[principal_id] = credential

        if type(static_enrollments) is not tuple or len(static_enrollments) > MAX_CONTROL_WORKERS:
            raise DistributedControlError("static enrollment set exceeds its bound")
        supplied_worker_tokens = (
            {} if static_worker_credentials is None else dict(static_worker_credentials)
        )
        expected_static_ids = {item.principal_id for item in static_enrollments}
        if set(supplied_worker_tokens) != expected_static_ids:
            raise DistributedControlError(
                "static worker credentials must exactly match static enrollments"
            )
        workers: dict[str, _WorkerState] = {}
        worker_credential_digests: set[str] = set()
        worker_certificate_digests: set[str] = set()
        for enrollment in static_enrollments:
            if type(enrollment) is not StaticWorkerEnrollment:
                raise TypeError("static enrollment has wrong type")
            enrollment.__post_init__()
            if enrollment.principal_id in workers:
                raise DistributedControlError("static worker principal is duplicated")
            capabilities = tuple(
                ControlWorkerCapability(
                    worker_identity_digest=worker,
                    checker_identity_digest=checker,
                )
                for worker, checker in enrollment.capabilities
            )
            credential_digest = _token_digest(
                supplied_worker_tokens[enrollment.principal_id],
                "static worker credential",
            )
            if credential_digest in worker_credential_digests:
                raise DistributedControlError(
                    "static worker credentials must be unique"
                )
            if credential_digest in operator_credential_digests:
                raise DistributedControlError(
                    "operator and worker bearer credentials must be distinct"
                )
            if enrollment.client_certificate_digest in worker_certificate_digests:
                raise DistributedControlError(
                    "worker client certificates must be unique"
                )
            worker_credential_digests.add(credential_digest)
            worker_certificate_digests.add(enrollment.client_certificate_digest)
            workers[enrollment.principal_id] = _WorkerState(
                principal_id=enrollment.principal_id,
                enrollment_digest=enrollment.enrollment_digest,
                enrollment_source="static",
                bootstrap_manifest_digest=enrollment.bootstrap_manifest_digest,
                client_certificate_digest=enrollment.client_certificate_digest,
                capabilities=capabilities,
                state="active",
                credential_digest=credential_digest,
            )

        if type(campaign_digests) is not tuple or len(campaign_digests) > MAX_CONTROL_CAMPAIGNS:
            raise DistributedControlError("campaign control set exceeds its bound")
        campaigns: dict[str, _CampaignState] = {}
        for campaign_digest in campaign_digests:
            digest = validate_digest(campaign_digest)
            if digest in campaigns:
                raise DistributedControlError("campaign control target is duplicated")
            campaigns[digest] = _CampaignState(campaign_digest=digest)

        registry: _SQLiteDistributedControlRegistry | None = None
        restored: _DurableControlState | None = None
        if database_path is not None:
            registry = _SQLiteDistributedControlRegistry(
                database_path,
                busy_timeout_ms=busy_timeout_ms,
            )
            try:
                initial_campaign_digests = tuple(sorted(campaigns))
                restored = registry.open(
                    coordinator_id=self.coordinator_id,
                    coordinator_epoch=fence.epoch.epoch,
                    operator_configuration_digest=_operator_configuration_digest(
                        principals,
                        initial_campaign_digests,
                    ),
                    legacy_operator_configuration_digest=(
                        _legacy_operator_configuration_digest(principals)
                    ),
                    initial_workers=workers,
                    initial_campaigns=campaigns,
                )
            except BaseException:
                registry.close()
                raise

        self.fence = fence
        self._clock_ns = clock_ns
        self._operators = principals
        self._workers = workers if restored is None else restored.workers
        self._campaigns = campaigns if restored is None else restored.campaigns
        self._revision = 0 if restored is None else restored.revision
        self._audits: list[DistributedControlAudit] = (
            [] if restored is None else list(restored.audits)
        )
        self._idempotency: dict[
            tuple[str, str, str], tuple[str, DistributedControlReceipt]
        ] = {} if restored is None else restored.idempotency
        self._registry = registry
        self._lock = threading.RLock()

    @property
    def durable_database_path(self) -> Path | None:
        """Return the shared registry path, without implying HA durability."""

        registry = self._registry
        return None if registry is None else registry.database_path

    @property
    def is_durable(self) -> bool:
        return self._registry is not None

    def close(self) -> None:
        """Close only this plane's optional registry connection."""

        registry = self._registry
        if registry is not None:
            registry.close()

    def check_durable_integrity(self) -> None:
        """Deep-check the persisted control sequence and projections."""

        registry = self._registry
        if registry is None:
            raise DistributedControlError("control plane is not durable")
        self.fence.require_current()
        with self._lock:
            state = registry.check_integrity()
            if (
                state.workers != self._workers
                or state.campaigns != self._campaigns
                or state.revision != self._revision
                or state.audits != tuple(self._audits)
                or state.idempotency != self._idempotency
            ):
                raise DistributedControlError(
                    "durable and in-process control projections differ"
                )

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def _authenticate_operator(
        self,
        principal_id: str,
        bearer_token: object,
        required_scope: str,
    ) -> DistributedControlOperator:
        credential = self._operators.get(principal_id)
        if credential is None or not credential.matches(bearer_token):
            raise DistributedControlUnauthorized("operator authentication failed")
        principal = credential.principal
        if required_scope not in principal.scopes:
            raise DistributedControlUnauthorized(
                "operator is not authorized for the requested control scope"
            )
        return principal

    def _request_common(
        self,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
        expected_revision: int,
        issued_at_unix_ms: int,
        expires_at_unix_ms: int,
        now_unix_ms: int,
    ) -> None:
        epoch = self.fence.epoch
        if coordinator_id != self.coordinator_id or coordinator_epoch != epoch.epoch:
            raise DistributedControlReplayRejected(
                "control request belongs to another coordinator or epoch"
            )
        _require_request_window(
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
            now_unix_ms=now_unix_ms,
        )
        if expected_revision != self._revision:
            raise DistributedControlConflict(
                "control request expected another coordinator revision"
            )

    def _idempotent(
        self,
        *,
        actor_kind: str,
        actor_principal_id: str,
        idempotency_key: str,
        request_digest: str,
    ) -> DistributedControlApplication | None:
        key = (actor_kind, actor_principal_id, idempotency_key)
        prior = self._idempotency.get(key)
        if prior is None:
            return None
        prior_digest, receipt = prior
        if not hmac.compare_digest(prior_digest, request_digest):
            raise DistributedControlConflict(
                "idempotency key was reused for a different control request"
            )
        return DistributedControlApplication(receipt=receipt, replayed=True)

    def _commit(
        self,
        *,
        transition: _Transition,
        workers: dict[str, _WorkerState],
        campaigns: dict[str, _CampaignState],
    ) -> DistributedControlApplication:
        if len(self._audits) >= MAX_CONTROL_AUDITS:
            raise DistributedControlError("control audit log reached its POC bound")
        if self._revision >= _MAX_TIMESTAMP:
            raise DistributedControlError("control revision reached its bound")
        prior_revision = self._revision
        new_revision = prior_revision + 1
        epoch = self.fence.epoch.epoch
        audit = DistributedControlAudit(
            coordinator_id=self.coordinator_id,
            coordinator_epoch=epoch,
            request_digest=transition.request_digest,
            request_kind=transition.request_kind,
            idempotency_key=transition.idempotency_key,
            actor_kind=transition.actor_kind,
            actor_principal_id=transition.actor_principal_id,
            authorized_scope=transition.authorized_scope,
            command_kind=transition.command_kind,
            target_kind=transition.target_kind,
            target_id=transition.target_id,
            prior_state=transition.prior_state,
            new_state=transition.new_state,
            prior_revision=prior_revision,
            new_revision=new_revision,
            occurred_at_unix_ms=transition.occurred_at_unix_ms,
        ).with_digest()
        receipt = DistributedControlReceipt(
            coordinator_id=self.coordinator_id,
            coordinator_epoch=epoch,
            request_digest=transition.request_digest,
            idempotency_key=transition.idempotency_key,
            actor_principal_id=transition.actor_principal_id,
            command_kind=transition.command_kind,
            target_kind=transition.target_kind,
            target_id=transition.target_id,
            prior_state=transition.prior_state,
            new_state=transition.new_state,
            prior_revision=prior_revision,
            new_revision=new_revision,
            audit_digest=audit.audit_digest,
            accepted_at_unix_ms=transition.occurred_at_unix_ms,
        ).with_digest()
        # The durable variant commits the complete operational transition
        # before publishing it to readers in this process.  A crash before the
        # SQLite commit leaves the old revision; a crash after it is recovered
        # from the registry with the exact audit and replay receipt.
        registry = self._registry
        if registry is not None:
            registry.persist_transition(
                coordinator_id=self.coordinator_id,
                coordinator_epoch=epoch,
                prior_revision=prior_revision,
                workers=workers,
                campaigns=campaigns,
                audit=audit,
                receipt=receipt,
            )
        # Publish the new state only after every canonical record validated
        # and, when configured, the durable transaction committed.
        self._workers = workers
        self._campaigns = campaigns
        self._revision = new_revision
        self._audits.append(audit)
        self._idempotency[
            (
                transition.actor_kind,
                transition.actor_principal_id,
                transition.idempotency_key,
            )
        ] = (transition.request_digest, receipt)
        return DistributedControlApplication(receipt=receipt, replayed=False)

    def apply_operator_request(
        self,
        request: DistributedControlRequest,
        *,
        bearer_token: str,
        worker_credential_token: str | None = None,
    ) -> DistributedControlApplication:
        """Authenticate, fence, compare, and apply one typed operator command.

        ``worker_credential_token`` is required only for a new join and never
        enters the request, receipt, audit, or UI snapshot.
        """

        if type(request) is not DistributedControlRequest:
            raise TypeError("operator control request has wrong type")
        request.require_valid_digest()
        command = request.command
        required_scope = _COMMAND_SCOPES[type(command)]
        self._authenticate_operator(
            request.operator_principal_id,
            bearer_token,
            required_scope,
        )
        with self.fence.guard():
            with self._lock:
                replay = self._idempotent(
                    actor_kind="operator",
                    actor_principal_id=request.operator_principal_id,
                    idempotency_key=request.idempotency_key,
                    request_digest=request.request_digest,
                )
                if replay is not None:
                    return replay
                now = _clock_ms(self._clock_ns)
                self._request_common(
                    coordinator_id=request.coordinator_id,
                    coordinator_epoch=request.coordinator_epoch,
                    expected_revision=request.expected_revision,
                    issued_at_unix_ms=request.issued_at_unix_ms,
                    expires_at_unix_ms=request.expires_at_unix_ms,
                    now_unix_ms=now,
                )
                workers = dict(self._workers)
                campaigns = dict(self._campaigns)

                if type(command) is JoinWorkerCommand:
                    if command.principal_id in workers:
                        raise DistributedControlConflict(
                            "join target already has an enrollment state"
                        )
                    if len(workers) >= MAX_CONTROL_WORKERS:
                        raise DistributedControlError("control worker bound reached")
                    if worker_credential_token is None:
                        raise DistributedControlUnauthorized(
                            "join requires an out-of-band worker credential"
                        )
                    credential_digest = _token_digest(
                        worker_credential_token,
                        "worker enrollment credential",
                    )
                    if any(
                        hmac.compare_digest(
                            credential_digest,
                            existing.credential_digest,
                        )
                        for existing in workers.values()
                    ):
                        raise DistributedControlConflict(
                            "worker enrollment credential is already registered"
                        )
                    if credential_digest in {
                        credential._bearer_digest
                        for credential in self._operators.values()
                    }:
                        raise DistributedControlConflict(
                            "worker and operator credentials must be distinct"
                        )
                    if any(
                        existing.client_certificate_digest
                        == command.client_certificate_digest
                        for existing in workers.values()
                    ):
                        raise DistributedControlConflict(
                            "worker client certificate is already registered"
                        )
                    workers[command.principal_id] = _WorkerState(
                        principal_id=command.principal_id,
                        enrollment_digest=command.enrollment_digest,
                        enrollment_source="dynamic",
                        bootstrap_manifest_digest=command.bootstrap_manifest_digest,
                        client_certificate_digest=command.client_certificate_digest,
                        capabilities=command.capabilities,
                        state="pending",
                        credential_digest=credential_digest,
                        joined_at_unix_ms=now,
                    )
                    target_kind = "worker"
                    target_id = command.principal_id
                    prior_state = "absent"
                    new_state = "pending"
                elif type(command) is DrainWorkerCommand:
                    worker = workers.get(command.principal_id)
                    if worker is None or worker.state != "active":
                        raise DistributedControlConflict(
                            "only an active worker can enter drain_requested"
                        )
                    workers[command.principal_id] = replace(
                        worker,
                        state="drain_requested",
                        drain_requested_at_unix_ms=now,
                    )
                    target_kind = "worker"
                    target_id = command.principal_id
                    prior_state = "active"
                    new_state = "drain_requested"
                elif type(command) in (PauseCampaignCommand, ResumeCampaignCommand):
                    campaign = campaigns.get(command.campaign_digest)
                    desired = "paused" if type(command) is PauseCampaignCommand else "active"
                    required = "active" if desired == "paused" else "paused"
                    if campaign is None or campaign.state != required:
                        raise DistributedControlConflict(
                            f"campaign must be {required} before {command.command_kind}"
                        )
                    campaigns[command.campaign_digest] = replace(
                        campaign,
                        state=desired,
                        updated_at_unix_ms=now,
                    )
                    target_kind = "campaign"
                    target_id = command.campaign_digest
                    prior_state = required
                    new_state = desired
                elif type(command) is PrioritizeCampaignCommand:
                    campaign = campaigns.get(command.campaign_digest)
                    if campaign is None:
                        raise DistributedControlConflict(
                            "prioritize target is not a registered campaign"
                        )
                    if campaign.priority == command.priority:
                        raise DistributedControlConflict(
                            "prioritize command would not change campaign priority"
                        )
                    campaigns[command.campaign_digest] = replace(
                        campaign,
                        priority=command.priority,
                        updated_at_unix_ms=now,
                    )
                    target_kind = "campaign"
                    target_id = command.campaign_digest
                    prior_state = f"priority:{campaign.priority}"
                    new_state = f"priority:{command.priority}"
                else:  # pragma: no cover - StrictModel and exact-type checks fence this.
                    raise DistributedControlError("control command type is unsupported")

                return self._commit(
                    transition=_Transition(
                        request_digest=request.request_digest,
                        request_kind="operator_command",
                        idempotency_key=request.idempotency_key,
                        actor_kind="operator",
                        actor_principal_id=request.operator_principal_id,
                        authorized_scope=required_scope,
                        command_kind=command.command_kind,
                        target_kind=target_kind,
                        target_id=target_id,
                        prior_state=prior_state,
                        new_state=new_state,
                        occurred_at_unix_ms=now,
                    ),
                    workers=workers,
                    campaigns=campaigns,
                )

    def activate_worker(
        self,
        request: DistributedWorkerActivationRequest,
        *,
        worker_credential_token: str,
    ) -> DistributedControlApplication:
        """Move exactly one credential-authenticated pending worker to active."""

        if type(request) is not DistributedWorkerActivationRequest:
            raise TypeError("worker activation request has wrong type")
        request.require_valid_digest()
        with self.fence.guard():
            with self._lock:
                authenticated_worker = self._workers.get(request.worker_principal_id)
                supplied_digest = _token_digest(
                    worker_credential_token,
                    "worker enrollment credential",
                )
                if authenticated_worker is None or not hmac.compare_digest(
                    supplied_digest,
                    authenticated_worker.credential_digest,
                ):
                    raise DistributedControlUnauthorized(
                        "worker enrollment authentication failed"
                    )
                replay = self._idempotent(
                    actor_kind="worker",
                    actor_principal_id=request.worker_principal_id,
                    idempotency_key=request.idempotency_key,
                    request_digest=request.request_digest,
                )
                if replay is not None:
                    return replay
                now = _clock_ms(self._clock_ns)
                self._request_common(
                    coordinator_id=request.coordinator_id,
                    coordinator_epoch=request.coordinator_epoch,
                    expected_revision=request.expected_revision,
                    issued_at_unix_ms=request.issued_at_unix_ms,
                    expires_at_unix_ms=request.expires_at_unix_ms,
                    now_unix_ms=now,
                )
                worker = self._workers.get(request.worker_principal_id)
                if (
                    worker is None
                    or worker.state != "pending"
                    or worker.enrollment_digest != request.enrollment_digest
                ):
                    raise DistributedControlConflict(
                        "activation does not match one pending enrollment"
                    )
                workers = dict(self._workers)
                workers[worker.principal_id] = replace(
                    worker,
                    state="active",
                    activated_at_unix_ms=now,
                )
                return self._commit(
                    transition=_Transition(
                        request_digest=request.request_digest,
                        request_kind="worker_activation",
                        idempotency_key=request.idempotency_key,
                        actor_kind="worker",
                        actor_principal_id=worker.principal_id,
                        authorized_scope="worker.activate",
                        command_kind="activate",
                        target_kind="worker",
                        target_id=worker.principal_id,
                        prior_state="pending",
                        new_state="active",
                        occurred_at_unix_ms=now,
                    ),
                    workers=workers,
                    campaigns=dict(self._campaigns),
                )

    def acknowledge_worker_drained(
        self,
        acknowledgement: DistributedWorkerDrainAcknowledgement,
        *,
        worker_credential_token: str,
    ) -> DistributedControlApplication:
        """Move one authenticated drain_requested worker to drained."""

        if type(acknowledgement) is not DistributedWorkerDrainAcknowledgement:
            raise TypeError("worker drain acknowledgement has wrong type")
        acknowledgement.require_valid_digest()
        with self.fence.guard():
            with self._lock:
                authenticated_worker = self._workers.get(
                    acknowledgement.worker_principal_id
                )
                supplied_digest = _token_digest(
                    worker_credential_token,
                    "worker credential",
                )
                if authenticated_worker is None or not hmac.compare_digest(
                    supplied_digest,
                    authenticated_worker.credential_digest,
                ):
                    raise DistributedControlUnauthorized(
                        "worker drain authentication failed"
                    )
                replay = self._idempotent(
                    actor_kind="worker",
                    actor_principal_id=acknowledgement.worker_principal_id,
                    idempotency_key=acknowledgement.idempotency_key,
                    request_digest=acknowledgement.request_digest,
                )
                if replay is not None:
                    return replay
                now = _clock_ms(self._clock_ns)
                self._request_common(
                    coordinator_id=acknowledgement.coordinator_id,
                    coordinator_epoch=acknowledgement.coordinator_epoch,
                    expected_revision=acknowledgement.expected_revision,
                    issued_at_unix_ms=acknowledgement.issued_at_unix_ms,
                    expires_at_unix_ms=acknowledgement.expires_at_unix_ms,
                    now_unix_ms=now,
                )
                worker = self._workers.get(acknowledgement.worker_principal_id)
                if (
                    worker is None
                    or worker.state != "drain_requested"
                    or worker.enrollment_digest != acknowledgement.enrollment_digest
                ):
                    raise DistributedControlConflict(
                        "drain acknowledgement does not match a drain_requested worker"
                    )
                workers = dict(self._workers)
                workers[worker.principal_id] = replace(
                    worker,
                    state="drained",
                    drained_at_unix_ms=now,
                )
                return self._commit(
                    transition=_Transition(
                        request_digest=acknowledgement.request_digest,
                        request_kind="worker_drain_ack",
                        idempotency_key=acknowledgement.idempotency_key,
                        actor_kind="worker",
                        actor_principal_id=worker.principal_id,
                        authorized_scope="worker.drain_ack",
                        command_kind="drain_ack",
                        target_kind="worker",
                        target_id=worker.principal_id,
                        prior_state="drain_requested",
                        new_state="drained",
                        occurred_at_unix_ms=now,
                    ),
                    workers=workers,
                    campaigns=dict(self._campaigns),
                )

    def snapshot(
        self,
        *,
        audit_limit: int = 100,
    ) -> DistributedControlSnapshot:
        """Return a detached, canonical, read-only operator projection."""

        if type(audit_limit) is not int or not 0 <= audit_limit <= MAX_CONTROL_SNAPSHOT_AUDITS:
            raise DistributedControlError("control snapshot audit limit is outside its bound")
        epoch = self.fence.require_current().epoch
        with self._lock:
            workers = tuple(
                self._workers[principal_id].view()
                for principal_id in sorted(self._workers)
            )
            campaigns = tuple(
                self._campaigns[campaign_digest].view()
                for campaign_digest in sorted(self._campaigns)
            )
            recent = tuple(reversed(self._audits[-audit_limit:])) if audit_limit else ()
            return DistributedControlSnapshot(
                coordinator_id=self.coordinator_id,
                coordinator_epoch=epoch,
                revision=self._revision,
                observed_at_unix_ms=_clock_ms(self._clock_ns),
                worker_count=len(workers),
                campaign_count=len(campaigns),
                audit_count=len(self._audits),
                audit_limit=audit_limit,
                audits_truncated=len(self._audits) > len(recent),
                workers=workers,
                campaigns=campaigns,
                recent_audits=recent,
            )

    def audit_records(self) -> tuple[DistributedControlAudit, ...]:
        """Return accepted audits in coordinator application order."""

        self.fence.require_current()
        with self._lock:
            return tuple(self._audits)

    def worker_may_claim(self, principal_id: str) -> bool:
        """Read the admission policy; this method never touches broker state."""

        principal = _identifier(principal_id, "worker principal")
        self.fence.require_current()
        with self._lock:
            worker = self._workers.get(principal)
            return worker is not None and worker.state == "active"

    def _resolve_worker_credential(
        self,
        bearer_token: str,
        *,
        allowed_states: frozenset[str],
    ) -> DistributedControlWorkerView:
        candidate_digest = _token_digest(bearer_token, "worker bearer token")
        self.fence.require_current()
        with self._lock:
            matched = self._match_worker_credential_locked(candidate_digest)
            if matched is None or matched.state not in allowed_states:
                raise DistributedControlUnauthorized(
                    "worker transport authentication failed"
                )
            return matched.view()

    def _match_worker_credential_locked(
        self,
        candidate_digest: str,
    ) -> _WorkerState | None:
        matched: _WorkerState | None = None
        for worker in self._workers.values():
            if hmac.compare_digest(candidate_digest, worker.credential_digest):
                if matched is not None:
                    # Constructor/join checks make this unreachable unless
                    # in-memory state was corrupted.
                    raise DistributedControlError(
                        "worker credential resolves ambiguously"
                    )
                matched = worker
        return matched

    def worker_control_status(
        self,
        bearer_token: str,
    ) -> DistributedWorkerControlStatus:
        """Return one authenticated worker's state and the current revision."""

        candidate_digest = _token_digest(bearer_token, "worker bearer token")
        epoch = self.fence.require_current().epoch
        with self._lock:
            matched = self._match_worker_credential_locked(candidate_digest)
            if matched is None:
                raise DistributedControlUnauthorized(
                    "worker control authentication failed"
                )
            return DistributedWorkerControlStatus(
                coordinator_id=self.coordinator_id,
                coordinator_epoch=epoch,
                revision=self._revision,
                observed_at_unix_ms=_clock_ms(self._clock_ns),
                worker=matched.view(),
            )

    def resolve_active_worker(
        self,
        bearer_token: str,
    ) -> DistributedControlWorkerView:
        """Authenticate one worker that may acquire a new lease.

        The bounded fleet is scanned using retained token digests. Credentials
        are unique by construction, and the returned view contains only public
        enrollment material needed to construct transport authorization.
        Pending, drain-requested, and drained workers fail closed.
        """

        return self._resolve_worker_credential(
            bearer_token,
            allowed_states=frozenset({"active"}),
        )

    def resolve_worker_for_transport(
        self,
        bearer_token: str,
    ) -> DistributedControlWorkerView:
        """Authenticate lease traffic while allowing a draining worker to finish.

        ``drain_requested`` blocks new claims through :meth:`worker_may_claim`
        but does not strand an already-issued heartbeat or completion. A worker
        that acknowledges ``drained`` is rejected from all lease traffic.
        """

        return self._resolve_worker_credential(
            bearer_token,
            allowed_states=frozenset({"active", "drain_requested"}),
        )

    def active_campaign_priority_view(
        self,
    ) -> DistributedActiveCampaignPriorityView:
        """Return the canonical policy input for new-work claim selection."""

        epoch = self.fence.require_current().epoch
        with self._lock:
            active = tuple(
                sorted(
                    (
                        DistributedActiveCampaignPriority(
                            campaign_digest=campaign.campaign_digest,
                            priority=campaign.priority,
                        )
                        for campaign in self._campaigns.values()
                        if campaign.state == "active"
                    ),
                    key=lambda entry: (-entry.priority, entry.campaign_digest),
                )
            )
            return DistributedActiveCampaignPriorityView(
                coordinator_id=self.coordinator_id,
                coordinator_epoch=epoch,
                revision=self._revision,
                observed_at_unix_ms=_clock_ms(self._clock_ns),
                registered_campaign_count=len(self._campaigns),
                active_campaigns=active,
            )

    def register_campaign(
        self,
        campaign_digest: str,
        *,
        priority: int = 0,
    ) -> DistributedControlCampaignView:
        """Register one active campaign under the current coordinator fence.

        Registration is topology materialization rather than an operator
        command, so it does not consume an operator revision or synthesize an
        audit receipt. Exact retries return the retained state and never resume
        or reprioritize an existing campaign.
        """

        digest = validate_digest(campaign_digest)
        selected_priority = _priority(priority)
        with self.fence.guard() as epoch:
            with self._lock:
                existing = self._campaigns.get(digest)
                if existing is not None:
                    # Registration remains idempotent and never overwrites a
                    # later operator steering decision.
                    return existing.view()
                if len(self._campaigns) >= MAX_CONTROL_CAMPAIGNS:
                    raise DistributedControlError(
                        "campaign control set reached its bound"
                    )
                registered = _CampaignState(
                    campaign_digest=digest,
                    priority=selected_priority,
                    updated_at_unix_ms=_clock_ms(self._clock_ns),
                )
                registry = self._registry
                if registry is not None:
                    registered = registry.persist_campaign_registration(
                        coordinator_id=self.coordinator_id,
                        coordinator_epoch=epoch.epoch,
                        expected_revision=self._revision,
                        campaign=registered,
                    )
                campaigns = dict(self._campaigns)
                campaigns[digest] = registered
                self._campaigns = campaigns
                return registered.view()

    def campaign_may_claim(self, campaign_digest: str) -> bool:
        """Return whether new broker claims may target this campaign."""

        campaign = validate_digest(campaign_digest)
        self.fence.require_current()
        with self._lock:
            state = self._campaigns.get(campaign)
            return state is not None and state.state == "active"


__all__ = [
    "ACTIVE_CAMPAIGN_PRIORITY_VIEW_PROFILE",
    "ACTIVE_CAMPAIGN_PRIORITY_VIEW_TYPE",
    "CONTROL_AUDIT_PROFILE",
    "CONTROL_AUDIT_TYPE",
    "CONTROL_RECEIPT_PROFILE",
    "CONTROL_RECEIPT_TYPE",
    "CONTROL_REQUEST_PROFILE",
    "CONTROL_REQUEST_TYPE",
    "CONTROL_SCOPES",
    "CONTROL_SCOPE_CAMPAIGNS_PAUSE",
    "CONTROL_SCOPE_CAMPAIGNS_PRIORITIZE",
    "CONTROL_SCOPE_CAMPAIGNS_RESUME",
    "CONTROL_SCOPE_NODES_STEER",
    "CONTROL_SCOPE_WORKERS_DRAIN",
    "CONTROL_SCOPE_WORKERS_JOIN",
    "CONTROL_SNAPSHOT_PROFILE",
    "CONTROL_SNAPSHOT_TYPE",
    "OPERATOR_SCOPES",
    "ControlWorkerCapability",
    "DistributedActiveCampaignPriority",
    "DistributedActiveCampaignPriorityView",
    "DistributedControlApplication",
    "DistributedControlAudit",
    "DistributedControlCampaignView",
    "DistributedControlConflict",
    "DistributedControlError",
    "DistributedControlOperator",
    "DistributedControlOperatorCredential",
    "DistributedControlReplayRejected",
    "DistributedControlReceipt",
    "DistributedControlRequest",
    "DistributedControlSnapshot",
    "DistributedControlUnauthorized",
    "DistributedControlWorkerView",
    "DistributedWorkerActivationRequest",
    "DistributedWorkerControlStatus",
    "DistributedWorkerDrainAcknowledgement",
    "DrainWorkerCommand",
    "DURABLE_CONTROL_REGISTRY_INTERFACE",
    "DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION",
    "EXPERIMENTAL_DISTRIBUTED_CONTROL_INTERFACE",
    "ExperimentalDistributedControlPlane",
    "JoinWorkerCommand",
    "MAX_CONTROL_AUDITS",
    "MAX_CONTROL_CAMPAIGNS",
    "MAX_CONTROL_PRIORITY",
    "MAX_CONTROL_RECORD_BYTES",
    "MAX_CONTROL_REQUEST_TTL_MS",
    "MAX_CONTROL_SNAPSHOT_AUDITS",
    "MAX_CONTROL_WORKERS",
    "OPERATIONAL_CONTROL_AUTHORITY",
    "PauseCampaignCommand",
    "PrioritizeCampaignCommand",
    "ResumeCampaignCommand",
    "WORKER_ACTIVATION_PROFILE",
    "WORKER_ACTIVATION_REQUEST_TYPE",
    "WORKER_CONTROL_STATUS_PROFILE",
    "WORKER_CONTROL_STATUS_TYPE",
    "WORKER_DRAIN_ACK_PROFILE",
    "WORKER_DRAIN_ACK_TYPE",
]
