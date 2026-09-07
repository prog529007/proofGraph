"""Fenced, immutable scheduling steering for unactivated adaptive nodes.

This module is deliberately narrower than an interactive prompt editor.  An
authenticated operator may defer, release, or change the scheduling priority
of a materialized node only before that node is activated.  Requests and
decisions are canonical append-only records in the coordinator-owned ledger.
They are operational and explicitly create no mathematical authority.

The effective scheduling view is always reconstructed from those records.
Workers never receive an authority-bearing control capability, active leases
are never preempted, and an ``AdaptiveNodeSpec`` is never mutated in place.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
import time
from typing import Callable, ClassVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.errors import IntegrityError
from proofgraph.ledger import CanonicalRecord
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from ._schema_cache import resolve_strict_model_annotations
from .adaptive import AdaptiveJournal, AdaptiveReplayState
from .distributed_control import (
    CONTROL_SCOPE_NODES_STEER,
    OPERATIONAL_CONTROL_AUTHORITY,
    DistributedControlOperatorCredential,
)
from .distributed_runtime import CoordinatorFence, CoordinatorTermFence
from .distributed_wire import _decode_canonical_object


ADAPTIVE_STEERING_PROPOSAL_RECORD_KIND = "AdaptiveNodeSteeringProposal"
ADAPTIVE_STEERING_DECISION_RECORD_KIND = "AdaptiveNodeSteeringDecision"
ADAPTIVE_STEERING_PROPOSAL_PROFILE = (
    "proofgraph.research.adaptive.node-steering-proposal/1"
)
ADAPTIVE_STEERING_DECISION_PROFILE = (
    "proofgraph.research.adaptive.node-steering-decision/1"
)
ADAPTIVE_STEERING_SNAPSHOT_PROFILE = (
    "proofgraph.research.adaptive.node-steering-snapshot/1"
)
ADAPTIVE_STEERING_NODE_VIEW_PROFILE = (
    "proofgraph.research.adaptive.node-steering-view/1"
)

ADAPTIVE_STEERING_PROPOSAL_TYPE = "AdaptiveNodeSteeringProposal@1"
ADAPTIVE_STEERING_DECISION_TYPE = "AdaptiveNodeSteeringDecision@1"
ADAPTIVE_STEERING_SNAPSHOT_TYPE = "AdaptiveNodeSteeringSnapshot@1"
ADAPTIVE_STEERING_NODE_VIEW_TYPE = "AdaptiveNodeSteeringView@1"

MAX_STEERING_RECORD_BYTES = 256 * 1024
MAX_STEERING_RATIONALE_BYTES = 16 * 1024
MAX_STEERING_AUDIT_LIMIT = 256
MAX_STEERING_PRIORITY = 1_000
MAX_STEERING_REQUEST_TTL_MS = 10 * 60 * 1_000
_MAX_INTEGER = (1 << 63) - 1
_IDENTIFIER = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}\Z")
_IDEMPOTENCY_KEY = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}\Z")
_REASON = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")


class AdaptiveSteeringError(ValueError):
    """An adaptive steering record or transition is invalid."""


class AdaptiveSteeringIntegrityError(AdaptiveSteeringError, IntegrityError):
    """Persisted steering records cannot be replayed exactly."""


class AdaptiveSteeringUnauthorized(AdaptiveSteeringError):
    """The operator credential cannot steer adaptive nodes."""


class AdaptiveSteeringConflict(AdaptiveSteeringError):
    """A revision, idempotency key, or immutable record conflicts."""


class AdaptiveSteeringReplayRejected(AdaptiveSteeringError):
    """A request is stale, premature, expired, or bound to another term."""


class AdaptiveSteeringAction(str, Enum):
    SET_PRIORITY = "set_priority"
    DEFER = "defer"
    RELEASE = "release"


class AdaptiveSteeringDisposition(str, Enum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"


_REJECTION_REASONS = frozenset(
    {
        "already_deferred",
        "already_released",
        "coordinator_epoch_superseded",
        "node_already_activated",
        "node_already_terminal",
        "priority_unchanged",
        "request_expired_during_recovery",
    }
)


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} is not a bounded identity")
    return value


def _idempotency_key(value: object) -> str:
    if type(value) is not str or _IDEMPOTENCY_KEY.fullmatch(value) is None:
        raise SchemaValidationError("steering idempotency key is invalid")
    return value


def _bounded_integer(value: object, label: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise SchemaValidationError(f"{label} is outside its bound")
    return value


def _text(value: object, label: str, maximum_bytes: int) -> str:
    if type(value) is not str or not value or value.strip() != value or "\x00" in value:
        raise SchemaValidationError(f"{label} must be nonempty trimmed text")
    try:
        length = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise SchemaValidationError(f"{label} is not Unicode text") from exc
    if length > maximum_bytes:
        raise SchemaValidationError(f"{label} exceeds its byte cap")
    return value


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
            "adaptive steering cannot create mathematical authority"
        )


def _record_bytes(record: StrictModel) -> bytes:
    payload = canonical_json_bytes(record.to_dict())
    if not 0 < len(payload) <= MAX_STEERING_RECORD_BYTES:
        raise AdaptiveSteeringError("adaptive steering record exceeds its byte cap")
    return payload


def _record_object(payload: bytes, label: str) -> dict[str, object]:
    try:
        return _decode_canonical_object(
            payload,
            label=label,
            maximum=MAX_STEERING_RECORD_BYTES,
        )
    except (TypeError, ValueError) as exc:
        raise AdaptiveSteeringError(f"{label} is not strict canonical JSON") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeSteeringProposal(StrictModel):
    """One authenticated operator intent, still inert until decided."""

    IDENTITY_FIELD: ClassVar[str] = "proposal_digest"

    schema_version: int = SCHEMA_VERSION
    proposal_digest: str = ""
    type: str = ADAPTIVE_STEERING_PROPOSAL_TYPE
    profile: str = ADAPTIVE_STEERING_PROPOSAL_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    coordinator_fence_domain_digest: str
    exploration_digest: str
    node_digest: str
    ordinal: int
    previous_proposal_digest: str | None = None
    operator_principal_id: str
    idempotency_key: str
    expected_revision: int
    issued_at_unix_ms: int
    expires_at_unix_ms: int
    action: AdaptiveSteeringAction
    priority: int | None = None
    rationale: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.proposal_digest:
            validate_digest(self.proposal_digest)
        if (
            self.type != ADAPTIVE_STEERING_PROPOSAL_TYPE
            or self.profile != ADAPTIVE_STEERING_PROPOSAL_PROFILE
        ):
            raise SchemaValidationError("adaptive steering proposal type/profile changed")
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "steering coordinator ID")
        _bounded_integer(self.coordinator_epoch, "steering coordinator epoch", _MAX_INTEGER)
        if self.coordinator_epoch == 0:
            raise SchemaValidationError("steering coordinator epoch must be positive")
        validate_digest(self.coordinator_fence_domain_digest)
        validate_digest(self.exploration_digest)
        validate_digest(self.node_digest)
        _bounded_integer(self.ordinal, "steering proposal ordinal", _MAX_INTEGER)
        if self.previous_proposal_digest is not None:
            validate_digest(self.previous_proposal_digest)
        if (self.ordinal == 0) != (self.previous_proposal_digest is None):
            raise SchemaValidationError("steering proposal predecessor shape is invalid")
        _identifier(self.operator_principal_id, "steering operator principal")
        _idempotency_key(self.idempotency_key)
        _bounded_integer(self.expected_revision, "steering expected revision", _MAX_INTEGER)
        if self.expected_revision != self.ordinal:
            raise SchemaValidationError(
                "steering proposal ordinal must equal its expected revision"
            )
        _bounded_integer(self.issued_at_unix_ms, "steering issue time", _MAX_INTEGER)
        _bounded_integer(self.expires_at_unix_ms, "steering expiry time", _MAX_INTEGER)
        if not (
            self.issued_at_unix_ms < self.expires_at_unix_ms
            <= self.issued_at_unix_ms + MAX_STEERING_REQUEST_TTL_MS
        ):
            raise SchemaValidationError("steering request lifetime is invalid")
        if type(self.action) is not AdaptiveSteeringAction:
            raise SchemaValidationError("adaptive steering action has wrong type")
        if self.action is AdaptiveSteeringAction.SET_PRIORITY:
            _bounded_integer(self.priority, "steering priority", MAX_STEERING_PRIORITY)
        elif self.priority is not None:
            raise SchemaValidationError("only set_priority may carry a priority")
        _text(self.rationale, "steering rationale", MAX_STEERING_RATIONALE_BYTES)

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveNodeSteeringProposal":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "adaptive steering proposal")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeSteeringDecision(StrictModel):
    """The coordinator's immutable operational decision for one proposal."""

    IDENTITY_FIELD: ClassVar[str] = "decision_digest"

    schema_version: int = SCHEMA_VERSION
    decision_digest: str = ""
    type: str = ADAPTIVE_STEERING_DECISION_TYPE
    profile: str = ADAPTIVE_STEERING_DECISION_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    coordinator_fence_domain_digest: str
    exploration_digest: str
    node_digest: str
    ordinal: int
    previous_decision_digest: str | None = None
    proposal_digest: str
    disposition: AdaptiveSteeringDisposition
    reason_codes: tuple[str, ...]
    effective_priority: int
    priority_overridden: bool
    deferred: bool
    coordinator_policy_digest: str
    observed_activation_count: int
    observed_terminal_count: int
    decided_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.decision_digest:
            validate_digest(self.decision_digest)
        if (
            self.type != ADAPTIVE_STEERING_DECISION_TYPE
            or self.profile != ADAPTIVE_STEERING_DECISION_PROFILE
        ):
            raise SchemaValidationError("adaptive steering decision type/profile changed")
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "steering decision coordinator ID")
        _bounded_integer(self.coordinator_epoch, "steering decision epoch", _MAX_INTEGER)
        if self.coordinator_epoch == 0:
            raise SchemaValidationError("steering decision epoch must be positive")
        validate_digest(self.coordinator_fence_domain_digest)
        validate_digest(self.exploration_digest)
        validate_digest(self.node_digest)
        _bounded_integer(self.ordinal, "steering decision ordinal", _MAX_INTEGER)
        if self.previous_decision_digest is not None:
            validate_digest(self.previous_decision_digest)
        if (self.ordinal == 0) != (self.previous_decision_digest is None):
            raise SchemaValidationError("steering decision predecessor shape is invalid")
        validate_digest(self.proposal_digest)
        if type(self.disposition) is not AdaptiveSteeringDisposition:
            raise SchemaValidationError("adaptive steering disposition has wrong type")
        if (
            type(self.reason_codes) is not tuple
            or not self.reason_codes
            or self.reason_codes != tuple(sorted(set(self.reason_codes)))
            or any(type(item) is not str or _REASON.fullmatch(item) is None for item in self.reason_codes)
        ):
            raise SchemaValidationError("steering reason codes are invalid")
        if self.disposition is AdaptiveSteeringDisposition.ACCEPTED:
            if self.reason_codes != ("accepted",):
                raise SchemaValidationError("accepted steering decision has invalid reasons")
        elif any(item not in _REJECTION_REASONS for item in self.reason_codes):
            raise SchemaValidationError("rejected steering decision has unknown reasons")
        elif len(self.reason_codes) != 1:
            raise SchemaValidationError("rejected steering decision must have one reason")
        _bounded_integer(self.effective_priority, "effective steering priority", MAX_STEERING_PRIORITY)
        if type(self.priority_overridden) is not bool or type(self.deferred) is not bool:
            raise SchemaValidationError("effective steering flags must be boolean")
        validate_digest(self.coordinator_policy_digest)
        _bounded_integer(
            self.observed_activation_count,
            "observed adaptive activation count",
            _MAX_INTEGER,
        )
        _bounded_integer(
            self.observed_terminal_count,
            "observed adaptive terminal count",
            _MAX_INTEGER,
        )
        if self.observed_terminal_count > self.observed_activation_count:
            raise SchemaValidationError(
                "observed adaptive terminals exceed activations"
            )
        _bounded_integer(self.decided_at_unix_ms, "steering decision time", _MAX_INTEGER)

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return _record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveNodeSteeringDecision":
        return cls.from_dict(  # type: ignore[return-value]
            _record_object(payload, "adaptive steering decision")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeSteeringView(StrictModel):
    """Current replay-derived scheduling state for one touched node."""

    schema_version: int = SCHEMA_VERSION
    type: str = ADAPTIVE_STEERING_NODE_VIEW_TYPE
    profile: str = ADAPTIVE_STEERING_NODE_VIEW_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    node_digest: str
    base_priority: int
    effective_priority: int
    priority_overridden: bool
    deferred: bool
    decision_digest: str
    revision: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != ADAPTIVE_STEERING_NODE_VIEW_TYPE
            or self.profile != ADAPTIVE_STEERING_NODE_VIEW_PROFILE
            or self.authority_effect != NO_AUTHORITY
            or self.closure_created is not False
            or self.authoritative_status_created is not False
        ):
            raise SchemaValidationError("adaptive steering view constants changed")
        validate_digest(self.node_digest)
        _bounded_integer(self.base_priority, "base node priority", MAX_STEERING_PRIORITY)
        _bounded_integer(self.effective_priority, "effective node priority", MAX_STEERING_PRIORITY)
        if type(self.priority_overridden) is not bool or type(self.deferred) is not bool:
            raise SchemaValidationError("steering view flags must be boolean")
        validate_digest(self.decision_digest)
        _bounded_integer(self.revision, "steering node revision", _MAX_INTEGER)
        if self.revision == 0:
            raise SchemaValidationError("steering node revision must be positive")


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeSteeringSnapshot(StrictModel):
    """Bounded, secret-free operator projection of steering state and audit."""

    schema_version: int = SCHEMA_VERSION
    type: str = ADAPTIVE_STEERING_SNAPSHOT_TYPE
    profile: str = ADAPTIVE_STEERING_SNAPSHOT_PROFILE
    authority: str = OPERATIONAL_CONTROL_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    coordinator_epoch: int
    exploration_digest: str
    revision: int
    observed_at_unix_ms: int
    proposal_count: int
    pending_proposal_digest: str | None = None
    nodes: tuple[AdaptiveNodeSteeringView, ...]
    recent_proposals: tuple[AdaptiveNodeSteeringProposal, ...]
    recent_decisions: tuple[AdaptiveNodeSteeringDecision, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != ADAPTIVE_STEERING_SNAPSHOT_TYPE
            or self.profile != ADAPTIVE_STEERING_SNAPSHOT_PROFILE
        ):
            raise SchemaValidationError("adaptive steering snapshot type/profile changed")
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "steering snapshot coordinator ID")
        _bounded_integer(self.coordinator_epoch, "steering snapshot epoch", _MAX_INTEGER)
        if self.coordinator_epoch == 0:
            raise SchemaValidationError("steering snapshot epoch must be positive")
        validate_digest(self.exploration_digest)
        _bounded_integer(self.revision, "steering snapshot revision", _MAX_INTEGER)
        _bounded_integer(self.observed_at_unix_ms, "steering observation time", _MAX_INTEGER)
        _bounded_integer(self.proposal_count, "steering proposal count", _MAX_INTEGER)
        if self.proposal_count not in {self.revision, self.revision + 1}:
            raise SchemaValidationError("steering proposal and decision counts diverged")
        if self.pending_proposal_digest is not None:
            validate_digest(self.pending_proposal_digest)
        if (self.proposal_count > self.revision) != (self.pending_proposal_digest is not None):
            raise SchemaValidationError("steering pending proposal marker is inconsistent")
        node_ids = tuple(item.node_digest for item in self.nodes)
        if node_ids != tuple(sorted(set(node_ids))):
            raise SchemaValidationError("steering node views must be sorted and unique")
        if len(self.recent_proposals) != len(self.recent_decisions):
            raise SchemaValidationError("steering audit proposal/decision pairs diverged")
        if len(self.recent_decisions) > MAX_STEERING_AUDIT_LIMIT:
            raise SchemaValidationError("steering audit projection exceeds its bound")
        for proposal, decision in zip(self.recent_proposals, self.recent_decisions):
            if decision.proposal_digest != proposal.proposal_digest:
                raise SchemaValidationError("steering audit pair is cross-wired")

    def to_bytes(self) -> bytes:
        return _record_bytes(self)


@dataclass(frozen=True, slots=True)
class AdaptiveSteeringReplayState:
    adaptive_state: AdaptiveReplayState
    proposals: tuple[AdaptiveNodeSteeringProposal, ...]
    decisions: tuple[AdaptiveNodeSteeringDecision, ...]
    pending_proposal: AdaptiveNodeSteeringProposal | None
    node_views: tuple[AdaptiveNodeSteeringView, ...]

    @property
    def revision(self) -> int:
        return len(self.decisions)

    def view_for(self, node_digest: str) -> AdaptiveNodeSteeringView | None:
        canonical = validate_digest(node_digest)
        return next((item for item in self.node_views if item.node_digest == canonical), None)


def _expected_transition(
    proposal: AdaptiveNodeSteeringProposal,
    *,
    base_priority: int,
    before: tuple[int, bool, bool],
    node_activated: bool,
    node_terminal: bool,
    decision_epoch: int,
    decided_at_unix_ms: int,
) -> tuple[
    AdaptiveSteeringDisposition,
    tuple[str, ...],
    tuple[int, bool, bool],
]:
    """Derive the only valid disposition and state for an observed prefix."""

    before_priority, before_override, before_deferred = before
    after = before
    reason: str | None = None
    if decision_epoch != proposal.coordinator_epoch:
        reason = "coordinator_epoch_superseded"
    elif decided_at_unix_ms > proposal.expires_at_unix_ms:
        reason = "request_expired_during_recovery"
    elif node_terminal:
        reason = "node_already_terminal"
    elif node_activated:
        reason = "node_already_activated"
    elif proposal.action is AdaptiveSteeringAction.SET_PRIORITY:
        priority = _bounded_integer(
            proposal.priority,
            "steering priority",
            MAX_STEERING_PRIORITY,
        )
        if before_override and before_priority == priority:
            reason = "priority_unchanged"
        else:
            after = (priority, True, before_deferred)
    elif proposal.action is AdaptiveSteeringAction.DEFER:
        if before_deferred:
            reason = "already_deferred"
        else:
            after = (before_priority, before_override, True)
    elif not before_deferred and not before_override:
        reason = "already_released"
    else:
        after = (base_priority, False, False)
    return (
        (
            AdaptiveSteeringDisposition.ACCEPTED
            if reason is None
            else AdaptiveSteeringDisposition.REJECTED
        ),
        (("accepted",) if reason is None else (reason,)),
        after,
    )


def reduce_adaptive_steering(
    adaptive_state: AdaptiveReplayState,
    proposals: tuple[AdaptiveNodeSteeringProposal, ...],
    decisions: tuple[AdaptiveNodeSteeringDecision, ...],
) -> AdaptiveSteeringReplayState:
    """Replay one exploration's steering chains and effective node state."""

    if type(adaptive_state) is not AdaptiveReplayState:
        raise AdaptiveSteeringIntegrityError("steering replay requires adaptive state")
    if type(proposals) is not tuple or any(type(item) is not AdaptiveNodeSteeringProposal for item in proposals):
        raise AdaptiveSteeringIntegrityError("steering proposal collection is invalid")
    if type(decisions) is not tuple or any(type(item) is not AdaptiveNodeSteeringDecision for item in decisions):
        raise AdaptiveSteeringIntegrityError("steering decision collection is invalid")
    ordered_proposals = tuple(sorted(proposals, key=lambda item: item.ordinal))
    ordered_decisions = tuple(sorted(decisions, key=lambda item: item.ordinal))
    if len(ordered_proposals) not in {len(ordered_decisions), len(ordered_decisions) + 1}:
        raise AdaptiveSteeringIntegrityError("steering chains have more than one pending proposal")

    nodes = {item.node_digest: item for item in adaptive_state.materialized_nodes}
    seen_requests: set[tuple[str, str]] = set()
    coordinator_id: str | None = None
    fence_domain_digest: str | None = None
    for ordinal, proposal in enumerate(ordered_proposals):
        proposal.require_valid_digest()
        if proposal.exploration_digest != adaptive_state.spec.exploration_digest:
            raise AdaptiveSteeringIntegrityError("steering proposal crosses explorations")
        if proposal.node_digest not in nodes:
            raise AdaptiveSteeringIntegrityError("steering proposal targets an unmaterialized node")
        if proposal.ordinal != ordinal or proposal.expected_revision != ordinal:
            raise AdaptiveSteeringIntegrityError("steering proposal chain has an ordinal gap")
        expected_previous = None if ordinal == 0 else ordered_proposals[ordinal - 1].proposal_digest
        if proposal.previous_proposal_digest != expected_previous:
            raise AdaptiveSteeringIntegrityError("steering proposal predecessor changed")
        if coordinator_id is None:
            coordinator_id = proposal.coordinator_id
        elif proposal.coordinator_id != coordinator_id:
            raise AdaptiveSteeringIntegrityError("steering coordinator identity changed")
        if fence_domain_digest is None:
            fence_domain_digest = proposal.coordinator_fence_domain_digest
        elif proposal.coordinator_fence_domain_digest != fence_domain_digest:
            raise AdaptiveSteeringIntegrityError("steering fence domain changed")
        if ordinal and proposal.coordinator_epoch < ordered_proposals[
            ordinal - 1
        ].coordinator_epoch:
            raise AdaptiveSteeringIntegrityError("steering proposal epoch regressed")
        if ordinal and proposal.coordinator_epoch < ordered_decisions[
            ordinal - 1
        ].coordinator_epoch:
            raise AdaptiveSteeringIntegrityError(
                "steering proposal predates the previous decision epoch"
            )
        request_key = (proposal.operator_principal_id, proposal.idempotency_key)
        if request_key in seen_requests:
            raise AdaptiveSteeringIntegrityError("steering idempotency key was reused")
        seen_requests.add(request_key)

    effective: dict[str, tuple[int, bool, bool]] = {}
    latest: dict[str, AdaptiveNodeSteeringDecision] = {}
    for ordinal, decision in enumerate(ordered_decisions):
        decision.require_valid_digest()
        proposal = ordered_proposals[ordinal]
        if (
            decision.ordinal != ordinal
            or decision.exploration_digest != adaptive_state.spec.exploration_digest
            or decision.node_digest != proposal.node_digest
            or decision.proposal_digest != proposal.proposal_digest
            or decision.coordinator_id != proposal.coordinator_id
            or decision.coordinator_fence_domain_digest
            != proposal.coordinator_fence_domain_digest
            or decision.coordinator_epoch < proposal.coordinator_epoch
            or decision.coordinator_policy_digest
            != adaptive_state.spec.coordinator_policy_digest
            or decision.decided_at_unix_ms < proposal.issued_at_unix_ms
        ):
            raise AdaptiveSteeringIntegrityError("steering decision binding changed")
        expected_previous = None if ordinal == 0 else ordered_decisions[ordinal - 1].decision_digest
        if decision.previous_decision_digest != expected_previous:
            raise AdaptiveSteeringIntegrityError("steering decision predecessor changed")
        if ordinal and decision.coordinator_epoch < ordered_decisions[
            ordinal - 1
        ].coordinator_epoch:
            raise AdaptiveSteeringIntegrityError("steering decision epoch regressed")
        if (
            decision.observed_activation_count > len(adaptive_state.activations)
            or decision.observed_terminal_count > len(adaptive_state.node_terminals)
        ):
            raise AdaptiveSteeringIntegrityError(
                "steering decision observes a nonexistent adaptive prefix"
            )
        if ordinal and (
            decision.observed_activation_count
            < ordered_decisions[ordinal - 1].observed_activation_count
            or decision.observed_terminal_count
            < ordered_decisions[ordinal - 1].observed_terminal_count
        ):
            raise AdaptiveSteeringIntegrityError(
                "steering decision adaptive prefix regressed"
            )
        observed_activations = adaptive_state.activations[
            : decision.observed_activation_count
        ]
        observed_terminals = adaptive_state.node_terminals[
            : decision.observed_terminal_count
        ]
        observed_activation_ids = {
            item.activation_digest for item in observed_activations
        }
        if any(
            item.activation_digest not in observed_activation_ids
            for item in observed_terminals
        ):
            raise AdaptiveSteeringIntegrityError(
                "observed terminal lies beyond the adaptive activation prefix"
            )
        node = nodes[proposal.node_digest]
        before_priority, before_override, before_deferred = effective.get(
            proposal.node_digest,
            (node.priority, False, False),
        )
        after = (before_priority, before_override, before_deferred)
        expected_disposition, expected_reasons, expected_after = _expected_transition(
            proposal,
            base_priority=node.priority,
            before=after,
            node_activated=proposal.node_digest
            in {item.node_digest for item in observed_activations},
            node_terminal=proposal.node_digest
            in {item.node_digest for item in observed_terminals},
            decision_epoch=decision.coordinator_epoch,
            decided_at_unix_ms=decision.decided_at_unix_ms,
        )
        if decision.disposition is AdaptiveSteeringDisposition.ACCEPTED:
            if decision.coordinator_epoch != proposal.coordinator_epoch:
                raise AdaptiveSteeringIntegrityError("cross-epoch steering cannot be accepted")
            if decision.decided_at_unix_ms > proposal.expires_at_unix_ms:
                raise AdaptiveSteeringIntegrityError("expired steering cannot be accepted")
            if proposal.node_digest in {
                item.node_digest for item in (*observed_activations, *observed_terminals)
            }:
                raise AdaptiveSteeringIntegrityError(
                    "activated or terminal steering cannot be accepted"
                )
            if proposal.action is AdaptiveSteeringAction.SET_PRIORITY:
                after = (
                    _bounded_integer(
                        proposal.priority,
                        "steering priority",
                        MAX_STEERING_PRIORITY,
                    ),
                    True,
                    before_deferred,
                )
            elif proposal.action is AdaptiveSteeringAction.DEFER:
                after = (before_priority, before_override, True)
            else:
                after = (node.priority, False, False)
        else:
            reason = decision.reason_codes[0]
            if decision.coordinator_epoch > proposal.coordinator_epoch and reason != (
                "coordinator_epoch_superseded"
            ):
                raise AdaptiveSteeringIntegrityError(
                    "cross-epoch steering rejection has the wrong reason"
                )
            if (
                decision.coordinator_epoch == proposal.coordinator_epoch
                and decision.decided_at_unix_ms > proposal.expires_at_unix_ms
                and reason != "request_expired_during_recovery"
            ):
                raise AdaptiveSteeringIntegrityError(
                    "expired steering rejection has the wrong reason"
                )
            if reason == "coordinator_epoch_superseded" and not (
                decision.coordinator_epoch > proposal.coordinator_epoch
            ):
                raise AdaptiveSteeringIntegrityError(
                    "superseded steering rejection did not advance epoch"
                )
            if reason == "request_expired_during_recovery" and not (
                decision.decided_at_unix_ms > proposal.expires_at_unix_ms
            ):
                raise AdaptiveSteeringIntegrityError(
                    "expired steering rejection was not expired"
                )
            if reason == "already_deferred" and not (
                proposal.action is AdaptiveSteeringAction.DEFER and before_deferred
            ):
                raise AdaptiveSteeringIntegrityError(
                    "already-deferred steering rejection is inconsistent"
                )
            if reason == "already_released" and not (
                proposal.action is AdaptiveSteeringAction.RELEASE
                and not before_deferred
                and not before_override
            ):
                raise AdaptiveSteeringIntegrityError(
                    "already-released steering rejection is inconsistent"
                )
            if reason == "priority_unchanged" and not (
                proposal.action is AdaptiveSteeringAction.SET_PRIORITY
                and before_override
                and before_priority == proposal.priority
            ):
                raise AdaptiveSteeringIntegrityError(
                    "unchanged-priority steering rejection is inconsistent"
                )
            if reason == "node_already_terminal" and proposal.node_digest not in {
                item.node_digest for item in observed_terminals
            }:
                raise AdaptiveSteeringIntegrityError(
                    "terminal-node steering rejection has no terminal"
                )
            if reason == "node_already_activated" and proposal.node_digest not in {
                item.node_digest for item in observed_activations
            }:
                raise AdaptiveSteeringIntegrityError(
                    "activated-node steering rejection has no activation"
                )
        if (
            decision.disposition != expected_disposition
            or decision.reason_codes != expected_reasons
            or after != expected_after
            or (
            decision.effective_priority,
            decision.priority_overridden,
            decision.deferred,
            )
            != expected_after
        ):
            raise AdaptiveSteeringIntegrityError("steering decision effective state changed")
        effective[proposal.node_digest] = expected_after
        latest[proposal.node_digest] = decision

    views = tuple(
        AdaptiveNodeSteeringView(
            node_digest=node_digest,
            base_priority=nodes[node_digest].priority,
            effective_priority=effective[node_digest][0],
            priority_overridden=effective[node_digest][1],
            deferred=effective[node_digest][2],
            decision_digest=latest[node_digest].decision_digest,
            revision=latest[node_digest].ordinal + 1,
        )
        for node_digest in sorted(latest)
    )
    return AdaptiveSteeringReplayState(
        adaptive_state=adaptive_state,
        proposals=ordered_proposals,
        decisions=ordered_decisions,
        pending_proposal=(
            None
            if len(ordered_proposals) == len(ordered_decisions)
            else ordered_proposals[-1]
        ),
        node_views=views,
    )


class AdaptiveSteeringJournal:
    """Coordinator-only append/replay adapter over the authority ledger.

    This raw append surface is inside the trusted single-writer boundary.  UI,
    worker, and transport inputs must go through ``AdaptiveSteeringService``,
    which authenticates them and verifies the current fence domain and term.
    """

    interface_version = "proofgraph.research.adaptive-steering-journal/1"

    def __init__(self, adaptive_journal: AdaptiveJournal) -> None:
        if type(adaptive_journal) is not AdaptiveJournal:
            raise TypeError("adaptive steering requires an exact AdaptiveJournal")
        self.adaptive_journal = adaptive_journal
        self.ledger = adaptive_journal.ledger

    def resume(
        self,
        exploration_digest: str,
        *,
        adaptive_state: AdaptiveReplayState | None = None,
    ) -> AdaptiveSteeringReplayState:
        exploration = validate_digest(exploration_digest)
        if adaptive_state is None:
            adaptive_state = self.adaptive_journal.resume(exploration)
        elif (
            type(adaptive_state) is not AdaptiveReplayState
            or adaptive_state.spec.exploration_digest != exploration
        ):
            raise AdaptiveSteeringIntegrityError(
                "steering replay received cross-wired adaptive state"
            )
        proposals = self._records_for(
            ADAPTIVE_STEERING_PROPOSAL_RECORD_KIND,
            AdaptiveNodeSteeringProposal,
            exploration,
        )
        decisions = self._records_for(
            ADAPTIVE_STEERING_DECISION_RECORD_KIND,
            AdaptiveNodeSteeringDecision,
            exploration,
        )
        return reduce_adaptive_steering(adaptive_state, proposals, decisions)

    def append_proposal(self, proposal: AdaptiveNodeSteeringProposal) -> AdaptiveNodeSteeringProposal:
        if type(proposal) is not AdaptiveNodeSteeringProposal:
            raise TypeError("expected exact AdaptiveNodeSteeringProposal")
        proposal.require_valid_digest()
        if self._is_exact(ADAPTIVE_STEERING_PROPOSAL_RECORD_KIND, proposal):
            return proposal
        state = self.resume(proposal.exploration_digest)
        if state.pending_proposal is not None:
            raise AdaptiveSteeringConflict("another steering proposal is pending")
        reduce_adaptive_steering(
            state.adaptive_state,
            (*state.proposals, proposal),
            state.decisions,
        )
        self._append(ADAPTIVE_STEERING_PROPOSAL_RECORD_KIND, proposal)
        return proposal

    def append_decision(self, decision: AdaptiveNodeSteeringDecision) -> AdaptiveNodeSteeringDecision:
        if type(decision) is not AdaptiveNodeSteeringDecision:
            raise TypeError("expected exact AdaptiveNodeSteeringDecision")
        decision.require_valid_digest()
        if self._is_exact(ADAPTIVE_STEERING_DECISION_RECORD_KIND, decision):
            return decision
        state = self.resume(decision.exploration_digest)
        if state.pending_proposal is None:
            raise AdaptiveSteeringConflict("steering decision has no pending proposal")
        if (
            decision.disposition is AdaptiveSteeringDisposition.ACCEPTED
            and decision.node_digest
            in {item.node_digest for item in state.adaptive_state.activations}
        ):
            raise AdaptiveSteeringConflict(
                "an activated adaptive node cannot accept new steering"
            )
        reduce_adaptive_steering(
            state.adaptive_state,
            state.proposals,
            (*state.decisions, decision),
        )
        self._append(ADAPTIVE_STEERING_DECISION_RECORD_KIND, decision)
        return decision

    def effective_node_view(
        self,
        exploration_digest: str,
        node_digest: str,
    ) -> AdaptiveNodeSteeringView | None:
        return self.resume(exploration_digest).view_for(node_digest)

    def _append(self, kind: str, model: StrictModel) -> None:
        identity_field = type(model).IDENTITY_FIELD
        if type(identity_field) is not str:
            raise TypeError("steering record has no identity field")
        identity = getattr(model, identity_field)
        self.ledger.append_record(
            kind,
            canonical_json_bytes(model.to_dict()),
            identity_field=identity_field,
            expected_id=identity,
        )

    def _is_exact(self, kind: str, model: StrictModel) -> bool:
        identity_field = type(model).IDENTITY_FIELD
        if type(identity_field) is not str:
            raise TypeError("steering record has no identity field")
        identity = getattr(model, identity_field)
        try:
            record = self.ledger.get_record(identity)
        except KeyError:
            return False
        if (
            record.kind != kind
            or record.identity_field != identity_field
            or record.canonical_bytes != canonical_json_bytes(model.to_dict())
        ):
            raise AdaptiveSteeringIntegrityError(
                "steering identity names another immutable record"
            )
        return True

    def _records_for(
        self,
        kind: str,
        model_type: type[AdaptiveNodeSteeringProposal] | type[AdaptiveNodeSteeringDecision],
        exploration_digest: str,
    ) -> tuple:
        result = []
        for record in self.ledger.records(kind=kind):
            model = self._parse(record, kind, model_type)
            if model.exploration_digest == exploration_digest:
                result.append(model)
        return tuple(result)

    @staticmethod
    def _parse(
        record: CanonicalRecord,
        kind: str,
        model_type: type[AdaptiveNodeSteeringProposal] | type[AdaptiveNodeSteeringDecision],
    ) -> AdaptiveNodeSteeringProposal | AdaptiveNodeSteeringDecision:
        if record.kind != kind:
            raise AdaptiveSteeringIntegrityError("steering record kind changed")
        try:
            model = model_type.from_bytes(record.canonical_bytes)
        except (TypeError, ValueError, UnicodeError) as exc:
            raise AdaptiveSteeringIntegrityError("invalid canonical steering record") from exc
        identity_field = model_type.IDENTITY_FIELD
        if (
            type(identity_field) is not str
            or record.identity_field != identity_field
            or getattr(model, identity_field) != record.content_id
            or canonical_json_bytes(model.to_dict()) != record.canonical_bytes
        ):
            raise AdaptiveSteeringIntegrityError("steering ledger identity changed")
        return model  # type: ignore[return-value]


@dataclass(frozen=True, slots=True)
class AdaptiveSteeringApplication:
    decision: AdaptiveNodeSteeringDecision
    replayed: bool

    def __post_init__(self) -> None:
        if type(self.decision) is not AdaptiveNodeSteeringDecision:
            raise TypeError("steering application decision has wrong type")
        self.decision.require_valid_digest()
        if type(self.replayed) is not bool:
            raise TypeError("steering replay marker must be boolean")


class AdaptiveSteeringService:
    """Authenticate and fence node-steering requests at the coordinator."""

    interface_version = "proofgraph.research.adaptive-steering-service/1"

    def __init__(
        self,
        *,
        coordinator_id: str,
        fence: CoordinatorFence,
        journal: AdaptiveSteeringJournal,
        operator_credentials: tuple[DistributedControlOperatorCredential, ...],
        fence_domain_digest: str | None = None,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        self.coordinator_id = _identifier(coordinator_id, "steering coordinator ID")
        if not isinstance(fence, CoordinatorTermFence):
            raise TypeError("adaptive steering requires a coordinator term fence")
        fence.require_current()
        if type(journal) is not AdaptiveSteeringJournal:
            raise TypeError("adaptive steering requires an exact steering journal")
        derived_fence_domain = fence.domain_identity_digest
        self.fence_domain_digest = (
            derived_fence_domain
            if fence_domain_digest is None
            else validate_digest(fence_domain_digest)
        )
        if self.fence_domain_digest != derived_fence_domain:
            raise AdaptiveSteeringError(
                "adaptive steering fence-domain identity differs from its local fence"
            )
        if type(operator_credentials) is not tuple or not operator_credentials:
            raise AdaptiveSteeringError("adaptive steering requires operator credentials")
        operators: dict[str, DistributedControlOperatorCredential] = {}
        bearer_digests: set[str] = set()
        for credential in operator_credentials:
            if type(credential) is not DistributedControlOperatorCredential:
                raise TypeError("adaptive steering operator credential has wrong type")
            principal = credential.principal.principal_id
            if principal in operators:
                raise AdaptiveSteeringError("adaptive steering operator is duplicated")
            if credential._bearer_digest in bearer_digests:
                raise AdaptiveSteeringError(
                    "adaptive steering bearer credentials must be unique"
                )
            bearer_digests.add(credential._bearer_digest)
            operators[principal] = credential
        if not callable(clock_ns):
            raise TypeError("adaptive steering clock must be callable")
        self.fence = fence
        self.journal = journal
        self._operators = operators
        self._clock_ns = clock_ns

    def _now_ms(self) -> int:
        value = self._clock_ns()
        if type(value) is not int or not 0 <= value // 1_000_000 <= _MAX_INTEGER:
            raise AdaptiveSteeringError("adaptive steering clock returned an invalid value")
        return value // 1_000_000

    def _authenticate(self, principal_id: str, bearer_token: str) -> None:
        principal = _identifier(principal_id, "steering operator principal")
        credential = self._operators.get(principal)
        if (
            credential is None
            or CONTROL_SCOPE_NODES_STEER not in credential.principal.scopes
            or not credential.matches(bearer_token)
        ):
            raise AdaptiveSteeringUnauthorized("adaptive steering authentication failed")

    def _require_history_current(
        self,
        state: AdaptiveSteeringReplayState,
        *,
        epoch: int,
    ) -> None:
        """Reject history from another domain or a future coordinator term."""

        records = (*state.proposals, *state.decisions)
        if any(
            item.coordinator_id != self.coordinator_id
            or item.coordinator_fence_domain_digest != self.fence_domain_digest
            or item.coordinator_epoch > epoch
            for item in records
        ):
            raise AdaptiveSteeringIntegrityError(
                "steering history is not owned by the current fence domain and term"
            )

    def apply(
        self,
        proposal: AdaptiveNodeSteeringProposal,
        *,
        bearer_token: str,
    ) -> AdaptiveSteeringApplication:
        """Apply an already canonical request, preserving exact replay."""

        if type(proposal) is not AdaptiveNodeSteeringProposal:
            raise TypeError("adaptive steering request has wrong type")
        proposal.require_valid_digest()
        self._authenticate(proposal.operator_principal_id, bearer_token)
        with self.fence.guard() as epoch:
            return self._apply_locked(proposal, epoch=epoch.epoch)

    def submit(
        self,
        *,
        exploration_digest: str,
        node_digest: str,
        operator_principal_id: str,
        bearer_token: str,
        idempotency_key: str,
        expected_revision: int,
        issued_at_unix_ms: int,
        expires_at_unix_ms: int,
        action: AdaptiveSteeringAction,
        priority: int | None,
        rationale: str,
    ) -> AdaptiveSteeringApplication:
        """Construct and apply one request under the same coordinator fence."""

        # Validate every primitive before looking up an idempotent request.
        # Python's bool/int equality must not let malformed values such as
        # ``False`` replay a canonical revision-zero request.
        _identifier(operator_principal_id, "steering operator principal")
        _idempotency_key(idempotency_key)
        _bounded_integer(expected_revision, "steering expected revision", _MAX_INTEGER)
        _bounded_integer(issued_at_unix_ms, "steering issue time", _MAX_INTEGER)
        _bounded_integer(expires_at_unix_ms, "steering expiry time", _MAX_INTEGER)
        if not (
            issued_at_unix_ms < expires_at_unix_ms
            <= issued_at_unix_ms + MAX_STEERING_REQUEST_TTL_MS
        ):
            raise SchemaValidationError("steering request lifetime is invalid")
        if type(action) is not AdaptiveSteeringAction:
            raise SchemaValidationError("adaptive steering action has wrong type")
        if action is AdaptiveSteeringAction.SET_PRIORITY:
            _bounded_integer(priority, "steering priority", MAX_STEERING_PRIORITY)
        elif priority is not None:
            raise SchemaValidationError("only set_priority may carry a priority")
        _text(rationale, "steering rationale", MAX_STEERING_RATIONALE_BYTES)
        self._authenticate(operator_principal_id, bearer_token)
        exploration = validate_digest(exploration_digest)
        node = validate_digest(node_digest)
        with self.fence.guard() as epoch:
            state = self.journal.resume(exploration)
            self._require_history_current(state, epoch=epoch.epoch)
            existing = next(
                (
                    item
                    for item in state.proposals
                    if item.operator_principal_id == operator_principal_id
                    and item.idempotency_key == idempotency_key
                ),
                None,
            )
            if existing is not None:
                if (
                    existing.node_digest != node
                    or existing.expected_revision != expected_revision
                    or existing.issued_at_unix_ms != issued_at_unix_ms
                    or existing.expires_at_unix_ms != expires_at_unix_ms
                    or existing.action is not action
                    or existing.priority != priority
                    or existing.rationale != rationale
                ):
                    raise AdaptiveSteeringConflict(
                        "adaptive steering idempotency key changed meaning"
                    )
                return self._apply_locked(existing, epoch=epoch.epoch)
            if state.pending_proposal is not None:
                raise AdaptiveSteeringConflict("another steering proposal is pending")
            if expected_revision != state.revision:
                raise AdaptiveSteeringConflict("adaptive steering revision changed")
            proposal = AdaptiveNodeSteeringProposal(
                coordinator_id=self.coordinator_id,
                coordinator_epoch=epoch.epoch,
                coordinator_fence_domain_digest=self.fence_domain_digest,
                exploration_digest=exploration,
                node_digest=node,
                ordinal=state.revision,
                previous_proposal_digest=(
                    None if not state.proposals else state.proposals[-1].proposal_digest
                ),
                operator_principal_id=operator_principal_id,
                idempotency_key=idempotency_key,
                expected_revision=expected_revision,
                issued_at_unix_ms=issued_at_unix_ms,
                expires_at_unix_ms=expires_at_unix_ms,
                action=action,
                priority=priority,
                rationale=rationale,
            ).with_digest()
            return self._apply_locked(proposal, epoch=epoch.epoch)

    def _apply_locked(
        self,
        proposal: AdaptiveNodeSteeringProposal,
        *,
        epoch: int,
    ) -> AdaptiveSteeringApplication:
        state = self.journal.resume(proposal.exploration_digest)
        self._require_history_current(state, epoch=epoch)
        existing = next(
            (
                item
                for item in state.proposals
                if item.operator_principal_id == proposal.operator_principal_id
                and item.idempotency_key == proposal.idempotency_key
            ),
            None,
        )
        if existing is not None:
            if existing != proposal:
                raise AdaptiveSteeringConflict(
                    "adaptive steering idempotency key changed canonical request"
                )
            if existing.ordinal < len(state.decisions):
                return AdaptiveSteeringApplication(
                    state.decisions[existing.ordinal],
                    True,
                )
            decision = self._decision(state, proposal, epoch=epoch, now=self._now_ms())
            return AdaptiveSteeringApplication(
                self.journal.append_decision(decision),
                True,
            )

        now = self._now_ms()
        if (
            proposal.coordinator_id != self.coordinator_id
            or proposal.coordinator_epoch != epoch
            or proposal.coordinator_fence_domain_digest
            != self.fence_domain_digest
        ):
            raise AdaptiveSteeringReplayRejected("steering request belongs to another coordinator term")
        if proposal.issued_at_unix_ms > now or proposal.expires_at_unix_ms < now:
            raise AdaptiveSteeringReplayRejected("steering request is outside its validity window")
        if proposal.expected_revision != state.revision:
            raise AdaptiveSteeringConflict("adaptive steering revision changed")
        if state.pending_proposal is not None:
            raise AdaptiveSteeringConflict("another steering proposal is pending")
        self.journal.append_proposal(proposal)
        pending_state = self.journal.resume(proposal.exploration_digest)
        decision = self._decision(
            pending_state,
            proposal,
            epoch=epoch,
            now=self._now_ms(),
        )
        return AdaptiveSteeringApplication(
            self.journal.append_decision(decision),
            False,
        )

    def recover_pending(
        self,
        exploration_digest: str,
    ) -> AdaptiveNodeSteeringDecision | None:
        """Resolve the sole crash-retained proposal before admission reopens."""

        exploration = validate_digest(exploration_digest)
        with self.fence.guard() as epoch:
            state = self.journal.resume(exploration)
            self._require_history_current(state, epoch=epoch.epoch)
            proposal = state.pending_proposal
            if proposal is None:
                return None
            if proposal.coordinator_id != self.coordinator_id:
                raise AdaptiveSteeringIntegrityError(
                    "pending steering proposal belongs to another coordinator"
                )
            if proposal.coordinator_fence_domain_digest != self.fence_domain_digest:
                raise AdaptiveSteeringIntegrityError(
                    "pending steering proposal belongs to another fence domain"
                )
            decision = self._decision(
                state,
                proposal,
                epoch=epoch.epoch,
                now=self._now_ms(),
            )
            return self.journal.append_decision(decision)

    def _decision(
        self,
        state: AdaptiveSteeringReplayState,
        proposal: AdaptiveNodeSteeringProposal,
        *,
        epoch: int,
        now: int,
    ) -> AdaptiveNodeSteeringDecision:
        node = next(
            item
            for item in state.adaptive_state.materialized_nodes
            if item.node_digest == proposal.node_digest
        )
        current = state.view_for(node.node_digest)
        effective_priority = node.priority if current is None else current.effective_priority
        priority_overridden = False if current is None else current.priority_overridden
        deferred = False if current is None else current.deferred

        disposition, reason_codes, after = _expected_transition(
            proposal,
            base_priority=node.priority,
            before=(effective_priority, priority_overridden, deferred),
            node_activated=node.node_digest
            in {item.node_digest for item in state.adaptive_state.activations},
            node_terminal=node.node_digest
            in {item.node_digest for item in state.adaptive_state.node_terminals},
            decision_epoch=epoch,
            decided_at_unix_ms=now,
        )
        effective_priority, priority_overridden, deferred = after
        return AdaptiveNodeSteeringDecision(
            coordinator_id=self.coordinator_id,
            coordinator_epoch=epoch,
            coordinator_fence_domain_digest=self.fence_domain_digest,
            exploration_digest=proposal.exploration_digest,
            node_digest=proposal.node_digest,
            ordinal=proposal.ordinal,
            previous_decision_digest=(
                None if not state.decisions else state.decisions[-1].decision_digest
            ),
            proposal_digest=proposal.proposal_digest,
            disposition=disposition,
            reason_codes=reason_codes,
            effective_priority=effective_priority,
            priority_overridden=priority_overridden,
            deferred=deferred,
            coordinator_policy_digest=state.adaptive_state.spec.coordinator_policy_digest,
            observed_activation_count=len(state.adaptive_state.activations),
            observed_terminal_count=len(state.adaptive_state.node_terminals),
            decided_at_unix_ms=now,
        ).with_digest()

    def snapshot(
        self,
        exploration_digest: str,
        *,
        audit_limit: int = 100,
    ) -> AdaptiveNodeSteeringSnapshot:
        if type(audit_limit) is not int or not 0 <= audit_limit <= MAX_STEERING_AUDIT_LIMIT:
            raise AdaptiveSteeringError("steering audit limit is outside its bound")
        with self.fence.guard() as epoch:
            state = self.journal.resume(validate_digest(exploration_digest))
            self._require_history_current(state, epoch=epoch.epoch)
            selected_decisions = (
                tuple(reversed(state.decisions[-audit_limit:])) if audit_limit else ()
            )
            proposals_by_digest = {item.proposal_digest: item for item in state.proposals}
            selected_proposals = tuple(
                proposals_by_digest[item.proposal_digest] for item in selected_decisions
            )
            return AdaptiveNodeSteeringSnapshot(
                coordinator_id=self.coordinator_id,
                coordinator_epoch=epoch.epoch,
                exploration_digest=state.adaptive_state.spec.exploration_digest,
                revision=state.revision,
                observed_at_unix_ms=self._now_ms(),
                proposal_count=len(state.proposals),
                pending_proposal_digest=(
                    None
                    if state.pending_proposal is None
                    else state.pending_proposal.proposal_digest
                ),
                nodes=state.node_views,
                recent_proposals=selected_proposals,
                recent_decisions=selected_decisions,
            )

    def snapshot_authenticated(
        self,
        exploration_digest: str,
        *,
        operator_principal_id: str,
        bearer_token: str,
        audit_limit: int = 100,
    ) -> AdaptiveNodeSteeringSnapshot:
        """Return the operator view only after least-privilege authentication."""

        self._authenticate(operator_principal_id, bearer_token)
        return self.snapshot(exploration_digest, audit_limit=audit_limit)


resolve_strict_model_annotations(
    AdaptiveNodeSteeringProposal,
    AdaptiveNodeSteeringDecision,
    AdaptiveNodeSteeringView,
    AdaptiveNodeSteeringSnapshot,
)


__all__ = [
    "ADAPTIVE_STEERING_DECISION_PROFILE",
    "ADAPTIVE_STEERING_DECISION_RECORD_KIND",
    "ADAPTIVE_STEERING_PROPOSAL_PROFILE",
    "ADAPTIVE_STEERING_PROPOSAL_RECORD_KIND",
    "AdaptiveNodeSteeringDecision",
    "AdaptiveNodeSteeringProposal",
    "AdaptiveNodeSteeringSnapshot",
    "AdaptiveNodeSteeringView",
    "AdaptiveSteeringAction",
    "AdaptiveSteeringApplication",
    "AdaptiveSteeringConflict",
    "AdaptiveSteeringDisposition",
    "AdaptiveSteeringError",
    "AdaptiveSteeringIntegrityError",
    "AdaptiveSteeringJournal",
    "AdaptiveSteeringReplayRejected",
    "AdaptiveSteeringReplayState",
    "AdaptiveSteeringService",
    "AdaptiveSteeringUnauthorized",
    "reduce_adaptive_steering",
]
