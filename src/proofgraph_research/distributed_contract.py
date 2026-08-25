"""Local-only rehearsal of a future distributed research-node exchange.

This module does not implement distributed execution.  It provides the smallest
contract needed to exercise the boundary without weakening the current
single-writer journal:

* the coordinator turns one durable open decision into a canonical work order;
* consumers resolve exact input bytes from the ordinary CAS namespace;
* one in-memory, process-local exchange arbitrates concurrent claims; and
* a canonical completion binds the returned attempt to the selected decision.

The exchange has deliberately permanent claims.  It has no network transport,
leases, expiry, retry, heartbeat, authentication, durable queue, or failover.
Those mechanisms need a separate protocol before this can cross VM boundaries.
Workers never receive a ``ResearchJournal`` and this module never appends a
journal record, preserving the journal's documented single-writer contract.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import threading
from typing import ClassVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import MAX_CONTEXT_DIGESTS, NO_AUTHORITY
from proofgraph.storage import ContentAddressedStore

from ._schema_cache import resolve_strict_model_annotations
from .journal import ResearchJournal, ResearchStepDecision
from .models import CheckedResearchAttempt, ProposedResearchAction
from .protocols import (
    ResearchDomainAdapter,
    declared_coordinator_derivation_identity_digest,
)


RESEARCH_WORK_ORDER_PROFILE = "proofgraph.research.work-order/2"
RESEARCH_WORK_COMPLETION_PROFILE = "proofgraph.research.work-completion/2"
MAX_WORK_INPUTS = MAX_CONTEXT_DIGESTS + 1

_CONSUMER_ID = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")


class ResearchWorkExchangeError(ValueError):
    """A work order, claim, or completion violates the exchange contract."""


class ResearchWorkExchangeConflict(ResearchWorkExchangeError):
    """An immutable work identity was reused for conflicting material."""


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


def _consumer(value: object) -> str:
    if type(value) is not str or _CONSUMER_ID.fullmatch(value) is None:
        raise ResearchWorkExchangeError("consumer_id is not a bounded exchange label")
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
        raise SchemaValidationError("research exchange authority/profile constants changed")
    if type(closure_created) is not bool or closure_created:
        raise SchemaValidationError("research exchange records cannot create closure")
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        raise SchemaValidationError(
            "research exchange records cannot create authoritative status"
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


def _resolve_ordinary_inputs(
    store: ContentAddressedStore,
    digests: tuple[str, ...],
) -> tuple[tuple[str, bytes], ...]:
    resolved: list[tuple[str, bytes]] = []
    for digest_value in digests:
        try:
            payload = store.get(digest_value)
        except (KeyError, OSError, ValueError) as exc:
            raise ResearchWorkExchangeError(
                f"missing or invalid ordinary work input {digest_value}"
            ) from exc
        if sha256_digest(payload) != digest_value:
            raise ResearchWorkExchangeError(
                "ordinary CAS returned bytes with another digest"
            )
        resolved.append((digest_value, payload))
    return tuple(resolved)


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchWorkOrder(StrictModel):
    """Canonical, authority-inert reference manifest for one open decision."""

    IDENTITY_FIELD: ClassVar[str] = "work_digest"

    schema_version: int = SCHEMA_VERSION
    work_digest: str = ""
    campaign_digest: str
    decision_digest: str
    ordinal: int
    frontier_digest: str
    coordinator_derivation_identity_digest: str
    action_digest: str
    node_envelope_digest: str
    worker_identity_digest: str
    checker_identity_digest: str
    input_blob_digests: tuple[str, ...]
    profile: str = RESEARCH_WORK_ORDER_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "work_digest",
            "campaign_digest",
            "decision_digest",
            "frontier_digest",
            "coordinator_derivation_identity_digest",
            "action_digest",
            "node_envelope_digest",
            "worker_identity_digest",
            "checker_identity_digest",
        ):
            _digest(
                getattr(self, name),
                f"ResearchWorkOrder.{name}",
                draft=name == "work_digest",
            )
        if type(self.ordinal) is not int or not 0 <= self.ordinal <= 100_000:
            raise SchemaValidationError("ResearchWorkOrder.ordinal is outside its bound")
        if (
            type(self.input_blob_digests) is not tuple
            or not self.input_blob_digests
            or len(self.input_blob_digests) > MAX_WORK_INPUTS
        ):
            raise SchemaValidationError(
                "ResearchWorkOrder.input_blob_digests is not a nonempty bounded tuple"
            )
        for index, value in enumerate(self.input_blob_digests):
            _digest(value, f"ResearchWorkOrder.input_blob_digests[{index}]")
        if self.input_blob_digests != tuple(sorted(set(self.input_blob_digests))):
            raise SchemaValidationError(
                "ResearchWorkOrder.input_blob_digests must be sorted and unique"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=RESEARCH_WORK_ORDER_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        decision: ResearchStepDecision,
        action: ProposedResearchAction,
    ) -> "ResearchWorkOrder":
        """Bind public journal/action facts into one transport-neutral identity."""

        if type(decision) is not ResearchStepDecision:
            raise ResearchWorkExchangeError("decision has wrong type")
        if type(action) is not ProposedResearchAction:
            raise ResearchWorkExchangeError("action has wrong type")
        decision.require_valid_digest()
        action.__post_init__()
        if decision.coordinator_derivation_identity_digest is None:
            raise ResearchWorkExchangeError(
                "legacy open decisions cannot become distributed work"
            )
        binding = action.binding
        envelope = action.envelope
        required_inputs = tuple(
            sorted({envelope.target_digest, *envelope.context_digests})
        )
        if (
            decision.selected_action_digest != binding.action_digest
            or decision.selected_envelope_digest != envelope.payload_digest
            or decision.frontier_digest != envelope.frontier_digest
            or decision.input_blob_digests != required_inputs
        ):
            raise ResearchWorkExchangeError(
                "open decision, selected action, envelope, and inputs are not cross-bound"
            )
        return cls(
            campaign_digest=decision.campaign_digest,
            decision_digest=decision.decision_digest,
            ordinal=decision.ordinal,
            frontier_digest=decision.frontier_digest,
            coordinator_derivation_identity_digest=(
                decision.coordinator_derivation_identity_digest
            ),
            action_digest=binding.action_digest,
            node_envelope_digest=envelope.payload_digest,
            worker_identity_digest=binding.worker_identity_digest,
            checker_identity_digest=binding.checker_identity_digest,
            input_blob_digests=decision.input_blob_digests,
        ).with_digest()

    def require_for_action(self, action: ProposedResearchAction) -> None:
        """Reject an action substituted after the coordinator created the order."""

        if type(action) is not ProposedResearchAction:
            raise ResearchWorkExchangeError("work action has wrong type")
        self.require_valid_digest()
        action.__post_init__()
        binding = action.binding
        envelope = action.envelope
        actual = (
            binding.action_digest,
            envelope.payload_digest,
            envelope.frontier_digest,
            binding.worker_identity_digest,
            binding.checker_identity_digest,
            tuple(sorted({envelope.target_digest, *envelope.context_digests})),
        )
        expected = (
            self.action_digest,
            self.node_envelope_digest,
            self.frontier_digest,
            self.worker_identity_digest,
            self.checker_identity_digest,
            self.input_blob_digests,
        )
        if actual != expected:
            raise ResearchWorkExchangeError("work order is bound to another action")

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchWorkOrder":
        decoded = _decode_canonical(payload, "ResearchWorkOrder")
        result = cls.from_dict(decoded)  # type: ignore[arg-type]
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchWorkCompletion(StrictModel):
    """Canonical component references for one returned checked attempt."""

    IDENTITY_FIELD: ClassVar[str] = "completion_digest"

    schema_version: int = SCHEMA_VERSION
    completion_digest: str = ""
    work_digest: str
    campaign_digest: str
    decision_digest: str
    coordinator_derivation_identity_digest: str
    action_digest: str
    node_envelope_digest: str
    submission_digest: str | None = None
    telemetry_digest: str
    check_result_digest: str | None = None
    profile: str = RESEARCH_WORK_COMPLETION_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "completion_digest",
            "work_digest",
            "campaign_digest",
            "decision_digest",
            "coordinator_derivation_identity_digest",
            "action_digest",
            "node_envelope_digest",
            "telemetry_digest",
        ):
            _digest(
                getattr(self, name),
                f"ResearchWorkCompletion.{name}",
                draft=name == "completion_digest",
            )
        _optional_digest(
            self.submission_digest, "ResearchWorkCompletion.submission_digest"
        )
        _optional_digest(
            self.check_result_digest, "ResearchWorkCompletion.check_result_digest"
        )
        if self.check_result_digest is not None and self.submission_digest is None:
            raise SchemaValidationError(
                "ResearchWorkCompletion check result requires a submission"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=RESEARCH_WORK_COMPLETION_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    @classmethod
    def bind(
        cls,
        work: ResearchWorkOrder,
        attempt: CheckedResearchAttempt,
    ) -> "ResearchWorkCompletion":
        if type(work) is not ResearchWorkOrder:
            raise ResearchWorkExchangeError("completion work has wrong type")
        if type(attempt) is not CheckedResearchAttempt:
            raise ResearchWorkExchangeError("completion attempt has wrong type")
        work.require_for_action(attempt.action)
        attempt.__post_init__()
        if attempt.action.new_input_blobs:
            raise ResearchWorkExchangeError(
                "completion attempt cannot carry coordinator construction blobs"
            )
        return cls(
            work_digest=work.work_digest,
            campaign_digest=work.campaign_digest,
            decision_digest=work.decision_digest,
            coordinator_derivation_identity_digest=(
                work.coordinator_derivation_identity_digest
            ),
            action_digest=work.action_digest,
            node_envelope_digest=work.node_envelope_digest,
            submission_digest=(
                None
                if attempt.submission is None
                else attempt.submission.payload_digest
            ),
            telemetry_digest=attempt.telemetry.payload_digest,
            check_result_digest=(
                None
                if attempt.check_result is None
                else attempt.check_result.check_digest
            ),
        ).with_digest()

    def require_for(
        self,
        work: ResearchWorkOrder,
        attempt: CheckedResearchAttempt,
    ) -> None:
        self.require_valid_digest()
        expected = type(self).bind(work, attempt)
        if self != expected:
            raise ResearchWorkExchangeError(
                "completion differs from its work order or checked attempt"
            )

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchWorkCompletion":
        decoded = _decode_canonical(payload, "ResearchWorkCompletion")
        result = cls.from_dict(decoded)  # type: ignore[arg-type]
        assert type(result) is cls
        return result


@dataclass(frozen=True, slots=True)
class LocalResearchWorkClaim:
    """Ephemeral claim returned by the process-local rehearsal exchange."""

    consumer_id: str
    work: ResearchWorkOrder
    action: ProposedResearchAction
    input_blobs: tuple[tuple[str, bytes], ...]

    def __post_init__(self) -> None:
        _consumer(self.consumer_id)
        if type(self.work) is not ResearchWorkOrder:
            raise ResearchWorkExchangeError("claim work has wrong type")
        if type(self.action) is not ProposedResearchAction:
            raise ResearchWorkExchangeError("claim action has wrong type")
        self.work.require_for_action(self.action)
        if type(self.input_blobs) is not tuple:
            raise ResearchWorkExchangeError("claim inputs must be an exact tuple")
        digests: list[str] = []
        for item in self.input_blobs:
            if type(item) is not tuple or len(item) != 2:
                raise ResearchWorkExchangeError(
                    "claim input must be an exact digest/bytes pair"
                )
            digest_value, payload = item
            _digest(digest_value, "claim input digest")
            if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                raise ResearchWorkExchangeError("claim input bytes differ from digest")
            digests.append(digest_value)
        if tuple(digests) != self.work.input_blob_digests:
            raise ResearchWorkExchangeError("claim inputs differ from work order")

    def resolved_inputs(self) -> dict[str, bytes]:
        """Return a fresh exact dictionary accepted by attempt executors."""

        return dict(self.input_blobs)


@dataclass(frozen=True, slots=True)
class LocalResearchWorkResult:
    """In-memory pairing retained for coordinator-side validation/import."""

    completion: ResearchWorkCompletion
    attempt: CheckedResearchAttempt

    def __post_init__(self) -> None:
        if type(self.completion) is not ResearchWorkCompletion:
            raise ResearchWorkExchangeError("result completion has wrong type")
        if type(self.attempt) is not CheckedResearchAttempt:
            raise ResearchWorkExchangeError("result attempt has wrong type")


class LocalResearchWorkExchange:
    """Thread-safe, nonblocking, process-local exchange contract rehearsal.

    Publication is coordinator-owned.  ``claim`` permanently moves one matching
    order out of the pending set, and ``complete`` accepts one exact result.
    There is intentionally no requeue operation: recovery semantics would be a
    lease/retry protocol and are outside this local contract.
    """

    interface_version: ClassVar[str] = "proofgraph.research.local-work-exchange/1"

    def __init__(self, store: ContentAddressedStore) -> None:
        if not isinstance(store, ContentAddressedStore):
            raise TypeError("local research exchange requires a ContentAddressedStore")
        self.store = store
        self._lock = threading.Lock()
        self._work: dict[str, tuple[ResearchWorkOrder, ProposedResearchAction]] = {}
        self._pending: set[str] = set()
        self._claims: dict[str, LocalResearchWorkClaim] = {}
        self._results: dict[str, LocalResearchWorkResult] = {}

    def publish(
        self,
        work: ResearchWorkOrder,
        action: ProposedResearchAction,
    ) -> ResearchWorkOrder:
        """Publish references only after all exact ordinary input bytes exist."""

        if type(work) is not ResearchWorkOrder:
            raise ResearchWorkExchangeError("published work has wrong type")
        if type(action) is not ProposedResearchAction:
            raise ResearchWorkExchangeError("published action has wrong type")
        work.require_for_action(action)
        # New proposal bytes are coordinator-side construction material.  The
        # exchange carries only the persisted action and resolves bytes from CAS.
        persisted_action = ProposedResearchAction(action.binding, action.envelope)
        _resolve_ordinary_inputs(self.store, work.input_blob_digests)
        pair = (work, persisted_action)
        with self._lock:
            existing = self._work.get(work.work_digest)
            if existing is not None:
                if existing != pair:
                    raise ResearchWorkExchangeConflict(
                        "work digest already names conflicting material"
                    )
                return existing[0]
            self._work[work.work_digest] = pair
            self._pending.add(work.work_digest)
        return work

    def claim(
        self,
        consumer_id: str,
        worker_identity_digest: str,
    ) -> LocalResearchWorkClaim | None:
        """Atomically claim the smallest pending order for one worker identity."""

        canonical_consumer = _consumer(consumer_id)
        canonical_worker = _digest(worker_identity_digest, "worker_identity_digest")
        with self._lock:
            matching = tuple(
                sorted(
                    digest_value
                    for digest_value in self._pending
                    if self._work[digest_value][0].worker_identity_digest
                    == canonical_worker
                )
            )
            if not matching:
                return None
            work_digest = matching[0]
            work, action = self._work[work_digest]
            input_blobs = _resolve_ordinary_inputs(
                self.store, work.input_blob_digests
            )
            claim = LocalResearchWorkClaim(
                canonical_consumer,
                work,
                action,
                input_blobs,
            )
            self._pending.remove(work_digest)
            self._claims[work_digest] = claim
            return claim

    def complete(
        self,
        claim: LocalResearchWorkClaim,
        attempt: CheckedResearchAttempt,
    ) -> ResearchWorkCompletion:
        """Accept one cross-bound result; exact duplicate completion is idempotent."""

        if type(claim) is not LocalResearchWorkClaim:
            raise ResearchWorkExchangeError("completion claim has wrong type")
        if type(attempt) is not CheckedResearchAttempt:
            raise ResearchWorkExchangeError("completion attempt has wrong type")
        claim.__post_init__()
        if attempt.action != claim.action:
            raise ResearchWorkExchangeError(
                "completion attempt differs from its exact claimed action"
            )
        completion = ResearchWorkCompletion.bind(claim.work, attempt)
        result = LocalResearchWorkResult(completion, attempt)
        with self._lock:
            persisted_claim = self._claims.get(claim.work.work_digest)
            if persisted_claim is None or persisted_claim != claim:
                raise ResearchWorkExchangeError(
                    "completion does not belong to the locally claimed work"
                )
            existing = self._results.get(claim.work.work_digest)
            if existing is not None:
                if existing == result:
                    return existing.completion
                raise ResearchWorkExchangeConflict(
                    "claimed work already has a different completion"
                )
            self._results[claim.work.work_digest] = result
        return completion

    def result(self, work_digest: str) -> LocalResearchWorkResult | None:
        canonical = _digest(work_digest, "work_digest")
        with self._lock:
            return self._results.get(canonical)

    @property
    def pending_digests(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._pending))

    @property
    def claimed_digests(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._claims))

    @property
    def completed_digests(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._results))


def work_order_for_open_decision(
    journal: ResearchJournal,
    campaign_digest: str,
    *,
    adapter: ResearchDomainAdapter,
) -> tuple[ResearchWorkOrder, ProposedResearchAction]:
    """Materialize one open journal decision without granting journal access.

    The returned action intentionally omits ``new_input_blobs``.  Consumers must
    resolve every byte named by the order from the ordinary CAS namespace.
    """

    if type(journal) is not ResearchJournal:
        raise ResearchWorkExchangeError("work coordinator requires an exact journal")
    canonical_campaign = _digest(campaign_digest, "campaign_digest")
    state = journal.resume(canonical_campaign)
    if not isinstance(adapter, ResearchDomainAdapter):
        raise ResearchWorkExchangeError(
            "work publication requires a research domain adapter"
        )
    if (
        adapter.interface_version != "research.domain-adapter/1"
        or adapter.adapter_id != state.spec.adapter_id
    ):
        raise ResearchWorkExchangeError(
            "work publication adapter differs from the campaign"
        )
    try:
        canonical_derivation_identity = (
            declared_coordinator_derivation_identity_digest(adapter)
        )
    except (TypeError, ValueError) as exc:
        raise ResearchWorkExchangeError(
            "distributed work requires an explicitly declared coordinator "
            "derivation identity"
        ) from exc
    if state.campaign_terminal is not None:
        raise ResearchWorkExchangeError("terminal campaign has no publishable work")
    if state.open_decision is None:
        raise ResearchWorkExchangeError("campaign has no open decision")
    decision = state.open_decision
    if (
        decision.coordinator_derivation_identity_digest
        != canonical_derivation_identity
    ):
        raise ResearchWorkExchangeError(
            "open decision coordinator derivation identity differs"
        )
    action = journal.load_proposed_action(decision.selected_action_digest)
    work = ResearchWorkOrder.bind(decision, action)
    _resolve_ordinary_inputs(journal.store, work.input_blob_digests)
    return work, ProposedResearchAction(action.binding, action.envelope)


resolve_strict_model_annotations(
    ResearchWorkOrder,
    ResearchWorkCompletion,
)


__all__ = [
    "LocalResearchWorkClaim",
    "LocalResearchWorkExchange",
    "LocalResearchWorkResult",
    "ResearchWorkCompletion",
    "ResearchWorkExchangeConflict",
    "ResearchWorkExchangeError",
    "ResearchWorkOrder",
    "work_order_for_open_decision",
]
