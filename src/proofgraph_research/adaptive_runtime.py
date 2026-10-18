"""Coordinator-owned scheduling primitives for an adaptive exploration DAG.

The immutable records live in :mod:`proofgraph_research.adaptive`.  This module
supplies the small amount of operational policy needed to create decisions,
activate ready child campaigns, reconstruct runnable slots after a restart,
and bind an exact child-campaign result back to an adaptive node terminal.

None of these operations interpret a mathematical claim or grant authority.
Workers can propose node objectives, but only this coordinator path reserves
budgets, chooses an execution route, and makes a node runnable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping, Protocol, runtime_checkable

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)

from .adaptive import (
    ADAPTIVE_RETRY_PROPOSAL_PROFILE, ADAPTIVE_SUCCESSOR_PROPOSAL_PROFILE, adaptive_retry_check_digest,
    AdaptiveExpansionDecision,
    AdaptiveExpansionDisposition,
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveJournal,
    AdaptiveNodeActivation,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
    AdaptiveNodeTerminal,
    AdaptiveNodeTerminalDisposition,
    AdaptivePrerequisiteTerminal,
    AdaptiveReplayState,
    AdaptiveSuccessorProposal,
    _budget_violations,
)
from .adaptive_steering import AdaptiveNodeSteeringView, AdaptiveSteeringJournal
from .campaign import ResearchCampaignResult
from .distributed_campaign_fleet import DistributedCampaignSlot
from .journal import ResearchJournal
from .discovery_memory import CONVERGENCE_PROFILE, task_signals


ADAPTIVE_COORDINATOR_POLICY_PROFILE = (
    "proofgraph.research.adaptive.coordinator-policy/1"
)
ADAPTIVE_SEMANTIC_KEY_PROFILE = "proofgraph.research.adaptive.semantic-key/1"
ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE = (
    "proofgraph.research.adaptive.allocation.causal-handoff-reserve/1"
)
ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE = (
    "proofgraph.research.adaptive.scheduling.causal-lane/1"
)


class AdaptiveRuntimeError(ValueError):
    """An adaptive coordinator operation is ambiguous or cross-wired."""


def _admission_is_open(admission_open: Callable[[], bool] | None) -> bool:
    if admission_open is None:
        return True
    if not callable(admission_open):
        raise AdaptiveRuntimeError("adaptive admission predicate is not callable")
    result = admission_open()
    if type(result) is not bool:
        raise AdaptiveRuntimeError("adaptive admission predicate returned non-bool")
    return result


def adaptive_semantic_dedup_key(
    *,
    kind: AdaptiveNodeKind,
    objective: str,
    expected_output: str,
    prerequisite_node_digests: tuple[str, ...],
    checker_capability: str,
    checker_identity_digest: str | None,
    coordinator_policy_digest: str,
) -> str:
    """Return the conservative exact-v1 semantic task identity.

    v1 intentionally does not use embeddings or fuzzy text normalization.  A
    false-positive duplicate would discard real mathematical work, so only an
    exact objective, output contract, prerequisite set, checker route, and
    coordinator policy are coalesced.
    """

    if type(kind) is not AdaptiveNodeKind:
        raise AdaptiveRuntimeError("adaptive semantic key kind has wrong type")
    for value, label in (
        (objective, "objective"),
        (expected_output, "expected output"),
        (checker_capability, "checker capability"),
    ):
        if type(value) is not str or not value or value.strip() != value:
            raise AdaptiveRuntimeError(f"adaptive semantic key {label} is invalid")
    try:
        policy = validate_digest(coordinator_policy_digest)
        checker = (
            None
            if checker_identity_digest is None
            else validate_digest(checker_identity_digest)
        )
        prerequisites = tuple(
            validate_digest(item) for item in prerequisite_node_digests
        )
    except (TypeError, ValueError) as exc:
        raise AdaptiveRuntimeError("adaptive semantic key digest is invalid") from exc
    if prerequisites != tuple(sorted(set(prerequisites))):
        raise AdaptiveRuntimeError(
            "adaptive semantic key prerequisites must be sorted and unique"
        )
    return sha256_digest(
        canonical_json_bytes(
            {
                "checker_capability": checker_capability,
                "checker_identity_digest": checker,
                "coordinator_policy_digest": policy,
                "expected_output": expected_output,
                "kind": kind.value,
                "objective": objective,
                "prerequisite_node_digests": list(prerequisites),
                "profile": ADAPTIVE_SEMANTIC_KEY_PROFILE,
                "schema_version": SCHEMA_VERSION,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveExpansionPolicy:
    """Pinned deterministic materialize/deduplicate/budget policy."""

    allowed_node_kinds: tuple[AdaptiveNodeKind, ...] = tuple(
        sorted(
            (item for item in AdaptiveNodeKind if item is not AdaptiveNodeKind.ROOT),
            key=lambda item: item.value,
        )
    )
    require_checker_identity: bool = False
    outcome_projection_identity_digest: str | None = None
    allocation_profile: str | None = None
    scheduling_profile: str | None = None
    allow_operational_retry: bool = False
    allow_same_profile_retry: bool = False
    profile: str = ADAPTIVE_COORDINATOR_POLICY_PROFILE

    def __post_init__(self) -> None:
        if (
            type(self.allowed_node_kinds) is not tuple
            or not self.allowed_node_kinds
            or any(type(item) is not AdaptiveNodeKind for item in self.allowed_node_kinds)
            or AdaptiveNodeKind.ROOT in self.allowed_node_kinds
        ):
            raise AdaptiveRuntimeError("adaptive policy node kinds are invalid")
        values = tuple(item.value for item in self.allowed_node_kinds)
        if values != tuple(sorted(set(values))):
            raise AdaptiveRuntimeError(
                "adaptive policy node kinds must be value-sorted and unique"
            )
        if type(self.require_checker_identity) is not bool:
            raise AdaptiveRuntimeError(
                "adaptive checker-identity policy must be boolean"
            )
        if type(self.allow_operational_retry) is not bool or self.allow_operational_retry and (
            not self.require_checker_identity or self.outcome_projection_identity_digest is None
        ):
            raise AdaptiveRuntimeError("operational retries require a pinned projector and exact checker identities")
        if type(self.allow_same_profile_retry) is not bool or self.allow_same_profile_retry and not self.allow_operational_retry:
            raise AdaptiveRuntimeError("same-profile renewal requires explicit operational retry permission")
        if self.outcome_projection_identity_digest is not None:
            try:
                validate_digest(self.outcome_projection_identity_digest)
            except (TypeError, ValueError) as exc:
                raise AdaptiveRuntimeError(
                    "adaptive outcome-projection identity is invalid"
                ) from exc
        if self.allocation_profile not in {
            None,
            ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE,
        }:
            raise AdaptiveRuntimeError(
                "adaptive allocation profile is unsupported"
            )
        if self.scheduling_profile not in {
            None,
            ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE,
            CONVERGENCE_PROFILE,
        }:
            raise AdaptiveRuntimeError(
                "adaptive scheduling profile is unsupported"
            )
        if self.profile != ADAPTIVE_COORDINATOR_POLICY_PROFILE:
            raise AdaptiveRuntimeError("adaptive coordinator policy profile changed")

    @property
    def identity_digest(self) -> str:
        self.__post_init__()
        material = {
            "allowed_node_kinds": [
                item.value for item in self.allowed_node_kinds
            ],
            "profile": self.profile,
            "require_checker_identity": self.require_checker_identity,
            "outcome_projection_identity_digest": (
                self.outcome_projection_identity_digest
            ),
            "schema_version": SCHEMA_VERSION,
            "semantic_key_profile": ADAPTIVE_SEMANTIC_KEY_PROFILE,
        }
        # Absence selects the exact v1 first-come allocator.  Omitting this
        # key, rather than serializing null, preserves its canonical identity.
        if self.allocation_profile is not None:
            material["allocation_profile"] = self.allocation_profile
        if self.scheduling_profile is not None:
            material["scheduling_profile"] = self.scheduling_profile
        if self.allow_operational_retry:
            material["allow_operational_retry"] = True
        if self.allow_same_profile_retry:
            material["allow_same_profile_retry"] = True
        return sha256_digest(
            canonical_json_bytes(material)
        )

    def _require_allocation_budget(
        self,
        budget: AdaptiveExplorationBudget,
    ) -> None:
        reserve_enabled = budget.handoff_reserve_nodes is not None
        profile_enabled = (
            self.allocation_profile
            == ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE
        )
        if reserve_enabled != profile_enabled:
            raise AdaptiveRuntimeError(
                "adaptive allocation profile differs from exploration budget"
            )
        deadline_governed = budget.max_nodes is None
        causal_lane = (
            self.scheduling_profile
            == ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE
        )
        if self.scheduling_profile != CONVERGENCE_PROFILE and deadline_governed != causal_lane:
            raise AdaptiveRuntimeError(
                "adaptive scheduling profile differs from exploration budget"
            )

    @staticmethod
    def is_causal_lane_node(node: AdaptiveNodeSpec) -> bool:
        """Return the coordinator-derived causal scheduling classification."""

        if type(node) is not AdaptiveNodeSpec:
            raise AdaptiveRuntimeError("adaptive scheduling node has wrong type")
        return (
            node.depth >= 2
            or node.kind is AdaptiveNodeKind.CONTINUE_RESEARCH
        )

    @staticmethod
    def _global_ready_rank(
        node: AdaptiveNodeSpec,
        creation_rank: dict[str, int],
        effective_priority: int,
    ) -> tuple[int, int, str]:
        return (
            -effective_priority,
            creation_rank[node.node_digest],
            node.node_digest,
        )

    def select_ready_node(
        self,
        state: AdaptiveReplayState,
        candidates: tuple[AdaptiveNodeSpec, ...],
        *,
        priority_overrides: Mapping[str, int] | None = None,
        discovery_signals: Mapping[str, dict] | None = None,
    ) -> AdaptiveNodeSpec:
        """Select one ready node under the pinned work-conserving scheduler.

        Deadline-governed campaigns maintain one causal lane whenever causal
        work is ready.  Remaining capacity uses the legacy global priority
        order, so the lane never idles the machine or statically pins a worker.
        """

        if type(state) is not AdaptiveReplayState or not candidates:
            raise AdaptiveRuntimeError("adaptive ready selection is invalid")
        creation_rank = {
            item.node_digest: rank
            for rank, item in enumerate(state.materialized_nodes)
        }
        overrides = {} if priority_overrides is None else dict(priority_overrides)
        candidate_ids = {item.node_digest for item in candidates}
        if any(
            key not in candidate_ids
            or type(value) is not int
            or not 0 <= value <= 1_000
            for key, value in overrides.items()
        ):
            raise AdaptiveRuntimeError("adaptive priority overrides are invalid")
        ordered = tuple(
            sorted(
                candidates,
                key=lambda item: self._global_ready_rank(
                    item,
                    creation_rank,
                    overrides.get(item.node_digest, item.priority),
                ),
            )
        )
        if self.scheduling_profile is None:
            return ordered[0]
        if self.scheduling_profile == CONVERGENCE_PROFILE:
            return self._select_convergence(state, ordered, creation_rank, overrides, discovery_signals or {})
        if self.scheduling_profile != ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE:
            raise AdaptiveRuntimeError("adaptive scheduling profile is unsupported")
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        causal_active = any(
            self.is_causal_lane_node(nodes[item])
            for item in state.active_node_digests
        )
        if not causal_active:
            causal = tuple(item for item in ordered if self.is_causal_lane_node(item))
            if causal:
                return causal[0]
        return ordered[0]

    @staticmethod
    def _select_convergence(state, candidates, ranks, overrides, signals):
        """Soft 4 research / 2 validation / 1 integration / 1 alternative lanes.

        Work conserving: no idle slot merely because its preferred lane is empty.
        An explicit operator priority overrides automatic scoring. Evidence reuse
        demotes repeated reviews, never suppresses a dispute or certifies a claim.
        """
        validation = {AdaptiveNodeKind.VERIFY, AdaptiveNodeKind.FORMALIZE}
        integration = {AdaptiveNodeKind.JOIN, AdaptiveNodeKind.SYNTHESIZE}
        alternative = {AdaptiveNodeKind.ALTERNATIVE, AdaptiveNodeKind.COUNTEREXAMPLE}
        nodes = {n.node_digest: n for n in state.materialized_nodes}
        active = [nodes[key] for key in state.active_node_digests]
        active_gaps = {gap for n in active if n.kind not in validation | integration | alternative
                       for gap in signals.get(n.node_digest, {}).get("plan_obligations", ())}
        def score(node):
            signal = signals.get(node.node_digest, {})
            if node.node_digest in overrides:
                # Maximum explicit operator priority outranks all automatic
                # gap/repair bonuses, even when those exceed the 0..1000 hint.
                return 10000 if overrides[node.node_digest] == 1000 else overrides[node.node_digest]
            bonus = (120 if signal.get("closes_gaps") else 0) + (120 if signal.get("importance") == "root" else 0)
            if node.kind is AdaptiveNodeKind.REPAIR:
                bonus += 80
            if signal.get("needs_reconciliation") and signal.get("closes_gaps"):
                bonus += 180 + 20 * min(6, signal.get("dependent_claims", 0))
            if signal.get("already_reviewed"):
                bonus -= 1200
            if signal.get("plan_obligations"):
                bonus += 220 + (100 if signal.get("plan_last_gap") else 0)
                # Prefer complementary work while another researcher owns this
                # obligation. Independent attacks/reviews remain welcome.
                if (node.kind not in validation | integration | alternative
                        and set(signal["plan_obligations"]) <= active_gaps):
                    bonus -= 300
            return node.priority + bonus
        ordered = sorted(candidates, key=lambda node: (-score(node), ranks[node.node_digest], node.node_digest))
        fresh = [n for n in ordered if not signals.get(n.node_digest, {}).get("already_reviewed") or n.node_digest in overrides]
        if fresh:
            ordered = fresh
        # Explicit high-priority steering is an escape hatch from soft lanes.
        if ordered[0].node_digest in overrides:
            return ordered[0]
        for lane in (integration, alternative):
            ready = [n for n in ordered if n.kind in lane]
            if ready and not any(n.kind in lane for n in active):
                return ready[0]
        cap = max(1, state.spec.budget.max_concurrent_nodes // 4)
        saturated = set()
        for lane, limit in ((validation, cap), (integration, 1), (alternative, 1)):
            if sum(n.kind in lane for n in active) >= limit:
                saturated.update(lane)
        available = [n for n in ordered if n.kind not in saturated]
        if available:
            return available[0]
        return ordered[0]

    def effective_campaign_priority(
        self,
        node: AdaptiveNodeSpec,
        *,
        node_priority: int | None = None,
    ) -> int:
        """Map a model hint and coordinator causal class to control priority."""

        if type(node) is not AdaptiveNodeSpec:
            raise AdaptiveRuntimeError("adaptive scheduling node has wrong type")
        explicitly_steered = node_priority is not None
        priority = node.priority if node_priority is None else node_priority
        if type(priority) is not int or not 0 <= priority <= 1_000:
            raise AdaptiveRuntimeError("adaptive effective node priority is invalid")
        if self.scheduling_profile is None:
            # Legacy fleets registered every campaign at priority zero.  Keep
            # that exact claim ordering when no scheduling profile or explicit
            # immutable steering decision is present.
            return priority if explicitly_steered else 0
        if self.scheduling_profile == CONVERGENCE_PROFILE:
            return priority
        if self.scheduling_profile != ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE:
            raise AdaptiveRuntimeError("adaptive scheduling profile is unsupported")
        if self.is_causal_lane_node(node):
            return 500 + (priority * 500 // 1_000)
        return priority * 499 // 1_000

    def decide(
        self,
        state: AdaptiveReplayState,
        proposal: AdaptiveSuccessorProposal,
    ) -> AdaptiveExpansionDecision:
        """Build the only valid next decision for *proposal*."""

        if type(state) is not AdaptiveReplayState:
            raise AdaptiveRuntimeError("adaptive policy state has wrong type")
        if type(proposal) is not AdaptiveSuccessorProposal:
            raise AdaptiveRuntimeError("adaptive policy proposal has wrong type")
        if state.spec.coordinator_policy_digest != self.identity_digest:
            raise AdaptiveRuntimeError("adaptive policy identity differs from spec")
        self._require_allocation_budget(state.spec.budget)
        if (
            not state.pending_proposals
            or state.pending_proposals[0].proposal_digest != proposal.proposal_digest
            or proposal.ordinal != len(state.decisions)
        ):
            raise AdaptiveRuntimeError(
                "adaptive policy can only resolve the next pending proposal"
            )

        nodes = {item.node_digest: item for item in state.all_nodes}
        try:
            proposed = nodes[proposal.proposed_node_digest]
        except KeyError as exc:
            raise AdaptiveRuntimeError("adaptive proposal target is unavailable") from exc

        semantic = {
            item.semantic_dedup_key: item.node_digest
            for item in state.materialized_nodes
        }
        materialized_ids = {item.node_digest for item in state.materialized_nodes}
        references = {
            *proposed.parent_node_digests,
            *proposed.dependency_node_digests,
        }
        unavailable_prerequisites = references - materialized_ids
        duplicate = semantic.get(proposed.semantic_dedup_key)
        if unavailable_prerequisites:
            disposition = AdaptiveExpansionDisposition.REJECTED
            result_node_digest = None
            reasons = ("prerequisite_not_materialized",)
        elif duplicate is not None:
            disposition = AdaptiveExpansionDisposition.DEDUPLICATED
            result_node_digest = duplicate
            reasons = ("exact_semantic_duplicate",)
        else:
            rejection_reasons: list[str] = []
            if proposal.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE and not self.allow_operational_retry:
                rejection_reasons.append("operational_retry_not_allowed")
            if (proposal.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE and not self.allow_same_profile_retry
                    and proposed.checker_identity_digest == nodes[proposal.proposer_node_digest].checker_identity_digest):
                rejection_reasons.append("same_profile_retry_not_allowed")
            if proposed.kind not in self.allowed_node_kinds:
                rejection_reasons.append("node_kind_not_allowed")
            if self.require_checker_identity and proposed.checker_identity_digest is None:
                rejection_reasons.append("checker_identity_required")
            if rejection_reasons:
                disposition = AdaptiveExpansionDisposition.REJECTED
                result_node_digest = None
                reasons = tuple(sorted(rejection_reasons))
            else:
                budget_reasons = self._budget_reasons(
                    state,
                    proposal,
                    proposed,
                )
                if budget_reasons:
                    disposition = AdaptiveExpansionDisposition.BUDGET_EXHAUSTED
                    result_node_digest = None
                    reasons = budget_reasons
                else:
                    disposition = AdaptiveExpansionDisposition.MATERIALIZED
                    result_node_digest = proposed.node_digest
                    reasons = ("within_policy",)

        previous = None if not state.decisions else state.decisions[-1].decision_digest
        return AdaptiveExpansionDecision(
            exploration_digest=state.spec.exploration_digest,
            ordinal=len(state.decisions),
            previous_decision_digest=previous,
            proposal_digest=proposal.proposal_digest,
            disposition=disposition,
            result_node_digest=result_node_digest,
            coordinator_identity_digest=self.identity_digest,
            reason_codes=reasons,
        ).with_digest()

    @staticmethod
    def _budget_reasons(
        state: AdaptiveReplayState,
        proposal: AdaptiveSuccessorProposal,
        proposed: AdaptiveNodeSpec,
    ) -> tuple[str, ...]:
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        try:
            proposer = nodes[proposal.proposer_node_digest]
        except KeyError as exc:
            raise AdaptiveRuntimeError(
                "adaptive proposal proposer is not materialized"
            ) from exc
        child_counts: dict[str, int] = {}
        for item in state.materialized_nodes:
            for parent in item.parent_node_digests:
                child_counts[parent] = child_counts.get(parent, 0) + 1
        return _budget_violations(
            spec=state.spec,
            proposer=proposer,
            proposed=proposed,
            materialized_count=len(state.materialized_nodes),
            child_counts=child_counts,
            handoff_reserve_source_counts=dict(
                state.handoff_reserve_source_counts
            ),
            requested_wall_time_ms=state.total_requested_wall_time_ms,
            requested_tool_calls=state.total_requested_tool_calls,
            requested_search_events=state.total_requested_search_events,
            requested_output_bytes=state.total_requested_output_bytes,
        )


@runtime_checkable
class AdaptiveNodeCampaignFactory(Protocol):
    """Deterministically materialize one node's independently journaled slot."""

    def materialize(
        self,
        node: AdaptiveNodeSpec,
        prerequisites: tuple[AdaptivePrerequisiteTerminal, ...],
    ) -> DistributedCampaignSlot: ...


@dataclass(frozen=True, slots=True)
class AdaptiveActivatedSlot:
    """One newly durable activation paired with its runnable local material."""

    activation: AdaptiveNodeActivation
    slot: DistributedCampaignSlot

    def __post_init__(self) -> None:
        if type(self.activation) is not AdaptiveNodeActivation:
            raise AdaptiveRuntimeError("adaptive activated slot has wrong activation")
        if type(self.slot) is not DistributedCampaignSlot:
            raise AdaptiveRuntimeError("adaptive activated slot has wrong campaign slot")
        if self.activation.node_campaign_digest != self.slot.campaign_digest:
            raise AdaptiveRuntimeError(
                "adaptive activation and campaign slot differ"
            )


class AdaptiveExplorationCoordinator:
    """Single-writer orchestration over an :class:`AdaptiveJournal`."""

    interface_version = "proofgraph.research.adaptive-exploration-coordinator/1"

    def __init__(
        self,
        adaptive_journal: AdaptiveJournal,
        research_journal: ResearchJournal,
        policy: AdaptiveExpansionPolicy,
        steering_journal: AdaptiveSteeringJournal | None = None,
    ) -> None:
        if type(adaptive_journal) is not AdaptiveJournal:
            raise AdaptiveRuntimeError("adaptive coordinator requires its journal")
        if type(research_journal) is not ResearchJournal:
            raise AdaptiveRuntimeError("adaptive coordinator requires research journal")
        if adaptive_journal.ledger is not research_journal.ledger:
            raise AdaptiveRuntimeError(
                "adaptive and child campaign journals must share one ledger"
            )
        if type(policy) is not AdaptiveExpansionPolicy:
            raise AdaptiveRuntimeError("adaptive coordinator policy has wrong type")
        policy.__post_init__()
        steering_configured = steering_journal is not None
        if steering_journal is not None:
            if type(steering_journal) is not AdaptiveSteeringJournal:
                raise AdaptiveRuntimeError("adaptive steering journal has wrong type")
            if steering_journal.adaptive_journal is not adaptive_journal:
                raise AdaptiveRuntimeError("adaptive steering journal is cross-wired")
        else:
            # Always inspect the steering record kinds.  This prevents a
            # restart accidentally constructed without the optional service
            # wiring from ignoring a retained defer or pending proposal.
            steering_journal = AdaptiveSteeringJournal(adaptive_journal)
        self.adaptive_journal = adaptive_journal
        self.research_journal = research_journal
        self.policy = policy
        self.steering_journal = steering_journal
        self.steering_service_required = steering_configured

    def steering_view(
        self,
        exploration_digest: str,
        node_digest: str,
    ) -> AdaptiveNodeSteeringView | None:
        """Return the replay-derived operational steering view, if touched."""

        return self.steering_journal.effective_node_view(
            exploration_digest,
            node_digest,
        )

    def effective_node_priority(
        self,
        exploration_digest: str,
        node: AdaptiveNodeSpec,
    ) -> int:
        """Return a node priority after replaying immutable steering records."""

        if type(node) is not AdaptiveNodeSpec:
            raise AdaptiveRuntimeError("adaptive scheduling node has wrong type")
        view = self.steering_view(exploration_digest, node.node_digest)
        return node.priority if view is None else view.effective_priority

    def initialize(
        self,
        spec: AdaptiveExplorationSpec,
        root: AdaptiveNodeSpec,
    ) -> AdaptiveReplayState:
        """Idempotently establish an exploration and its inert root node."""

        if type(spec) is not AdaptiveExplorationSpec:
            raise AdaptiveRuntimeError("adaptive exploration spec has wrong type")
        if type(root) is not AdaptiveNodeSpec:
            raise AdaptiveRuntimeError("adaptive root has wrong type")
        if spec.coordinator_policy_digest != self.policy.identity_digest:
            raise AdaptiveRuntimeError("adaptive exploration pins another policy")
        self.policy._require_allocation_budget(spec.budget)
        if (
            root.exploration_digest != spec.exploration_digest
            or root.root_node_digest is not None
            or root.kind is not AdaptiveNodeKind.ROOT
        ):
            raise AdaptiveRuntimeError("adaptive root differs from exploration")
        self.adaptive_journal.append_exploration(spec)
        self.adaptive_journal.append_node(root)
        return self.adaptive_journal.resume(spec.exploration_digest)

    def append_successor(
        self,
        node: AdaptiveNodeSpec,
        *,
        proposer_terminal_digest: str,
        rationale: str,
        proposal_check_digest: str | None = None,
        proposer_input_digests: tuple[str, ...] | None = None,
        operational_retry: bool = False,
    ) -> AdaptiveSuccessorProposal:
        """Append one checked successor proposal after its inert node record."""

        if type(node) is not AdaptiveNodeSpec:
            raise AdaptiveRuntimeError("adaptive successor node has wrong type")
        try:
            proposer_terminal_id = validate_digest(proposer_terminal_digest)
        except (TypeError, ValueError) as exc:
            raise AdaptiveRuntimeError("adaptive proposer terminal is invalid") from exc
        state = self.adaptive_journal.resume(node.exploration_digest)
        terminals = {
            item.terminal_digest: item for item in state.node_terminals
        }
        try:
            terminal = terminals[proposer_terminal_id]
        except KeyError as exc:
            raise AdaptiveRuntimeError(
                "adaptive successor lacks its durable source terminal"
            ) from exc
        if type(operational_retry) is not bool or operational_retry and not self.policy.allow_operational_retry:
            raise AdaptiveRuntimeError("operational retry is not enabled by the pinned policy")
        if terminal.final_step_terminal_digest is None and not operational_retry:
            raise AdaptiveRuntimeError(
                "adaptive successor source has no completed research step"
            )
        if terminal.node_digest not in node.parent_node_digests:
            raise AdaptiveRuntimeError(
                "adaptive successor does not name its source as a parent"
            )

        if operational_retry:
            source = next(item for item in state.materialized_nodes if item.node_digest == terminal.node_digest)
            if node.checker_identity_digest == source.checker_identity_digest and not self.policy.allow_same_profile_retry:
                raise AdaptiveRuntimeError("same-profile retry is not enabled by the pinned policy")
            check_digest = adaptive_retry_check_digest(source, terminal, node, state.spec.coordinator_policy_digest)
            if proposal_check_digest is not None and proposal_check_digest != check_digest:
                raise AdaptiveRuntimeError("operational retry check changed")
        elif proposal_check_digest is None:
            if len(terminal.check_result_digests) != 1:
                raise AdaptiveRuntimeError(
                    "adaptive successor must select one source check result"
                )
            check_digest = terminal.check_result_digests[0]
        else:
            check_digest = validate_digest(proposal_check_digest)
        if terminal.checked_packet_digest is None and not operational_retry:
            raise AdaptiveRuntimeError(
                "adaptive successor source has no checked proposal packet"
            )
        inputs = (
            ((terminal.terminal_digest,) if operational_retry else (terminal.checked_packet_digest,))
            if proposer_input_digests is None
            else tuple(validate_digest(item) for item in proposer_input_digests)
        )
        if inputs != tuple(sorted(set(inputs))) or not inputs:
            raise AdaptiveRuntimeError(
                "adaptive successor proposal inputs must be sorted and unique"
            )
        if operational_retry and inputs != (terminal.terminal_digest,):
            raise AdaptiveRuntimeError("operational retry must retain the exact failed terminal")

        for existing in state.proposals:
            if existing.proposed_node_digest != node.node_digest:
                continue
            if (
                existing.proposer_node_terminal_digest != proposer_terminal_id
                or existing.proposal_check_digest != check_digest
                or existing.proposer_input_digests != inputs
                or existing.rationale != rationale
            ):
                raise AdaptiveRuntimeError(
                    "adaptive proposed node already has conflicting provenance"
                )
            return existing

        self.adaptive_journal.append_node(node)
        # The append above may be a retry of an orphan component.  Re-read the
        # chain so the proposal link always follows the durable current head.
        state = self.adaptive_journal.resume(node.exploration_digest)
        previous = None if not state.proposals else state.proposals[-1].proposal_digest
        proposal = AdaptiveSuccessorProposal(
            exploration_digest=node.exploration_digest,
            ordinal=len(state.proposals),
            previous_proposal_digest=previous,
            proposer_campaign_digest=terminal.campaign_digest,
            proposer_node_digest=terminal.node_digest,
            proposer_node_terminal_digest=terminal.terminal_digest,
            proposer_step_terminal_digest=terminal.final_step_terminal_digest,
            proposer_input_digests=inputs,
            proposal_check_digest=check_digest,
            proposed_node_digest=node.node_digest,
            rationale=rationale,
            profile=ADAPTIVE_RETRY_PROPOSAL_PROFILE if operational_retry else ADAPTIVE_SUCCESSOR_PROPOSAL_PROFILE,
        ).with_digest()
        return self.adaptive_journal.append_proposal(proposal)

    def resolve_pending(
        self,
        exploration_digest: str,
        *,
        max_decisions: int | None = None,
        admission_open: Callable[[], bool] | None = None,
    ) -> tuple[AdaptiveExpansionDecision, ...]:
        """Resolve a bounded pending prefix while admission remains open."""

        if max_decisions is not None and (
            type(max_decisions) is not int or not 1 <= max_decisions <= 100_000
        ):
            raise AdaptiveRuntimeError("adaptive decision bound is invalid")
        exploration = validate_digest(exploration_digest)
        appended: list[AdaptiveExpansionDecision] = []
        while max_decisions is None or len(appended) < max_decisions:
            if not _admission_is_open(admission_open):
                break
            state = self.adaptive_journal.resume(exploration)
            if not state.pending_proposals:
                break
            decision = self.policy.decide(state, state.pending_proposals[0])
            # Policy evaluation is pure but can be non-trivial on a long DAG.
            # Recheck at the append boundary so expiration during evaluation
            # cannot admit the proposal into this campaign window.
            if not _admission_is_open(admission_open):
                break
            appended.append(self.adaptive_journal.append_decision(decision))
        return tuple(appended)

    def activate_ready(
        self,
        exploration_digest: str,
        factory: AdaptiveNodeCampaignFactory,
        *,
        max_new_activations: int | None = None,
        admission_open: Callable[[], bool] | None = None,
    ) -> tuple[AdaptiveActivatedSlot, ...]:
        """Activate ready nodes up to concurrency while admission is open.

        The coordinator is a single-writer primitive.  Deployments accepting
        concurrent steering must invoke it through the distributed fleet,
        which composes scheduling and ``AdaptiveSteeringService`` under the
        exact same coordinator fence.
        """

        if not isinstance(factory, AdaptiveNodeCampaignFactory):
            raise AdaptiveRuntimeError("adaptive node factory has wrong interface")
        if max_new_activations is not None and (
            type(max_new_activations) is not int
            or not 1 <= max_new_activations <= 100_000
        ):
            raise AdaptiveRuntimeError("adaptive activation bound is invalid")
        exploration = validate_digest(exploration_digest)
        activated: list[AdaptiveActivatedSlot] = []
        while max_new_activations is None or len(activated) < max_new_activations:
            if not _admission_is_open(admission_open):
                break
            state = self.adaptive_journal.resume(exploration)
            available = state.spec.budget.max_concurrent_nodes - len(
                state.active_node_digests
            )
            if available <= 0:
                break
            activation_by_node = {
                item.node_digest: item for item in state.activations
            }
            terminal_by_node = {
                item.node_digest: item for item in state.node_terminals
            }
            candidates = []
            steering_state = self.steering_journal.resume(
                exploration,
                adaptive_state=state,
            )
            # A crash can occur after the immutable proposal append and before
            # its decision append.  Never schedule through that ambiguity;
            # recovery must resolve the sole pending proposal first.
            if steering_state.pending_proposal is not None:
                break
            steering_views = {
                item.node_digest: item for item in steering_state.node_views
            }
            for node in state.materialized_nodes:
                if node.node_digest in activation_by_node:
                    continue
                steering = steering_views.get(node.node_digest)
                if steering is not None and steering.deferred:
                    continue
                prerequisite_ids = {
                    *node.parent_node_digests,
                    *node.dependency_node_digests,
                }
                if not prerequisite_ids.issubset(terminal_by_node):
                    continue
                candidates.append(node)
            if not candidates:
                break
            node = self.policy.select_ready_node(
                state,
                tuple(candidates),
                priority_overrides={
                    item.node_digest: steering_views[item.node_digest].effective_priority
                    for item in candidates
                    if item.node_digest in steering_views
                },
                discovery_signals=(task_signals(state, self.research_journal)
                                   if self.policy.scheduling_profile == CONVERGENCE_PROFILE else None),
            )
            prerequisites = tuple(
                AdaptivePrerequisiteTerminal(
                    node_digest=dependency,
                    campaign_digest=terminal_by_node[dependency].campaign_digest,
                    campaign_terminal_digest=terminal_by_node[
                        dependency
                    ].campaign_terminal_digest,
                )
                for dependency in sorted(
                    {
                        *node.parent_node_digests,
                        *node.dependency_node_digests,
                    }
                )
            )
            slot = factory.materialize(node, prerequisites)
            self._require_slot(state.spec, node, prerequisites, slot)
            # Factory reconstruction is deterministic and idempotent, but it
            # can persist a child seed.  Do not make that child runnable if
            # the campaign deadline elapsed while reconstruction ran.
            if not _admission_is_open(admission_open):
                break
            # Materialization is an application callback.  It may re-enter
            # the coordinator's RLock and durably append steering, so bind
            # activation to the exact adaptive and steering heads observed
            # when this node was selected.  A changed head is reconsidered on
            # the next coordinator tick; an accepted DEFER can therefore
            # never be crossed by this activation append.
            latest_state = self.adaptive_journal.resume(exploration)
            latest_steering_state = self.steering_journal.resume(
                exploration,
                adaptive_state=latest_state,
            )
            if (
                latest_state != state
                or latest_steering_state.proposals != steering_state.proposals
                or latest_steering_state.decisions != steering_state.decisions
                or latest_steering_state.pending_proposal is not None
            ):
                break
            previous = (
                None
                if not state.activations
                else state.activations[-1].activation_digest
            )
            activation = AdaptiveNodeActivation(
                exploration_digest=exploration,
                ordinal=len(state.activations),
                previous_activation_digest=previous,
                node_digest=node.node_digest,
                node_campaign_digest=slot.campaign_digest,
                prerequisite_terminals=prerequisites,
            ).with_digest()
            activation = self.adaptive_journal.append_activation(activation)
            activated.append(AdaptiveActivatedSlot(activation, slot))
            if available == 1:
                break
        return tuple(activated)

    def runnable_slots(
        self,
        exploration_digest: str,
        factory: AdaptiveNodeCampaignFactory,
    ) -> tuple[AdaptiveActivatedSlot, ...]:
        """Reconstruct every nonterminal activation after a coordinator restart."""

        if not isinstance(factory, AdaptiveNodeCampaignFactory):
            raise AdaptiveRuntimeError("adaptive node factory has wrong interface")
        state = self.adaptive_journal.resume(validate_digest(exploration_digest))
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        active = set(state.active_node_digests)
        result: list[AdaptiveActivatedSlot] = []
        for activation in state.activations:
            if activation.node_digest not in active:
                continue
            node = nodes[activation.node_digest]
            slot = factory.materialize(node, activation.prerequisite_terminals)
            self._require_slot(
                state.spec,
                node,
                activation.prerequisite_terminals,
                slot,
            )
            if slot.campaign_digest != activation.node_campaign_digest:
                raise AdaptiveRuntimeError(
                    "reconstructed adaptive campaign identity changed"
                )
            result.append(AdaptiveActivatedSlot(activation, slot))
        return tuple(result)

    def record_campaign_result(
        self,
        exploration_digest: str,
        node_digest: str,
        result: ResearchCampaignResult,
        *,
        disposition: AdaptiveNodeTerminalDisposition,
        checked_packet_digest: str | None = None,
    ) -> AdaptiveNodeTerminal:
        """Bind one closed child campaign to its adaptive node exactly once."""

        if type(result) is not ResearchCampaignResult:
            raise AdaptiveRuntimeError("adaptive child result has wrong type")
        if type(disposition) is not AdaptiveNodeTerminalDisposition:
            raise AdaptiveRuntimeError("adaptive terminal disposition has wrong type")
        exploration = validate_digest(exploration_digest)
        node_id = validate_digest(node_digest)
        packet = (
            None
            if checked_packet_digest is None
            else validate_digest(checked_packet_digest)
        )
        state = self.adaptive_journal.resume(exploration)
        activation = next(
            (item for item in state.activations if item.node_digest == node_id),
            None,
        )
        if activation is None:
            raise AdaptiveRuntimeError("adaptive result names an inactive node")
        if result.spec.campaign_digest != activation.node_campaign_digest:
            raise AdaptiveRuntimeError("adaptive result belongs to another campaign")
        if result.terminal != result.journal_state.campaign_terminal:
            raise AdaptiveRuntimeError("adaptive result terminal projection changed")
        if result.terminal.campaign_digest != activation.node_campaign_digest:
            raise AdaptiveRuntimeError("adaptive campaign terminal binding changed")
        node = next(
            (item for item in state.materialized_nodes if item.node_digest == node_id),
            None,
        )
        if node is None:
            raise AdaptiveRuntimeError("adaptive result names a non-materialized node")

        existing = next(
            (item for item in state.node_terminals if item.node_digest == node_id),
            None,
        )
        if existing is not None:
            if (
                existing.activation_digest != activation.activation_digest
                or existing.campaign_terminal_digest
                != result.terminal.campaign_terminal_digest
                or existing.disposition is not disposition
                or existing.checked_packet_digest != packet
            ):
                raise AdaptiveRuntimeError(
                    "adaptive node already has a conflicting terminal"
                )
            return existing

        check_digests: set[str] = set()
        output_digests: set[str] = set()
        checked_output_digests: set[str] = set()
        wall_time_ms = 0
        tool_calls = 0
        search_events = 0
        wall_time_unmeasured = False
        tool_calls_unmeasured = False
        search_events_unmeasured = False
        for step in result.journal_state.step_terminals:
            attempt = self.research_journal.load_checked_attempt(
                action_digest=step.action_digest,
                submission_digest=step.submission_digest,
                telemetry_digest=step.telemetry_digest,
                check_result_digest=step.check_result_digest,
            )
            telemetry = attempt.telemetry
            if telemetry.wall_time_ms is None:
                if disposition is not AdaptiveNodeTerminalDisposition.FAILED:
                    raise AdaptiveRuntimeError(
                        "non-failed adaptive full-research nodes require measured "
                        "wall/tool/search telemetry"
                    )
                wall_time_unmeasured = True
            else:
                wall_time_ms += telemetry.wall_time_ms
            if telemetry.tool_calls is None:
                if disposition is not AdaptiveNodeTerminalDisposition.FAILED:
                    raise AdaptiveRuntimeError(
                        "non-failed adaptive full-research nodes require measured "
                        "wall/tool/search telemetry"
                    )
                tool_calls_unmeasured = True
            else:
                tool_calls += telemetry.tool_calls
            if telemetry.network_requests is None:
                if disposition is not AdaptiveNodeTerminalDisposition.FAILED:
                    raise AdaptiveRuntimeError(
                        "non-failed adaptive full-research nodes require measured "
                        "wall/tool/search telemetry"
                    )
                search_events_unmeasured = True
            else:
                search_events += telemetry.network_requests
            if attempt.submission is not None:
                output_digests.update(
                    item.payload_digest for item in attempt.submission.outputs
                )
            if attempt.check_result is not None:
                check_digests.add(attempt.check_result.check_digest)
                checked_output_digests.update(
                    attempt.check_result.checked_output_digests
                )

        if wall_time_unmeasured:
            wall_time_ms = node.requested_budget.max_wall_time_ms
        if tool_calls_unmeasured:
            tool_calls = node.requested_budget.max_tool_calls
        if search_events_unmeasured:
            search_events = node.requested_budget.max_search_events

        if packet is not None and (
            packet not in output_digests or packet not in checked_output_digests
        ):
            raise AdaptiveRuntimeError(
                "adaptive packet is not an exact checker-bound child output"
            )
        if disposition is AdaptiveNodeTerminalDisposition.PROGRESS and packet is None:
            raise AdaptiveRuntimeError("adaptive progress requires a checked packet")
        previous = (
            None
            if not state.node_terminals
            else state.node_terminals[-1].terminal_digest
        )
        terminal = AdaptiveNodeTerminal(
            exploration_digest=exploration,
            ordinal=len(state.node_terminals),
            previous_terminal_digest=previous,
            node_digest=node_id,
            activation_digest=activation.activation_digest,
            campaign_digest=result.spec.campaign_digest,
            campaign_terminal_digest=result.terminal.campaign_terminal_digest,
            final_step_terminal_digest=result.terminal.head_step_terminal_digest,
            checked_packet_digest=packet,
            check_result_digests=tuple(sorted(check_digests)),
            output_digests=tuple(sorted(output_digests)),
            disposition=disposition,
            actual_wall_time_ms=wall_time_ms,
            actual_tool_calls=tool_calls,
            actual_search_events=search_events,
            actual_output_bytes=result.terminal.total_output_bytes,
        ).with_digest()
        return self.adaptive_journal.append_node_terminal(terminal)

    @staticmethod
    def _require_slot(
        spec: AdaptiveExplorationSpec,
        node: AdaptiveNodeSpec,
        prerequisites: tuple[AdaptivePrerequisiteTerminal, ...],
        slot: DistributedCampaignSlot,
    ) -> None:
        if type(slot) is not DistributedCampaignSlot:
            raise AdaptiveRuntimeError("adaptive factory returned another slot type")
        slot.__post_init__()
        if slot.spec.root_question_digest != spec.root_question_digest:
            raise AdaptiveRuntimeError(
                "adaptive child campaign names another root question"
            )
        expected = tuple(
            sorted({*node.parent_node_digests, *node.dependency_node_digests})
        )
        if tuple(item.node_digest for item in prerequisites) != expected:
            raise AdaptiveRuntimeError(
                "adaptive factory prerequisites differ from node references"
            )


__all__ = [
    "ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE",
    "ADAPTIVE_COORDINATOR_POLICY_PROFILE",
    "ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE",
    "ADAPTIVE_SEMANTIC_KEY_PROFILE",
    "AdaptiveActivatedSlot",
    "AdaptiveExpansionPolicy",
    "AdaptiveExplorationCoordinator",
    "AdaptiveNodeCampaignFactory",
    "AdaptiveRuntimeError",
    "adaptive_semantic_dedup_key",
]
