"""Authority-inert observation of one durable adaptive exploration.

The adaptive journal is the only source of graph and lifecycle facts.  This
module deliberately does not infer parentage from research-campaign ordinals,
broker sequence, or disposable worker activity.  It projects the immutable
adaptive records into one bounded UI-oriented DAG while retaining the exact
proposal and coordinator-decision identities that caused every expansion.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from ._schema_cache import resolve_strict_model_annotations
from .adaptive import (
    AdaptiveExpansionDecision,
    AdaptiveExpansionDisposition,
    AdaptiveExplorationBudget,
    AdaptiveJournal,
    AdaptiveNodeActivation,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
    AdaptiveNodeTerminal,
    AdaptiveNodeTerminalDisposition,
    AdaptiveReplayIntegrityError,
    AdaptiveReplayState,
    AdaptiveSuccessorProposal,
)
from .observer import RESEARCH_OBSERVATION_AUTHORITY


ADAPTIVE_EXPLORATION_OBSERVATION_TYPE = "AdaptiveExplorationObservation@1"
ADAPTIVE_EXPLORATION_EDGE_PROFILE = (
    "proofgraph.research.adaptive.observation-edge/1"
)
DEFAULT_ADAPTIVE_OBSERVATION_NODE_LIMIT = 10_000
MAX_ADAPTIVE_OBSERVATION_NODE_LIMIT = 25_000

_NODE_PHASES = frozenset(
    {
        "blocked",
        "budget_exhausted",
        "completed",
        "deduplicated",
        "exhausted",
        "failed",
        "inert",
        "proposed",
        "ready",
        "rejected",
        "running",
        "waiting_dependencies",
    }
)
_EDGE_RELATIONS = frozenset(
    {"created_by", "depends_on", "duplicate_of", "joins"}
)
_PROPOSAL_DISPOSITIONS = frozenset(
    {"pending", *(item.value for item in AdaptiveExpansionDisposition)}
)
_ALLOCATION_POOLS = frozenset(
    {"ordinary", "handoff_reserve", "not_materialized"}
)


class AdaptiveObservationError(ValueError):
    """One durable adaptive replay cannot form the read-only projection."""


def _nonnegative(value: object, label: str) -> None:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{label} must be a nonnegative integer")


def _bounded_text(value: object, label: str, maximum_bytes: int) -> None:
    if type(value) is not str or not value or value.strip() != value:
        raise SchemaValidationError(f"{label} must be nonempty trimmed text")
    if "\x00" in value or len(value.encode("utf-8")) > maximum_bytes:
        raise SchemaValidationError(f"{label} is outside its display bound")


def _digest(value: object, label: str) -> None:
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"{label} must be a canonical digest") from exc


def _optional_digest(value: object, label: str) -> None:
    if value is not None:
        _digest(value, label)


def _digest_tuple(values: tuple[str, ...], label: str) -> None:
    if type(values) is not tuple:
        raise SchemaValidationError(f"{label} must be a tuple")
    for value in values:
        _digest(value, label)
    if values != tuple(sorted(set(values))):
        raise SchemaValidationError(f"{label} must be sorted and duplicate-free")


def _authority(
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if authority != RESEARCH_OBSERVATION_AUTHORITY or authority_effect != NO_AUTHORITY:
        raise SchemaValidationError("adaptive observation authority constants changed")
    if closure_created is not False or authoritative_status_created is not False:
        raise SchemaValidationError("adaptive observation cannot create authority")


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeObservation(StrictModel):
    """One durable node specification plus its replay-derived lifecycle."""

    schema_version: int = SCHEMA_VERSION
    node_digest: str
    exploration_digest: str
    node_kind: str
    objective: str
    display_label: str
    expected_output: str
    depth: int
    creation_rank: int
    parent_node_digests: tuple[str, ...]
    dependency_node_digests: tuple[str, ...]
    required_dependency_count: int
    ready_dependency_count: int
    semantic_dedup_key: str
    checker_capability: str
    checker_identity_digest: str | None = None
    priority: int
    requested_budget: AdaptiveNodeBudget
    materialized: bool
    allocation_pool: str
    phase: str
    source_proposal_digest: str | None = None
    expansion_decision_digest: str | None = None
    expansion_disposition: str | None = None
    duplicate_of_node_digest: str | None = None
    decision_reason_codes: tuple[str, ...]
    activation_digest: str | None = None
    campaign_digest: str | None = None
    terminal_digest: str | None = None
    terminal_disposition: str | None = None
    actual_wall_time_ms: int | None = None
    actual_tool_calls: int | None = None
    actual_search_events: int | None = None
    actual_output_bytes: int | None = None
    check_result_digests: tuple[str, ...]
    output_digests: tuple[str, ...]
    outgoing_proposal_count: int
    outgoing_decision_count: int
    pending_proposal_count: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for value, label in (
            (self.node_digest, "node_digest"),
            (self.exploration_digest, "exploration_digest"),
            (self.semantic_dedup_key, "semantic_dedup_key"),
        ):
            _digest(value, f"AdaptiveNodeObservation.{label}")
        if self.node_kind not in {item.value for item in AdaptiveNodeKind}:
            raise SchemaValidationError("adaptive observation node kind is unsupported")
        _bounded_text(self.objective, "AdaptiveNodeObservation.objective", 64 * 1024)
        _bounded_text(
            self.display_label,
            "AdaptiveNodeObservation.display_label",
            1_024,
        )
        _bounded_text(
            self.expected_output,
            "AdaptiveNodeObservation.expected_output",
            32 * 1024,
        )
        _bounded_text(
            self.checker_capability,
            "AdaptiveNodeObservation.checker_capability",
            256,
        )
        for value, label in (
            (self.depth, "depth"),
            (self.creation_rank, "creation_rank"),
            (self.required_dependency_count, "required_dependency_count"),
            (self.ready_dependency_count, "ready_dependency_count"),
            (self.priority, "priority"),
            (self.outgoing_proposal_count, "outgoing_proposal_count"),
            (self.outgoing_decision_count, "outgoing_decision_count"),
            (self.pending_proposal_count, "pending_proposal_count"),
        ):
            _nonnegative(value, f"AdaptiveNodeObservation.{label}")
        if self.ready_dependency_count > self.required_dependency_count:
            raise SchemaValidationError(
                "ready adaptive dependencies exceed requirements"
            )
        _digest_tuple(
            self.parent_node_digests,
            "AdaptiveNodeObservation.parent_node_digests",
        )
        _digest_tuple(
            self.dependency_node_digests,
            "AdaptiveNodeObservation.dependency_node_digests",
        )
        _optional_digest(
            self.checker_identity_digest,
            "AdaptiveNodeObservation.checker_identity_digest",
        )
        if type(self.requested_budget) is not AdaptiveNodeBudget:
            raise SchemaValidationError("adaptive observed node budget has wrong type")
        self.requested_budget.__post_init__()
        if (
            type(self.materialized) is not bool
            or self.allocation_pool not in _ALLOCATION_POOLS
            or self.phase not in _NODE_PHASES
        ):
            raise SchemaValidationError("adaptive observed node phase is invalid")
        if self.materialized != (self.allocation_pool != "not_materialized"):
            raise SchemaValidationError(
                "adaptive observed allocation pool differs from materialization"
            )
        for value, label in (
            (self.source_proposal_digest, "source_proposal_digest"),
            (self.expansion_decision_digest, "expansion_decision_digest"),
            (self.duplicate_of_node_digest, "duplicate_of_node_digest"),
            (self.activation_digest, "activation_digest"),
            (self.campaign_digest, "campaign_digest"),
            (self.terminal_digest, "terminal_digest"),
        ):
            _optional_digest(value, f"AdaptiveNodeObservation.{label}")
        if (
            self.expansion_disposition is not None
            and self.expansion_disposition
            not in {item.value for item in AdaptiveExpansionDisposition}
        ):
            raise SchemaValidationError(
                "adaptive node expansion disposition is invalid"
            )
        if (
            self.terminal_disposition is not None
            and self.terminal_disposition
            not in {item.value for item in AdaptiveNodeTerminalDisposition}
        ):
            raise SchemaValidationError("adaptive node terminal disposition is invalid")
        if self.decision_reason_codes != tuple(
            sorted(set(self.decision_reason_codes))
        ):
            raise SchemaValidationError("adaptive decision reasons must be sorted")
        for name in (
            "actual_wall_time_ms",
            "actual_tool_calls",
            "actual_search_events",
            "actual_output_bytes",
        ):
            value = getattr(self, name)
            if value is not None:
                _nonnegative(value, f"AdaptiveNodeObservation.{name}")
        _digest_tuple(
            self.check_result_digests,
            "AdaptiveNodeObservation.check_result_digests",
        )
        _digest_tuple(
            self.output_digests,
            "AdaptiveNodeObservation.output_digests",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveEdgeObservation(StrictModel):
    """One replay-derived causal edge backed by exact adaptive records."""

    schema_version: int = SCHEMA_VERSION
    edge_digest: str
    exploration_digest: str
    source_node_digest: str
    target_node_digest: str
    relation: str
    proposal_digest: str | None = None
    decision_digest: str | None = None
    profile: str = ADAPTIVE_EXPLORATION_EDGE_PROFILE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for value, label in (
            (self.edge_digest, "edge_digest"),
            (self.exploration_digest, "exploration_digest"),
            (self.source_node_digest, "source_node_digest"),
            (self.target_node_digest, "target_node_digest"),
        ):
            _digest(value, f"AdaptiveEdgeObservation.{label}")
        if self.source_node_digest == self.target_node_digest:
            raise SchemaValidationError("adaptive observation edge cannot self-loop")
        if self.relation not in _EDGE_RELATIONS:
            raise SchemaValidationError("adaptive observation edge relation is invalid")
        _optional_digest(
            self.proposal_digest,
            "AdaptiveEdgeObservation.proposal_digest",
        )
        _optional_digest(
            self.decision_digest,
            "AdaptiveEdgeObservation.decision_digest",
        )
        if self.profile != ADAPTIVE_EXPLORATION_EDGE_PROFILE:
            raise SchemaValidationError("adaptive observation edge profile changed")
        _authority(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveProposalObservation(StrictModel):
    """One checked successor proposal and optional coordinator disposition."""

    schema_version: int = SCHEMA_VERSION
    ordinal: int
    proposal_digest: str
    proposer_node_digest: str
    proposer_campaign_digest: str
    proposed_node_digest: str
    proposed_node_kind: str
    proposed_display_label: str
    rationale: str
    disposition: str
    decision_digest: str | None = None
    result_node_digest: str | None = None
    reason_codes: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonnegative(self.ordinal, "AdaptiveProposalObservation.ordinal")
        for value, label in (
            (self.proposal_digest, "proposal_digest"),
            (self.proposer_node_digest, "proposer_node_digest"),
            (self.proposer_campaign_digest, "proposer_campaign_digest"),
            (self.proposed_node_digest, "proposed_node_digest"),
        ):
            _digest(value, f"AdaptiveProposalObservation.{label}")
        if self.proposed_node_kind not in {item.value for item in AdaptiveNodeKind}:
            raise SchemaValidationError("adaptive proposal node kind is invalid")
        _bounded_text(
            self.proposed_display_label,
            "AdaptiveProposalObservation.proposed_display_label",
            1_024,
        )
        _bounded_text(
            self.rationale,
            "AdaptiveProposalObservation.rationale",
            64 * 1024,
        )
        if self.disposition not in _PROPOSAL_DISPOSITIONS:
            raise SchemaValidationError("adaptive proposal disposition is invalid")
        _optional_digest(
            self.decision_digest,
            "AdaptiveProposalObservation.decision_digest",
        )
        _optional_digest(
            self.result_node_digest,
            "AdaptiveProposalObservation.result_node_digest",
        )
        if self.reason_codes != tuple(sorted(set(self.reason_codes))):
            raise SchemaValidationError("adaptive proposal reasons must be sorted")


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveObservationCounts(StrictModel):
    schema_version: int = SCHEMA_VERSION
    total_nodes: int
    visible_nodes: int
    materialized_nodes: int
    ordinary_node_limit: int | None = None
    handoff_reserve_nodes: int
    handoff_reserve_used: int
    handoff_reserve_remaining: int
    total_edges: int
    visible_edges: int
    proposals: int
    pending_proposals: int
    materialized_decisions: int
    deduplicated_decisions: int
    rejected_decisions: int
    budget_exhausted_decisions: int
    waiting_dependencies: int
    ready: int
    running: int
    completed: int
    blocked: int
    exhausted: int
    failed: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if name != "schema_version" and value is not None:
                _nonnegative(value, f"AdaptiveObservationCounts.{name}")
        if (
            self.visible_nodes > self.total_nodes
            or self.visible_edges > self.total_edges
        ):
            raise SchemaValidationError("adaptive visible counts exceed totals")
        if self.pending_proposals > self.proposals:
            raise SchemaValidationError("adaptive pending proposals exceed proposals")
        if self.ordinary_node_limit is None:
            if (
                self.handoff_reserve_nodes
                or self.handoff_reserve_used
                or self.handoff_reserve_remaining
            ):
                raise SchemaValidationError(
                    "unbounded adaptive counts cannot retain a finite reserve"
                )
        elif (
            self.handoff_reserve_used + self.handoff_reserve_remaining
            != self.handoff_reserve_nodes
            or self.handoff_reserve_used > self.materialized_nodes
            or self.materialized_nodes
            > self.ordinary_node_limit + self.handoff_reserve_nodes
            or self.handoff_reserve_used
            != max(0, self.materialized_nodes - self.ordinary_node_limit)
        ):
            raise SchemaValidationError("adaptive handoff reserve counts differ")


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveExplorationObservation(StrictModel):
    """Bounded exact read model for one replayed adaptive exploration."""

    schema_version: int = SCHEMA_VERSION
    type: str = ADAPTIVE_EXPLORATION_OBSERVATION_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    configured: bool = True
    state: str = "ready"
    exploration_digest: str
    root_question_digest: str
    root_node_digest: str
    coordinator_policy_digest: str
    revision: int
    lifecycle_state: str
    polling_complete: bool
    nodes_truncated: bool
    proposals_truncated: bool
    counts: AdaptiveObservationCounts
    exploration_budget: AdaptiveExplorationBudget
    total_requested_wall_time_ms: int
    total_requested_tool_calls: int
    total_requested_search_events: int
    total_requested_output_bytes: int
    total_actual_wall_time_ms: int
    total_actual_tool_calls: int
    total_actual_search_events: int
    total_actual_output_bytes: int
    nodes: tuple[AdaptiveNodeObservation, ...]
    edges: tuple[AdaptiveEdgeObservation, ...]
    proposals: tuple[AdaptiveProposalObservation, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != ADAPTIVE_EXPLORATION_OBSERVATION_TYPE:
            raise SchemaValidationError("adaptive exploration observation type changed")
        _authority(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        if self.configured is not True or self.state != "ready":
            raise SchemaValidationError("adaptive observation readiness changed")
        for value, label in (
            (self.exploration_digest, "exploration_digest"),
            (self.root_question_digest, "root_question_digest"),
            (self.root_node_digest, "root_node_digest"),
            (self.coordinator_policy_digest, "coordinator_policy_digest"),
        ):
            _digest(value, f"AdaptiveExplorationObservation.{label}")
        _nonnegative(self.revision, "AdaptiveExplorationObservation.revision")
        if self.lifecycle_state not in {"active", "settled", "waiting"}:
            raise SchemaValidationError("adaptive observation lifecycle is invalid")
        for value, label in (
            (self.polling_complete, "polling_complete"),
            (self.nodes_truncated, "nodes_truncated"),
            (self.proposals_truncated, "proposals_truncated"),
        ):
            if type(value) is not bool:
                raise SchemaValidationError(
                    f"AdaptiveExplorationObservation.{label} must be boolean"
                )
        if type(self.counts) is not AdaptiveObservationCounts:
            raise SchemaValidationError("adaptive observation counts have wrong type")
        if type(self.exploration_budget) is not AdaptiveExplorationBudget:
            raise SchemaValidationError("adaptive exploration budget has wrong type")
        self.exploration_budget.__post_init__()
        reserve = self.exploration_budget.handoff_reserve_nodes or 0
        if self.exploration_budget.max_nodes is None:
            reserve_mismatch = (
                self.counts.ordinary_node_limit is not None
                or self.counts.handoff_reserve_nodes != 0
            )
        else:
            reserve_mismatch = (
                self.counts.ordinary_node_limit is None
                or self.counts.ordinary_node_limit + reserve
                != self.exploration_budget.max_nodes
                or self.counts.handoff_reserve_nodes != reserve
            )
        if reserve_mismatch:
            raise SchemaValidationError(
                "adaptive observed reserve differs from exploration budget"
            )
        for name in (
            "total_requested_wall_time_ms",
            "total_requested_tool_calls",
            "total_requested_search_events",
            "total_requested_output_bytes",
            "total_actual_wall_time_ms",
            "total_actual_tool_calls",
            "total_actual_search_events",
            "total_actual_output_bytes",
        ):
            _nonnegative(getattr(self, name), f"AdaptiveExplorationObservation.{name}")
        node_ranks = tuple(item.creation_rank for item in self.nodes)
        if node_ranks != tuple(sorted(set(node_ranks))):
            raise SchemaValidationError("adaptive observed nodes are not rank ordered")
        edge_ids = tuple(item.edge_digest for item in self.edges)
        if len(edge_ids) != len(set(edge_ids)):
            raise SchemaValidationError("adaptive observed edges repeat identities")
        proposal_ordinals = tuple(item.ordinal for item in self.proposals)
        if proposal_ordinals != tuple(sorted(set(proposal_ordinals))):
            raise SchemaValidationError("adaptive observed proposals are not ordered")


def _edge(
    exploration_digest: str,
    source_node_digest: str,
    target_node_digest: str,
    relation: str,
    *,
    proposal_digest: str | None,
    decision_digest: str | None,
) -> AdaptiveEdgeObservation:
    material = {
        "decision_digest": decision_digest,
        "exploration_digest": exploration_digest,
        "profile": ADAPTIVE_EXPLORATION_EDGE_PROFILE,
        "proposal_digest": proposal_digest,
        "relation": relation,
        "schema_version": SCHEMA_VERSION,
        "source_node_digest": source_node_digest,
        "target_node_digest": target_node_digest,
    }
    return AdaptiveEdgeObservation(
        edge_digest=sha256_digest(canonical_json_bytes(material)),
        exploration_digest=exploration_digest,
        source_node_digest=source_node_digest,
        target_node_digest=target_node_digest,
        relation=relation,
        proposal_digest=proposal_digest,
        decision_digest=decision_digest,
    )


def _node_phase(
    node: AdaptiveNodeSpec,
    *,
    materialized: set[str],
    source_proposal: AdaptiveSuccessorProposal | None,
    source_decision: AdaptiveExpansionDecision | None,
    activation: AdaptiveNodeActivation | None,
    terminal: AdaptiveNodeTerminal | None,
    ready_dependencies: int,
    required_dependencies: int,
) -> str:
    if node.node_digest not in materialized:
        if source_decision is not None:
            return {
                AdaptiveExpansionDisposition.BUDGET_EXHAUSTED: "budget_exhausted",
                AdaptiveExpansionDisposition.DEDUPLICATED: "deduplicated",
                AdaptiveExpansionDisposition.REJECTED: "rejected",
                # A materialized target necessarily belongs to `materialized`.
                AdaptiveExpansionDisposition.MATERIALIZED: "inert",
            }[source_decision.disposition]
        return "proposed" if source_proposal is not None else "inert"
    if terminal is not None:
        return {
            AdaptiveNodeTerminalDisposition.PROGRESS: "completed",
            AdaptiveNodeTerminalDisposition.BLOCKED: "blocked",
            AdaptiveNodeTerminalDisposition.EXHAUSTED: "exhausted",
            AdaptiveNodeTerminalDisposition.FAILED: "failed",
        }[terminal.disposition]
    if activation is not None:
        return "running"
    if ready_dependencies == required_dependencies:
        return "ready"
    return "waiting_dependencies"


def _project(
    state: AdaptiveReplayState,
    *,
    node_limit: int,
) -> AdaptiveExplorationObservation:
    node_by_digest = {item.node_digest: item for item in state.all_nodes}
    proposal_by_target = {
        item.proposed_node_digest: item for item in state.proposals
    }
    decision_by_proposal = {
        item.proposal_digest: item for item in state.decisions
    }
    decision_by_target = {
        proposal.proposed_node_digest: decision_by_proposal[proposal.proposal_digest]
        for proposal in state.proposals
        if proposal.proposal_digest in decision_by_proposal
    }
    activation_by_node = {item.node_digest: item for item in state.activations}
    terminal_by_node = {item.node_digest: item for item in state.node_terminals}
    materialized = {item.node_digest for item in state.materialized_nodes}
    materialized_rank = {
        item.node_digest: rank
        for rank, item in enumerate(state.materialized_nodes)
    }
    reserve_nodes = state.spec.budget.handoff_reserve_nodes or 0
    ordinary_node_limit = (
        None
        if state.spec.budget.max_nodes is None
        else state.spec.budget.max_nodes - reserve_nodes
    )
    terminal_nodes = set(terminal_by_node)

    rank_by_node = {state.root_node.node_digest: 0}
    for proposal in state.proposals:
        rank_by_node[proposal.proposed_node_digest] = proposal.ordinal + 1
    next_rank = len(state.proposals) + 1
    for node in state.all_nodes:
        if node.node_digest not in rank_by_node:
            rank_by_node[node.node_digest] = next_rank
            next_rank += 1

    outgoing_proposals: dict[str, int] = {}
    outgoing_decisions: dict[str, int] = {}
    pending_proposals: dict[str, int] = {}
    for proposal in state.proposals:
        source = proposal.proposer_node_digest
        outgoing_proposals[source] = outgoing_proposals.get(source, 0) + 1
        if proposal.proposal_digest in decision_by_proposal:
            outgoing_decisions[source] = outgoing_decisions.get(source, 0) + 1
        else:
            pending_proposals[source] = pending_proposals.get(source, 0) + 1

    node_observations: list[AdaptiveNodeObservation] = []
    for node in sorted(
        state.all_nodes,
        key=lambda item: rank_by_node[item.node_digest],
    ):
        proposal = proposal_by_target.get(node.node_digest)
        decision = decision_by_target.get(node.node_digest)
        activation = activation_by_node.get(node.node_digest)
        terminal = terminal_by_node.get(node.node_digest)
        prerequisites = {*node.parent_node_digests, *node.dependency_node_digests}
        ready_count = len(prerequisites & terminal_nodes)
        phase = _node_phase(
            node,
            materialized=materialized,
            source_proposal=proposal,
            source_decision=decision,
            activation=activation,
            terminal=terminal,
            ready_dependencies=ready_count,
            required_dependencies=len(prerequisites),
        )
        duplicate = (
            decision.result_node_digest
            if decision is not None
            and decision.disposition is AdaptiveExpansionDisposition.DEDUPLICATED
            else None
        )
        node_observations.append(
            AdaptiveNodeObservation(
                node_digest=node.node_digest,
                exploration_digest=node.exploration_digest,
                node_kind=node.kind.value,
                objective=node.objective,
                display_label=node.display_label,
                expected_output=node.expected_output,
                depth=node.depth,
                creation_rank=rank_by_node[node.node_digest],
                parent_node_digests=node.parent_node_digests,
                dependency_node_digests=node.dependency_node_digests,
                required_dependency_count=len(prerequisites),
                ready_dependency_count=ready_count,
                semantic_dedup_key=node.semantic_dedup_key,
                checker_capability=node.checker_capability,
                checker_identity_digest=node.checker_identity_digest,
                priority=node.priority,
                requested_budget=node.requested_budget,
                materialized=node.node_digest in materialized,
                allocation_pool=(
                    "not_materialized"
                    if node.node_digest not in materialized
                    else "handoff_reserve"
                    if ordinary_node_limit is not None
                    and materialized_rank[node.node_digest] >= ordinary_node_limit
                    else "ordinary"
                ),
                phase=phase,
                source_proposal_digest=(
                    None if proposal is None else proposal.proposal_digest
                ),
                expansion_decision_digest=(
                    None if decision is None else decision.decision_digest
                ),
                expansion_disposition=(
                    None if decision is None else decision.disposition.value
                ),
                duplicate_of_node_digest=duplicate,
                decision_reason_codes=(
                    () if decision is None else decision.reason_codes
                ),
                activation_digest=(
                    None if activation is None else activation.activation_digest
                ),
                campaign_digest=(
                    None if activation is None else activation.node_campaign_digest
                ),
                terminal_digest=(
                    None if terminal is None else terminal.terminal_digest
                ),
                terminal_disposition=(
                    None if terminal is None else terminal.disposition.value
                ),
                actual_wall_time_ms=(
                    None if terminal is None else terminal.actual_wall_time_ms
                ),
                actual_tool_calls=(
                    None if terminal is None else terminal.actual_tool_calls
                ),
                actual_search_events=(
                    None if terminal is None else terminal.actual_search_events
                ),
                actual_output_bytes=(
                    None if terminal is None else terminal.actual_output_bytes
                ),
                check_result_digests=(
                    () if terminal is None else terminal.check_result_digests
                ),
                output_digests=(() if terminal is None else terminal.output_digests),
                outgoing_proposal_count=outgoing_proposals.get(node.node_digest, 0),
                outgoing_decision_count=outgoing_decisions.get(node.node_digest, 0),
                pending_proposal_count=pending_proposals.get(node.node_digest, 0),
            )
        )

    edge_observations: list[AdaptiveEdgeObservation] = []
    for node in state.all_nodes:
        proposal = proposal_by_target.get(node.node_digest)
        decision = decision_by_target.get(node.node_digest)
        proposal_digest = None if proposal is None else proposal.proposal_digest
        decision_digest = None if decision is None else decision.decision_digest
        for parent in node.parent_node_digests:
            edge_observations.append(
                _edge(
                    state.spec.exploration_digest,
                    parent,
                    node.node_digest,
                    "created_by",
                    proposal_digest=proposal_digest,
                    decision_digest=decision_digest,
                )
            )
        dependency_relation = (
            "joins" if node.kind is AdaptiveNodeKind.JOIN else "depends_on"
        )
        for dependency in node.dependency_node_digests:
            edge_observations.append(
                _edge(
                    state.spec.exploration_digest,
                    dependency,
                    node.node_digest,
                    dependency_relation,
                    proposal_digest=proposal_digest,
                    decision_digest=decision_digest,
                )
            )
        if (
            decision is not None
            and decision.disposition is AdaptiveExpansionDisposition.DEDUPLICATED
        ):
            assert decision.result_node_digest is not None
            edge_observations.append(
                _edge(
                    state.spec.exploration_digest,
                    node.node_digest,
                    decision.result_node_digest,
                    "duplicate_of",
                    proposal_digest=proposal_digest,
                    decision_digest=decision_digest,
                )
            )
    edge_observations.sort(
        key=lambda item: (
            item.source_node_digest,
            item.target_node_digest,
            item.relation,
            item.edge_digest,
        )
    )

    proposal_observations = tuple(
        AdaptiveProposalObservation(
            ordinal=proposal.ordinal,
            proposal_digest=proposal.proposal_digest,
            proposer_node_digest=proposal.proposer_node_digest,
            proposer_campaign_digest=proposal.proposer_campaign_digest,
            proposed_node_digest=proposal.proposed_node_digest,
            proposed_node_kind=node_by_digest[proposal.proposed_node_digest].kind.value,
            proposed_display_label=(
                node_by_digest[proposal.proposed_node_digest].display_label
            ),
            rationale=proposal.rationale,
            disposition=(
                "pending"
                if proposal.proposal_digest not in decision_by_proposal
                else decision_by_proposal[proposal.proposal_digest].disposition.value
            ),
            decision_digest=(
                None
                if proposal.proposal_digest not in decision_by_proposal
                else decision_by_proposal[proposal.proposal_digest].decision_digest
            ),
            result_node_digest=(
                None
                if proposal.proposal_digest not in decision_by_proposal
                else decision_by_proposal[proposal.proposal_digest].result_node_digest
            ),
            reason_codes=(
                ()
                if proposal.proposal_digest not in decision_by_proposal
                else decision_by_proposal[proposal.proposal_digest].reason_codes
            ),
        )
        for proposal in state.proposals
    )

    visible_nodes = tuple(node_observations[:node_limit])
    visible_ids = {item.node_digest for item in visible_nodes}
    visible_edges = tuple(
        item
        for item in edge_observations
        if item.source_node_digest in visible_ids
        and item.target_node_digest in visible_ids
    )
    visible_proposals = proposal_observations[:node_limit]
    phase_counts = {
        phase: sum(item.phase == phase for item in node_observations)
        for phase in _NODE_PHASES
    }
    disposition_counts = {
        disposition.value: sum(
            item.disposition == disposition.value for item in proposal_observations
        )
        for disposition in AdaptiveExpansionDisposition
    }
    counts = AdaptiveObservationCounts(
        total_nodes=len(node_observations),
        visible_nodes=len(visible_nodes),
        materialized_nodes=len(state.materialized_nodes),
        ordinary_node_limit=ordinary_node_limit,
        handoff_reserve_nodes=reserve_nodes,
        handoff_reserve_used=state.handoff_reserve_used,
        handoff_reserve_remaining=reserve_nodes - state.handoff_reserve_used,
        total_edges=len(edge_observations),
        visible_edges=len(visible_edges),
        proposals=len(proposal_observations),
        pending_proposals=len(state.pending_proposals),
        materialized_decisions=disposition_counts["materialized"],
        deduplicated_decisions=disposition_counts["deduplicated"],
        rejected_decisions=disposition_counts["rejected"],
        budget_exhausted_decisions=disposition_counts["budget_exhausted"],
        waiting_dependencies=phase_counts["waiting_dependencies"],
        ready=phase_counts["ready"],
        running=phase_counts["running"],
        completed=phase_counts["completed"],
        blocked=phase_counts["blocked"],
        exhausted=phase_counts["exhausted"],
        failed=phase_counts["failed"],
    )
    locally_settled = (
        not state.pending_proposals
        and not state.active_node_digests
        and set(materialized) == terminal_nodes
    )
    if locally_settled:
        lifecycle_state = "settled"
    elif state.active_node_digests:
        lifecycle_state = "active"
    else:
        lifecycle_state = "waiting"
    # Adaptive v1 has no durable exploration-terminal record.  An empty live
    # frontier is therefore quiescence, not immutable closure: a coordinator
    # may still append a checked successor after this read.  Keeping polling
    # live is essential when the node and its proposal are committed in two
    # crash-safe journal writes, and avoids deriving authority from absence.
    polling_complete = False
    revision = (
        1
        + len(state.all_nodes)
        + len(state.proposals)
        + len(state.decisions)
        + len(state.activations)
        + len(state.node_terminals)
    )
    return AdaptiveExplorationObservation(
        exploration_digest=state.spec.exploration_digest,
        root_question_digest=state.spec.root_question_digest,
        root_node_digest=state.root_node.node_digest,
        coordinator_policy_digest=state.spec.coordinator_policy_digest,
        revision=revision,
        lifecycle_state=lifecycle_state,
        polling_complete=polling_complete,
        nodes_truncated=len(visible_nodes) != len(node_observations),
        proposals_truncated=len(visible_proposals) != len(proposal_observations),
        counts=counts,
        exploration_budget=state.spec.budget,
        total_requested_wall_time_ms=state.total_requested_wall_time_ms,
        total_requested_tool_calls=state.total_requested_tool_calls,
        total_requested_search_events=state.total_requested_search_events,
        total_requested_output_bytes=state.total_requested_output_bytes,
        total_actual_wall_time_ms=state.total_actual_wall_time_ms,
        total_actual_tool_calls=state.total_actual_tool_calls,
        total_actual_search_events=state.total_actual_search_events,
        total_actual_output_bytes=state.total_actual_output_bytes,
        nodes=visible_nodes,
        edges=visible_edges,
        proposals=tuple(visible_proposals),
    )


class AdaptiveExplorationObserver:
    """Read-only replay adapter used by the local research web UI."""

    interface_version: ClassVar[str] = (
        "proofgraph.research.adaptive-exploration-observer/1"
    )

    def __init__(
        self,
        journal: AdaptiveJournal,
        *,
        exploration_digest: str,
        node_limit: int = DEFAULT_ADAPTIVE_OBSERVATION_NODE_LIMIT,
    ) -> None:
        if type(journal) is not AdaptiveJournal:
            raise TypeError("adaptive observer requires an exact AdaptiveJournal")
        try:
            self.exploration_digest = validate_digest(exploration_digest)
        except (TypeError, ValueError) as exc:
            raise AdaptiveObservationError(
                "adaptive observer exploration digest is invalid"
            ) from exc
        if (
            type(node_limit) is not int
            or not 1 <= node_limit <= MAX_ADAPTIVE_OBSERVATION_NODE_LIMIT
        ):
            raise AdaptiveObservationError("adaptive observation node limit is invalid")
        self.journal = journal
        self.node_limit = node_limit

    def snapshot(self) -> AdaptiveExplorationObservation:
        try:
            state = self.journal.resume(self.exploration_digest)
            return _project(state, node_limit=self.node_limit)
        except (
            AdaptiveReplayIntegrityError,
            TypeError,
            ValueError,
            SchemaValidationError,
        ) as exc:
            raise AdaptiveObservationError(
                "durable adaptive exploration cannot be observed"
            ) from exc


resolve_strict_model_annotations(
    AdaptiveNodeObservation,
    AdaptiveEdgeObservation,
    AdaptiveProposalObservation,
    AdaptiveObservationCounts,
    AdaptiveExplorationObservation,
)


__all__ = [
    "ADAPTIVE_EXPLORATION_EDGE_PROFILE",
    "ADAPTIVE_EXPLORATION_OBSERVATION_TYPE",
    "AdaptiveEdgeObservation",
    "AdaptiveExplorationObservation",
    "AdaptiveExplorationObserver",
    "AdaptiveNodeObservation",
    "AdaptiveObservationCounts",
    "AdaptiveObservationError",
    "AdaptiveProposalObservation",
    "DEFAULT_ADAPTIVE_OBSERVATION_NODE_LIMIT",
    "MAX_ADAPTIVE_OBSERVATION_NODE_LIMIT",
]
