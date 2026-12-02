"""Immutable, authority-inert records for adaptive research exploration.

This module defines only the durable control-plane facts needed to grow a
research DAG.  A successor proposal is untrusted research material until a
coordinator records an expansion decision; even a materialized node creates no
proof authority, claim status, or closure.  The pure reducer is the source of
truth for ordering, provenance, graph, deduplication, and budget invariants.

The journal is intentionally a thin adapter over :class:`SQLiteLedger`.  It
stores exact canonical records and rebuilds all state through the reducer.  It
does not add mutable tables or a second source of truth.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import re
from typing import ClassVar, TypeVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.errors import IntegrityError
from proofgraph.ledger import CanonicalRecord, SQLiteLedger
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from ._schema_cache import resolve_strict_model_annotations
from ._validation import require_digest as _digest
from ._validation import require_optional_digest as _optional_digest


ADAPTIVE_EXPLORATION_SPEC_RECORD_KIND = "AdaptiveExplorationSpec"
ADAPTIVE_NODE_SPEC_RECORD_KIND = "AdaptiveNodeSpec"
ADAPTIVE_SUCCESSOR_PROPOSAL_RECORD_KIND = "AdaptiveSuccessorProposal"
ADAPTIVE_EXPANSION_DECISION_RECORD_KIND = "AdaptiveExpansionDecision"
ADAPTIVE_NODE_ACTIVATION_RECORD_KIND = "AdaptiveNodeActivation"
ADAPTIVE_NODE_TERMINAL_RECORD_KIND = "AdaptiveNodeTerminal"

ADAPTIVE_EXPLORATION_SPEC_PROFILE = "proofgraph.research.adaptive.exploration-spec/1"
ADAPTIVE_NODE_SPEC_PROFILE = "proofgraph.research.adaptive.node-spec/1"
ADAPTIVE_SUCCESSOR_PROPOSAL_PROFILE = (
    "proofgraph.research.adaptive.successor-proposal/1"
)
ADAPTIVE_RETRY_PROPOSAL_PROFILE = "proofgraph.research.adaptive.operational-retry-proposal/1"
ADAPTIVE_EXPANSION_DECISION_PROFILE = (
    "proofgraph.research.adaptive.expansion-decision/1"
)
ADAPTIVE_NODE_ACTIVATION_PROFILE = "proofgraph.research.adaptive.node-activation/1"
ADAPTIVE_NODE_TERMINAL_PROFILE = "proofgraph.research.adaptive.node-terminal/1"

MAX_ADAPTIVE_NODES = 100_000
MAX_ADAPTIVE_DEPTH = 1_024
MAX_ADAPTIVE_CHILDREN = 10_000
MAX_ADAPTIVE_REFERENCES = 10_000
MAX_ADAPTIVE_REASON_CODES = 256
MAX_ADAPTIVE_OBJECTIVE_BYTES = 64 * 1024
MAX_ADAPTIVE_EXPECTED_OUTPUT_BYTES = 32 * 1024
MAX_ADAPTIVE_RATIONALE_BYTES = 64 * 1024
MAX_ADAPTIVE_DISPLAY_LABEL_BYTES = 1_024
MAX_ADAPTIVE_NODE_WALL_TIME_MS = 30 * 24 * 60 * 60 * 1000
MAX_ADAPTIVE_NODE_TOOL_CALLS = 10_000_000
MAX_ADAPTIVE_NODE_SEARCH_EVENTS = 1_000_000
MAX_ADAPTIVE_NODE_OUTPUT_BYTES = 1 << 40
MAX_ADAPTIVE_AGGREGATE_WALL_TIME_MS = (
    MAX_ADAPTIVE_NODES * MAX_ADAPTIVE_NODE_WALL_TIME_MS
)
MAX_ADAPTIVE_AGGREGATE_TOOL_CALLS = (
    MAX_ADAPTIVE_NODES * MAX_ADAPTIVE_NODE_TOOL_CALLS
)
MAX_ADAPTIVE_AGGREGATE_SEARCH_EVENTS = (
    MAX_ADAPTIVE_NODES * MAX_ADAPTIVE_NODE_SEARCH_EVENTS
)
MAX_ADAPTIVE_AGGREGATE_OUTPUT_BYTES = (
    MAX_ADAPTIVE_NODES * MAX_ADAPTIVE_NODE_OUTPUT_BYTES
)

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")


class AdaptiveReplayIntegrityError(IntegrityError):
    """Adaptive records do not replay as one valid exploration."""


class AdaptiveNodeKind(str, Enum):
    ROOT = "root"
    DEEPEN = "deepen"
    ALTERNATIVE = "alternative"
    COUNTEREXAMPLE = "counterexample"
    VERIFY = "verify"
    REPAIR = "repair"
    ASSUMPTION_ANALYSIS = "assumption_analysis"
    LITERATURE = "literature"
    FORMALIZE = "formalize"
    GENERALIZE = "generalize"
    SYNTHESIZE = "synthesize"
    JOIN = "join"
    CONTINUE_RESEARCH = "continue_research"


class AdaptiveExpansionDisposition(str, Enum):
    MATERIALIZED = "materialized"
    DEDUPLICATED = "deduplicated"
    REJECTED = "rejected"
    BUDGET_EXHAUSTED = "budget_exhausted"


class AdaptiveNodeTerminalDisposition(str, Enum):
    PROGRESS = "progress"
    BLOCKED = "blocked"
    EXHAUSTED = "exhausted"
    FAILED = "failed"


def _fail(message: str) -> None:
    raise SchemaValidationError(message)


def _bounded_int(
    value: object,
    label: str,
    maximum: int,
    *,
    positive: bool = False,
) -> int:
    minimum = 1 if positive else 0
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a lowercase adaptive token")
    return value


def _text(value: object, label: str, maximum_bytes: int) -> str:
    if type(value) is not str or not value or value.strip() != value:
        _fail(f"{label} must be nonempty trimmed text")
    if "\x00" in value:
        _fail(f"{label} cannot contain NUL")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise SchemaValidationError(f"{label} must be Unicode text") from exc
    if size > maximum_bytes:
        _fail(f"{label} exceeds its byte cap")
    return value


def _sorted_digests(
    values: tuple[str, ...],
    label: str,
    *,
    maximum: int = MAX_ADAPTIVE_REFERENCES,
    nonempty: bool = False,
) -> None:
    if type(values) is not tuple or len(values) > maximum:
        _fail(f"{label} must be a bounded tuple")
    if nonempty and not values:
        _fail(f"{label} cannot be empty")
    for index, value in enumerate(values):
        _digest(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _sorted_tokens(
    values: tuple[str, ...],
    label: str,
    *,
    nonempty: bool = True,
) -> None:
    if type(values) is not tuple or len(values) > MAX_ADAPTIVE_REASON_CODES:
        _fail(f"{label} must be a bounded tuple")
    if nonempty and not values:
        _fail(f"{label} cannot be empty")
    for index, value in enumerate(values):
        _token(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _authority_constants(
    *,
    profile: object,
    expected_profile: str,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if profile != expected_profile or authority_effect != NO_AUTHORITY:
        _fail("adaptive record authority/profile constants changed")
    if type(closure_created) is not bool or closure_created:
        _fail("adaptive records cannot create closure")
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        _fail("adaptive records cannot create authoritative claim status")


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeBudget(StrictModel):
    """Requested resource envelope for one dynamically created node."""

    schema_version: int = SCHEMA_VERSION
    max_wall_time_ms: int
    max_tool_calls: int
    max_search_events: int
    max_output_bytes: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _bounded_int(
            self.max_wall_time_ms,
            "AdaptiveNodeBudget.max_wall_time_ms",
            MAX_ADAPTIVE_NODE_WALL_TIME_MS,
            positive=True,
        )
        _bounded_int(
            self.max_tool_calls,
            "AdaptiveNodeBudget.max_tool_calls",
            MAX_ADAPTIVE_NODE_TOOL_CALLS,
        )
        _bounded_int(
            self.max_search_events,
            "AdaptiveNodeBudget.max_search_events",
            MAX_ADAPTIVE_NODE_SEARCH_EVENTS,
        )
        _bounded_int(
            self.max_output_bytes,
            "AdaptiveNodeBudget.max_output_bytes",
            MAX_ADAPTIVE_NODE_OUTPUT_BYTES,
            positive=True,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveExplorationBudget(StrictModel):
    """Immutable graph-wide controls for one adaptive exploration.

    The aggregate fields are all present for a legacy finite exploration or
    all absent for a deadline-governed exploration.  Absence is not an
    infinite integer encoded on the wire: :class:`StrictModel` omits optional
    ``None`` fields, preserving the exact bytes and digests of existing finite
    records while giving new campaigns no configured node/aggregate ceiling.
    Structural decoder bounds remain independent denial-of-service guards.
    """

    schema_version: int = SCHEMA_VERSION
    max_nodes: int | None = None
    max_depth: int | None = None
    max_children_per_node: int
    max_concurrent_nodes: int
    max_total_requested_wall_time_ms: int | None = None
    max_total_requested_tool_calls: int | None = None
    max_total_requested_search_events: int | None = None
    max_total_requested_output_bytes: int | None = None
    handoff_reserve_nodes: int | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.max_nodes is not None:
            _bounded_int(
                self.max_nodes,
                "AdaptiveExplorationBudget.max_nodes",
                MAX_ADAPTIVE_NODES,
                positive=True,
            )
        if self.max_depth is not None:
            _bounded_int(
                self.max_depth,
                "AdaptiveExplorationBudget.max_depth",
                MAX_ADAPTIVE_DEPTH,
            )
        _bounded_int(
            self.max_children_per_node,
            "AdaptiveExplorationBudget.max_children_per_node",
            MAX_ADAPTIVE_CHILDREN,
            positive=True,
        )
        _bounded_int(
            self.max_concurrent_nodes,
            "AdaptiveExplorationBudget.max_concurrent_nodes",
            MAX_ADAPTIVE_NODES,
            positive=True,
        )
        if (
            self.max_nodes is not None
            and self.max_concurrent_nodes > self.max_nodes
        ):
            _fail("AdaptiveExplorationBudget concurrency exceeds max_nodes")
        aggregate_fields = (
            (
                self.max_total_requested_wall_time_ms,
                "AdaptiveExplorationBudget.max_total_requested_wall_time_ms",
                MAX_ADAPTIVE_AGGREGATE_WALL_TIME_MS,
                True,
            ),
            (
                self.max_total_requested_tool_calls,
                "AdaptiveExplorationBudget.max_total_requested_tool_calls",
                MAX_ADAPTIVE_AGGREGATE_TOOL_CALLS,
                False,
            ),
            (
                self.max_total_requested_search_events,
                "AdaptiveExplorationBudget.max_total_requested_search_events",
                MAX_ADAPTIVE_AGGREGATE_SEARCH_EVENTS,
                False,
            ),
            (
                self.max_total_requested_output_bytes,
                "AdaptiveExplorationBudget.max_total_requested_output_bytes",
                MAX_ADAPTIVE_AGGREGATE_OUTPUT_BYTES,
                True,
            ),
        )
        for value, label, maximum, positive in aggregate_fields:
            if value is not None:
                _bounded_int(value, label, maximum, positive=positive)
        aggregate_presence = tuple(
            value is not None
            for value, _label, _maximum, _positive in aggregate_fields
        )
        if any(aggregate_presence) != all(aggregate_presence):
            _fail(
                "AdaptiveExplorationBudget aggregate ceilings must be all "
                "present or absent"
            )
        if (self.max_nodes is None) != (not any(aggregate_presence)):
            _fail(
                "AdaptiveExplorationBudget node and aggregate ceilings must be "
                "finite together or absent together"
            )
        if self.handoff_reserve_nodes is not None:
            if self.max_nodes is None:
                _fail(
                    "AdaptiveExplorationBudget handoff reserve requires finite max_nodes"
                )
            _bounded_int(
                self.handoff_reserve_nodes,
                "AdaptiveExplorationBudget.handoff_reserve_nodes",
                MAX_ADAPTIVE_NODES,
                positive=True,
            )
            if self.handoff_reserve_nodes >= self.max_nodes:
                _fail(
                    "AdaptiveExplorationBudget handoff reserve must be smaller "
                    "than max_nodes"
                )
            if (
                self.max_nodes - self.handoff_reserve_nodes
                < self.max_concurrent_nodes
            ):
                _fail(
                    "AdaptiveExplorationBudget handoff reserve leaves fewer "
                    "ordinary nodes than max_concurrent_nodes"
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveExplorationSpec(StrictModel):
    """Immutable identity and budgets for one adaptive research DAG."""

    IDENTITY_FIELD: ClassVar[str] = "exploration_digest"

    schema_version: int = SCHEMA_VERSION
    exploration_digest: str = ""
    root_question_digest: str
    coordinator_policy_digest: str
    budget: AdaptiveExplorationBudget
    profile: str = ADAPTIVE_EXPLORATION_SPEC_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(
            self.exploration_digest,
            "AdaptiveExplorationSpec.exploration_digest",
            draft=True,
        )
        _digest(
            self.root_question_digest,
            "AdaptiveExplorationSpec.root_question_digest",
        )
        _digest(
            self.coordinator_policy_digest,
            "AdaptiveExplorationSpec.coordinator_policy_digest",
        )
        if type(self.budget) is not AdaptiveExplorationBudget:
            _fail("AdaptiveExplorationSpec.budget has wrong type")
        self.budget.__post_init__()
        _authority_constants(
            profile=self.profile,
            expected_profile=ADAPTIVE_EXPLORATION_SPEC_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeSpec(StrictModel):
    """One immutable root or proposed successor in the exploration DAG."""

    IDENTITY_FIELD: ClassVar[str] = "node_digest"

    schema_version: int = SCHEMA_VERSION
    node_digest: str = ""
    exploration_digest: str
    root_node_digest: str | None = None
    parent_node_digests: tuple[str, ...]
    dependency_node_digests: tuple[str, ...]
    depth: int
    semantic_dedup_key: str
    objective: str
    display_label: str
    kind: AdaptiveNodeKind
    expected_output: str
    checker_capability: str
    checker_identity_digest: str | None = None
    priority: int
    requested_budget: AdaptiveNodeBudget
    profile: str = ADAPTIVE_NODE_SPEC_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.node_digest, "AdaptiveNodeSpec.node_digest", draft=True)
        _digest(self.exploration_digest, "AdaptiveNodeSpec.exploration_digest")
        _optional_digest(self.root_node_digest, "AdaptiveNodeSpec.root_node_digest")
        _sorted_digests(
            self.parent_node_digests,
            "AdaptiveNodeSpec.parent_node_digests",
        )
        _sorted_digests(
            self.dependency_node_digests,
            "AdaptiveNodeSpec.dependency_node_digests",
        )
        _bounded_int(self.depth, "AdaptiveNodeSpec.depth", MAX_ADAPTIVE_DEPTH)
        _digest(
            self.semantic_dedup_key,
            "AdaptiveNodeSpec.semantic_dedup_key",
        )
        _text(
            self.objective,
            "AdaptiveNodeSpec.objective",
            MAX_ADAPTIVE_OBJECTIVE_BYTES,
        )
        _text(
            self.display_label,
            "AdaptiveNodeSpec.display_label",
            MAX_ADAPTIVE_DISPLAY_LABEL_BYTES,
        )
        if type(self.kind) is not AdaptiveNodeKind:
            _fail("AdaptiveNodeSpec.kind has wrong type")
        _text(
            self.expected_output,
            "AdaptiveNodeSpec.expected_output",
            MAX_ADAPTIVE_EXPECTED_OUTPUT_BYTES,
        )
        _token(
            self.checker_capability,
            "AdaptiveNodeSpec.checker_capability",
        )
        _optional_digest(
            self.checker_identity_digest,
            "AdaptiveNodeSpec.checker_identity_digest",
        )
        _bounded_int(self.priority, "AdaptiveNodeSpec.priority", 1_000)
        if type(self.requested_budget) is not AdaptiveNodeBudget:
            _fail("AdaptiveNodeSpec.requested_budget has wrong type")
        self.requested_budget.__post_init__()

        is_root = self.root_node_digest is None
        if is_root:
            if (
                self.kind is not AdaptiveNodeKind.ROOT
                or self.depth != 0
                or self.parent_node_digests
                or self.dependency_node_digests
            ):
                _fail("adaptive root node has invalid kind, depth, or references")
        elif self.kind is AdaptiveNodeKind.ROOT:
            _fail("non-root adaptive node cannot use the root kind")
        elif self.depth == 0 or not self.parent_node_digests:
            _fail("non-root adaptive node requires parents and positive depth")

        if self.node_digest:
            references = {
                *self.parent_node_digests,
                *self.dependency_node_digests,
            }
            if self.node_digest in references or self.root_node_digest == self.node_digest:
                _fail("AdaptiveNodeSpec cannot reference itself")
        _authority_constants(
            profile=self.profile,
            expected_profile=ADAPTIVE_NODE_SPEC_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveSuccessorProposal(StrictModel):
    """Checked proposal to expand one terminal adaptive node."""

    IDENTITY_FIELD: ClassVar[str] = "proposal_digest"

    schema_version: int = SCHEMA_VERSION
    proposal_digest: str = ""
    exploration_digest: str
    ordinal: int
    previous_proposal_digest: str | None = None
    proposer_campaign_digest: str
    proposer_node_digest: str
    proposer_node_terminal_digest: str
    proposer_step_terminal_digest: str | None
    proposer_input_digests: tuple[str, ...]
    proposal_check_digest: str
    proposed_node_digest: str
    rationale: str
    profile: str = ADAPTIVE_SUCCESSOR_PROPOSAL_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "proposal_digest",
            "exploration_digest",
            "proposer_campaign_digest",
            "proposer_node_digest",
            "proposer_node_terminal_digest",
            "proposal_check_digest",
            "proposed_node_digest",
        ):
            _digest(
                getattr(self, name),
                f"AdaptiveSuccessorProposal.{name}",
                draft=name == "proposal_digest",
            )
        if self.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE:
            _optional_digest(self.proposer_step_terminal_digest, "retry proposer step terminal")
        else:
            _digest(self.proposer_step_terminal_digest, "proposer step terminal")
        _optional_digest(
            self.previous_proposal_digest,
            "AdaptiveSuccessorProposal.previous_proposal_digest",
        )
        _bounded_int(
            self.ordinal,
            "AdaptiveSuccessorProposal.ordinal",
            MAX_ADAPTIVE_NODES * MAX_ADAPTIVE_CHILDREN,
        )
        _sorted_digests(
            self.proposer_input_digests,
            "AdaptiveSuccessorProposal.proposer_input_digests",
            nonempty=True,
        )
        _text(
            self.rationale,
            "AdaptiveSuccessorProposal.rationale",
            MAX_ADAPTIVE_RATIONALE_BYTES,
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=(ADAPTIVE_RETRY_PROPOSAL_PROFILE if self.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE
                              else ADAPTIVE_SUCCESSOR_PROPOSAL_PROFILE),
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveExpansionDecision(StrictModel):
    """Coordinator disposition for exactly one successor proposal."""

    IDENTITY_FIELD: ClassVar[str] = "decision_digest"

    schema_version: int = SCHEMA_VERSION
    decision_digest: str = ""
    exploration_digest: str
    ordinal: int
    previous_decision_digest: str | None = None
    proposal_digest: str
    disposition: AdaptiveExpansionDisposition
    result_node_digest: str | None = None
    coordinator_identity_digest: str
    reason_codes: tuple[str, ...]
    profile: str = ADAPTIVE_EXPANSION_DECISION_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "decision_digest",
            "exploration_digest",
            "proposal_digest",
            "coordinator_identity_digest",
        ):
            _digest(
                getattr(self, name),
                f"AdaptiveExpansionDecision.{name}",
                draft=name == "decision_digest",
            )
        _optional_digest(
            self.previous_decision_digest,
            "AdaptiveExpansionDecision.previous_decision_digest",
        )
        _optional_digest(
            self.result_node_digest,
            "AdaptiveExpansionDecision.result_node_digest",
        )
        _bounded_int(
            self.ordinal,
            "AdaptiveExpansionDecision.ordinal",
            MAX_ADAPTIVE_NODES * MAX_ADAPTIVE_CHILDREN,
        )
        if type(self.disposition) is not AdaptiveExpansionDisposition:
            _fail("AdaptiveExpansionDecision.disposition has wrong type")
        has_result = self.result_node_digest is not None
        expects_result = self.disposition in {
            AdaptiveExpansionDisposition.MATERIALIZED,
            AdaptiveExpansionDisposition.DEDUPLICATED,
        }
        if has_result != expects_result:
            _fail("AdaptiveExpansionDecision result differs from disposition")
        _sorted_tokens(
            self.reason_codes,
            "AdaptiveExpansionDecision.reason_codes",
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=ADAPTIVE_EXPANSION_DECISION_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptivePrerequisiteTerminal(StrictModel):
    """Exact completed campaign terminal used to activate a successor."""

    schema_version: int = SCHEMA_VERSION
    node_digest: str
    campaign_digest: str
    campaign_terminal_digest: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.node_digest, "AdaptivePrerequisiteTerminal.node_digest")
        _digest(
            self.campaign_digest,
            "AdaptivePrerequisiteTerminal.campaign_digest",
        )
        _digest(
            self.campaign_terminal_digest,
            "AdaptivePrerequisiteTerminal.campaign_terminal_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeActivation(StrictModel):
    """Binds a materialized node to a campaign and exact prerequisites."""

    IDENTITY_FIELD: ClassVar[str] = "activation_digest"

    schema_version: int = SCHEMA_VERSION
    activation_digest: str = ""
    exploration_digest: str
    ordinal: int
    previous_activation_digest: str | None = None
    node_digest: str
    node_campaign_digest: str
    prerequisite_terminals: tuple[AdaptivePrerequisiteTerminal, ...]
    profile: str = ADAPTIVE_NODE_ACTIVATION_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "activation_digest",
            "exploration_digest",
            "node_digest",
            "node_campaign_digest",
        ):
            _digest(
                getattr(self, name),
                f"AdaptiveNodeActivation.{name}",
                draft=name == "activation_digest",
            )
        _optional_digest(
            self.previous_activation_digest,
            "AdaptiveNodeActivation.previous_activation_digest",
        )
        _bounded_int(
            self.ordinal,
            "AdaptiveNodeActivation.ordinal",
            MAX_ADAPTIVE_NODES,
        )
        if type(self.prerequisite_terminals) is not tuple:
            _fail("AdaptiveNodeActivation.prerequisite_terminals must be a tuple")
        if len(self.prerequisite_terminals) > MAX_ADAPTIVE_REFERENCES:
            _fail("AdaptiveNodeActivation prerequisite count exceeds its cap")
        identities: list[str] = []
        for item in self.prerequisite_terminals:
            if type(item) is not AdaptivePrerequisiteTerminal:
                _fail("AdaptiveNodeActivation prerequisite has wrong type")
            item.__post_init__()
            identities.append(item.node_digest)
        if identities != sorted(set(identities)):
            _fail(
                "AdaptiveNodeActivation prerequisites must be node-sorted and unique"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=ADAPTIVE_NODE_ACTIVATION_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveNodeTerminal(StrictModel):
    """Checked terminal facts for one activated adaptive node.

    Successor proposals are deliberately not embedded here.  This record is
    persisted first; proposals subsequently bind its digest and the exact
    underlying research-step terminal without creating a digest cycle.
    """

    IDENTITY_FIELD: ClassVar[str] = "terminal_digest"

    schema_version: int = SCHEMA_VERSION
    terminal_digest: str = ""
    exploration_digest: str
    ordinal: int
    previous_terminal_digest: str | None = None
    node_digest: str
    activation_digest: str
    campaign_digest: str
    campaign_terminal_digest: str
    final_step_terminal_digest: str | None = None
    checked_packet_digest: str | None = None
    check_result_digests: tuple[str, ...]
    output_digests: tuple[str, ...]
    disposition: AdaptiveNodeTerminalDisposition
    actual_wall_time_ms: int
    actual_tool_calls: int
    actual_search_events: int
    actual_output_bytes: int
    profile: str = ADAPTIVE_NODE_TERMINAL_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "terminal_digest",
            "exploration_digest",
            "node_digest",
            "activation_digest",
            "campaign_digest",
            "campaign_terminal_digest",
        ):
            _digest(
                getattr(self, name),
                f"AdaptiveNodeTerminal.{name}",
                draft=name == "terminal_digest",
            )
        _optional_digest(
            self.previous_terminal_digest,
            "AdaptiveNodeTerminal.previous_terminal_digest",
        )
        _optional_digest(
            self.final_step_terminal_digest,
            "AdaptiveNodeTerminal.final_step_terminal_digest",
        )
        _optional_digest(
            self.checked_packet_digest,
            "AdaptiveNodeTerminal.checked_packet_digest",
        )
        _bounded_int(
            self.ordinal,
            "AdaptiveNodeTerminal.ordinal",
            MAX_ADAPTIVE_NODES,
        )
        _sorted_digests(
            self.check_result_digests,
            "AdaptiveNodeTerminal.check_result_digests",
        )
        _sorted_digests(
            self.output_digests,
            "AdaptiveNodeTerminal.output_digests",
        )
        if type(self.disposition) is not AdaptiveNodeTerminalDisposition:
            _fail("AdaptiveNodeTerminal.disposition has wrong type")
        _bounded_int(
            self.actual_wall_time_ms,
            "AdaptiveNodeTerminal.actual_wall_time_ms",
            MAX_ADAPTIVE_NODE_WALL_TIME_MS,
        )
        _bounded_int(
            self.actual_tool_calls,
            "AdaptiveNodeTerminal.actual_tool_calls",
            MAX_ADAPTIVE_NODE_TOOL_CALLS,
        )
        _bounded_int(
            self.actual_search_events,
            "AdaptiveNodeTerminal.actual_search_events",
            MAX_ADAPTIVE_NODE_SEARCH_EVENTS,
        )
        _bounded_int(
            self.actual_output_bytes,
            "AdaptiveNodeTerminal.actual_output_bytes",
            MAX_ADAPTIVE_NODE_OUTPUT_BYTES,
        )
        if (
            self.disposition is AdaptiveNodeTerminalDisposition.PROGRESS
            and self.checked_packet_digest is None
        ):
            _fail("progress terminal requires a checked packet")
        if (
            self.checked_packet_digest is not None
            and self.checked_packet_digest not in self.output_digests
        ):
            _fail("checked packet must be one of the terminal outputs")
        if self.checked_packet_digest is not None and not self.check_result_digests:
            _fail("checked packet requires at least one check result")
        _authority_constants(
            profile=self.profile,
            expected_profile=ADAPTIVE_NODE_TERMINAL_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True)
class AdaptiveReplayState:
    """Deterministic projection reconstructed solely from immutable records."""

    spec: AdaptiveExplorationSpec
    root_node: AdaptiveNodeSpec
    all_nodes: tuple[AdaptiveNodeSpec, ...]
    materialized_nodes: tuple[AdaptiveNodeSpec, ...]
    proposals: tuple[AdaptiveSuccessorProposal, ...]
    decisions: tuple[AdaptiveExpansionDecision, ...]
    pending_proposals: tuple[AdaptiveSuccessorProposal, ...]
    activations: tuple[AdaptiveNodeActivation, ...]
    node_terminals: tuple[AdaptiveNodeTerminal, ...]
    active_node_digests: tuple[str, ...]
    handoff_reserve_used: int
    handoff_reserve_source_counts: tuple[tuple[str, int], ...]
    total_requested_wall_time_ms: int
    total_requested_tool_calls: int
    total_requested_search_events: int
    total_requested_output_bytes: int
    total_actual_wall_time_ms: int
    total_actual_tool_calls: int
    total_actual_search_events: int
    total_actual_output_bytes: int
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False


ModelT = TypeVar("ModelT", bound=StrictModel)


def _record_tuple(
    records: tuple[ModelT, ...],
    model_type: type[ModelT],
    label: str,
) -> tuple[ModelT, ...]:
    if type(records) is not tuple:
        raise AdaptiveReplayIntegrityError(f"{label} must be a tuple")
    identities: set[str] = set()
    identity_field = model_type.IDENTITY_FIELD
    if type(identity_field) is not str:
        raise AdaptiveReplayIntegrityError(f"{label} model has no identity field")
    for record in records:
        if type(record) is not model_type:
            raise AdaptiveReplayIntegrityError(f"{label} contains a wrong record type")
        try:
            record.__post_init__()
            record.require_valid_digest()
        except (TypeError, ValueError) as exc:
            raise AdaptiveReplayIntegrityError(f"{label} contains an invalid record") from exc
        identity = getattr(record, identity_field)
        if identity in identities:
            raise AdaptiveReplayIntegrityError(f"{label} contains duplicate identities")
        identities.add(identity)
    return records


def _ordered_chain(
    records: tuple[ModelT, ...],
    *,
    identity_field: str,
    previous_field: str,
    label: str,
) -> tuple[ModelT, ...]:
    ordered = tuple(sorted(records, key=lambda item: getattr(item, "ordinal")))
    previous: str | None = None
    for ordinal, record in enumerate(ordered):
        if getattr(record, "ordinal") != ordinal:
            raise AdaptiveReplayIntegrityError(f"{label} ordinal chain has a gap")
        if getattr(record, previous_field) != previous:
            raise AdaptiveReplayIntegrityError(f"{label} previous link is invalid")
        previous = getattr(record, identity_field)
    return ordered


def _budget_violations(
    *,
    spec: AdaptiveExplorationSpec,
    proposer: AdaptiveNodeSpec,
    proposed: AdaptiveNodeSpec,
    materialized_count: int,
    child_counts: dict[str, int],
    handoff_reserve_source_counts: dict[str, int],
    requested_wall_time_ms: int,
    requested_tool_calls: int,
    requested_search_events: int,
    requested_output_bytes: int,
) -> tuple[str, ...]:
    budget = spec.budget
    result: list[str] = []
    candidate_count = materialized_count + 1
    if budget.max_nodes is not None and candidate_count > budget.max_nodes:
        result.append("max_nodes")
    elif (
        budget.max_nodes is not None
        and
        budget.handoff_reserve_nodes is not None
        and candidate_count
        > budget.max_nodes - budget.handoff_reserve_nodes
    ):
        # Depth is coordinator-owned and replay-verified from the complete
        # parent/dependency set.  Protect second-generation causal handoffs
        # without trusting a model-selected role label; retain an explicit
        # root-level continuation escape hatch for checked checkpoints.
        reserve_eligible = (
            proposed.depth >= 2
            or proposed.kind is AdaptiveNodeKind.CONTINUE_RESEARCH
        )
        if not reserve_eligible:
            result.append("handoff_capacity_reserved")
        elif handoff_reserve_source_counts.get(proposer.node_digest, 0) >= max(
            1,
            budget.handoff_reserve_nodes - 1,
        ):
            # Keep one slot available to a second causal source.  This is
            # deliberately a per-terminal-proposer limit: a checked handoff
            # may become a new source only after it actually ran.
            result.append("handoff_source_fair_share")
    if budget.max_depth is not None and proposed.depth > budget.max_depth:
        result.append("max_depth")
    if any(
        child_counts.get(parent, 0) + 1 > budget.max_children_per_node
        for parent in proposed.parent_node_digests
    ):
        result.append("max_children_per_node")
    if (
        budget.max_total_requested_wall_time_ms is not None
        and
        requested_wall_time_ms + proposed.requested_budget.max_wall_time_ms
        > budget.max_total_requested_wall_time_ms
    ):
        result.append("max_total_requested_wall_time_ms")
    if (
        budget.max_total_requested_tool_calls is not None
        and
        requested_tool_calls + proposed.requested_budget.max_tool_calls
        > budget.max_total_requested_tool_calls
    ):
        result.append("max_total_requested_tool_calls")
    if (
        budget.max_total_requested_search_events is not None
        and
        requested_search_events + proposed.requested_budget.max_search_events
        > budget.max_total_requested_search_events
    ):
        result.append("max_total_requested_search_events")
    if (
        budget.max_total_requested_output_bytes is not None
        and
        requested_output_bytes + proposed.requested_budget.max_output_bytes
        > budget.max_total_requested_output_bytes
    ):
        result.append("max_total_requested_output_bytes")
    return tuple(sorted(result))


def _uses_handoff_reserve_slot(
    budget: AdaptiveExplorationBudget,
    *,
    materialized_count: int,
) -> bool:
    """Whether the next materialization consumes the optional reserve."""

    reserve = budget.handoff_reserve_nodes
    return (
        reserve is not None
        and budget.max_nodes is not None
        and materialized_count + 1 > budget.max_nodes - reserve
        and materialized_count + 1 <= budget.max_nodes
    )


def adaptive_retry_check_digest(source, terminal, target, coordinator_policy_digest):
    """Operational evidence for a new bounded attempt; never a worker check result."""
    if (terminal.disposition is not AdaptiveNodeTerminalDisposition.FAILED
        or terminal.node_digest != source.node_digest
        or target.kind is not AdaptiveNodeKind.CONTINUE_RESEARCH
        or target.parent_node_digests != (source.node_digest,)
        or target.dependency_node_digests != tuple(sorted({*source.parent_node_digests, *source.dependency_node_digests}))
        or target.objective != source.objective or target.expected_output != source.expected_output
        or target.requested_budget != source.requested_budget or target.checker_capability != source.checker_capability
        or target.checker_identity_digest is None):
        raise AdaptiveReplayIntegrityError("operational retry changed the failed task, prerequisites, budget or profile")
    # Same-profile renewals have a distinct evidence identity. Their admission
    # needs the additional pinned policy opt-in; old cross-profile routes keep
    # their exact check bytes and continue excluding already-tried profiles.
    version = 2 if target.checker_identity_digest == source.checker_identity_digest else 1
    return sha256_digest(canonical_json_bytes({"profile": f"proofgraph.research.adaptive.operational-retry-check/{version}",
        "source_node_digest": source.node_digest, "source_terminal_digest": terminal.terminal_digest,
        "proposed_node_digest": target.node_digest, "coordinator_policy_digest": coordinator_policy_digest}))


def reduce_adaptive_records(
    spec: AdaptiveExplorationSpec,
    nodes: tuple[AdaptiveNodeSpec, ...],
    proposals: tuple[AdaptiveSuccessorProposal, ...],
    decisions: tuple[AdaptiveExpansionDecision, ...],
    activations: tuple[AdaptiveNodeActivation, ...],
    node_terminals: tuple[AdaptiveNodeTerminal, ...],
) -> AdaptiveReplayState:
    """Validate and deterministically fold one adaptive exploration."""

    if type(spec) is not AdaptiveExplorationSpec:
        raise AdaptiveReplayIntegrityError("adaptive exploration spec has wrong type")
    try:
        spec.__post_init__()
        spec.require_valid_digest()
    except (TypeError, ValueError) as exc:
        raise AdaptiveReplayIntegrityError("adaptive exploration spec is invalid") from exc

    node_records = _record_tuple(nodes, AdaptiveNodeSpec, "adaptive nodes")
    proposal_records = _record_tuple(
        proposals,
        AdaptiveSuccessorProposal,
        "adaptive proposals",
    )
    decision_records = _record_tuple(
        decisions,
        AdaptiveExpansionDecision,
        "adaptive decisions",
    )
    activation_records = _record_tuple(
        activations,
        AdaptiveNodeActivation,
        "adaptive activations",
    )
    terminal_records = _record_tuple(
        node_terminals,
        AdaptiveNodeTerminal,
        "adaptive node terminals",
    )

    return _fold_adaptive_records(
        spec, node_records, proposal_records, decision_records, activation_records, terminal_records
    )


def _fold_adaptive_records(
    spec: AdaptiveExplorationSpec,
    node_records: tuple[AdaptiveNodeSpec, ...],
    proposal_records: tuple[AdaptiveSuccessorProposal, ...],
    decision_records: tuple[AdaptiveExpansionDecision, ...],
    activation_records: tuple[AdaptiveNodeActivation, ...],
    terminal_records: tuple[AdaptiveNodeTerminal, ...],
) -> AdaptiveReplayState:
    """Check graph invariants after validating individual record identities."""

    for label, records in (
        ("node", node_records),
        ("proposal", proposal_records),
        ("decision", decision_records),
        ("activation", activation_records),
        ("terminal", terminal_records),
    ):
        if any(item.exploration_digest != spec.exploration_digest for item in records):
            raise AdaptiveReplayIntegrityError(
                f"adaptive {label} crosses exploration identities"
            )

    ordered_proposals = _ordered_chain(
        proposal_records,
        identity_field="proposal_digest",
        previous_field="previous_proposal_digest",
        label="proposal",
    )
    ordered_decisions = _ordered_chain(
        decision_records,
        identity_field="decision_digest",
        previous_field="previous_decision_digest",
        label="decision",
    )
    ordered_activations = _ordered_chain(
        activation_records,
        identity_field="activation_digest",
        previous_field="previous_activation_digest",
        label="activation",
    )
    ordered_terminals = _ordered_chain(
        terminal_records,
        identity_field="terminal_digest",
        previous_field="previous_terminal_digest",
        label="node terminal",
    )

    if len(ordered_decisions) > len(ordered_proposals):
        raise AdaptiveReplayIntegrityError("adaptive decision has no proposal")
    for ordinal, decision in enumerate(ordered_decisions):
        if decision.proposal_digest != ordered_proposals[ordinal].proposal_digest:
            raise AdaptiveReplayIntegrityError(
                "adaptive decisions must resolve the proposal prefix in order"
            )
        if decision.coordinator_identity_digest != spec.coordinator_policy_digest:
            raise AdaptiveReplayIntegrityError(
                "adaptive decision uses another coordinator policy identity"
            )

    node_map = {item.node_digest: item for item in node_records}
    roots = tuple(item for item in node_records if item.root_node_digest is None)
    if len(roots) != 1:
        raise AdaptiveReplayIntegrityError("adaptive exploration requires exactly one root")
    root = roots[0]

    # Root allocation counts toward every aggregate requested budget.
    limits = spec.budget
    if limits.max_depth is not None and root.depth > limits.max_depth:
        raise AdaptiveReplayIntegrityError("adaptive root exceeds max depth")
    requested_wall = root.requested_budget.max_wall_time_ms
    requested_tools = root.requested_budget.max_tool_calls
    requested_search = root.requested_budget.max_search_events
    requested_output = root.requested_budget.max_output_bytes
    if (
        (
            limits.max_total_requested_wall_time_ms is not None
            and requested_wall > limits.max_total_requested_wall_time_ms
        )
        or (
            limits.max_total_requested_tool_calls is not None
            and requested_tools > limits.max_total_requested_tool_calls
        )
        or (
            limits.max_total_requested_search_events is not None
            and requested_search > limits.max_total_requested_search_events
        )
        or (
            limits.max_total_requested_output_bytes is not None
            and requested_output > limits.max_total_requested_output_bytes
        )
    ):
        raise AdaptiveReplayIntegrityError("adaptive root exceeds aggregate budget")

    proposal_targets: set[str] = set()
    for proposal in ordered_proposals:
        if proposal.proposed_node_digest in proposal_targets:
            raise AdaptiveReplayIntegrityError(
                "multiple proposals name the same proposed node"
            )
        proposal_targets.add(proposal.proposed_node_digest)
        if proposal.proposed_node_digest not in node_map:
            raise AdaptiveReplayIntegrityError("adaptive proposal target is missing")

    materialized: dict[str, AdaptiveNodeSpec] = {root.node_digest: root}
    materialized_order: list[AdaptiveNodeSpec] = [root]
    semantic_keys: dict[str, str] = {root.semantic_dedup_key: root.node_digest}
    child_counts: dict[str, int] = {root.node_digest: 0}
    handoff_reserve_source_counts: dict[str, int] = {}

    for ordinal, decision in enumerate(ordered_decisions):
        proposal = ordered_proposals[ordinal]
        proposed = node_map[proposal.proposed_node_digest]
        proposer = materialized.get(proposal.proposer_node_digest)
        if proposer is None:
            raise AdaptiveReplayIntegrityError(
                "adaptive proposal names a non-materialized proposer"
            )
        if proposed.root_node_digest != root.node_digest:
            raise AdaptiveReplayIntegrityError("adaptive child names another root")
        if proposal.proposer_node_digest not in proposed.parent_node_digests:
            raise AdaptiveReplayIntegrityError(
                "adaptive proposed child does not name its proposer as a parent"
            )
        references = {
            *proposed.parent_node_digests,
            *proposed.dependency_node_digests,
        }
        prior_proposed_nodes = {
            ordered_proposals[index].proposed_node_digest
            for index in range(ordinal)
        }
        if not references.issubset({*materialized, *prior_proposed_nodes}):
            raise AdaptiveReplayIntegrityError(
                "adaptive proposed child references a future or unknown node"
            )
        expected_depth = 1 + max(node_map[item].depth for item in references)
        if proposed.depth != expected_depth:
            raise AdaptiveReplayIntegrityError("adaptive proposed child has wrong depth")

        unavailable_prerequisites = references - set(materialized)
        if unavailable_prerequisites:
            if (
                decision.disposition is not AdaptiveExpansionDisposition.REJECTED
                or decision.result_node_digest is not None
                or "prerequisite_not_materialized" not in decision.reason_codes
            ):
                raise AdaptiveReplayIntegrityError(
                    "child with an inert prerequisite was not explicitly rejected"
                )
            continue

        duplicate = semantic_keys.get(proposed.semantic_dedup_key)
        violations = _budget_violations(
            spec=spec,
            proposer=proposer,
            proposed=proposed,
            materialized_count=len(materialized),
            child_counts=child_counts,
            handoff_reserve_source_counts=handoff_reserve_source_counts,
            requested_wall_time_ms=requested_wall,
            requested_tool_calls=requested_tools,
            requested_search_events=requested_search,
            requested_output_bytes=requested_output,
        )
        if duplicate is not None:
            if (
                decision.disposition is not AdaptiveExpansionDisposition.DEDUPLICATED
                or decision.result_node_digest != duplicate
            ):
                raise AdaptiveReplayIntegrityError(
                    "semantic duplicate was not resolved to its existing node"
                )
            continue

        if decision.disposition is AdaptiveExpansionDisposition.DEDUPLICATED:
            raise AdaptiveReplayIntegrityError(
                "deduplicated decision has no existing semantic node"
            )
        if decision.disposition is AdaptiveExpansionDisposition.MATERIALIZED:
            if decision.result_node_digest != proposed.node_digest:
                raise AdaptiveReplayIntegrityError(
                    "materialized decision names another node"
                )
            if violations:
                raise AdaptiveReplayIntegrityError(
                    "materialized decision exceeds adaptive budget"
                )
            uses_handoff_reserve = _uses_handoff_reserve_slot(
                limits,
                materialized_count=len(materialized),
            )
            materialized[proposed.node_digest] = proposed
            materialized_order.append(proposed)
            semantic_keys[proposed.semantic_dedup_key] = proposed.node_digest
            child_counts[proposed.node_digest] = 0
            for parent in proposed.parent_node_digests:
                child_counts[parent] = child_counts.get(parent, 0) + 1
            requested_wall += proposed.requested_budget.max_wall_time_ms
            requested_tools += proposed.requested_budget.max_tool_calls
            requested_search += proposed.requested_budget.max_search_events
            requested_output += proposed.requested_budget.max_output_bytes
            if uses_handoff_reserve:
                handoff_reserve_source_counts[proposal.proposer_node_digest] = (
                    handoff_reserve_source_counts.get(
                        proposal.proposer_node_digest,
                        0,
                    )
                    + 1
                )
        elif decision.disposition is AdaptiveExpansionDisposition.BUDGET_EXHAUSTED:
            if not violations:
                raise AdaptiveReplayIntegrityError(
                    "budget-exhausted decision has no exhausted budget"
                )
            if (
                limits.handoff_reserve_nodes is not None
                and decision.reason_codes != violations
            ):
                raise AdaptiveReplayIntegrityError(
                    "handoff-reserve decision reasons differ from replay"
                )
        elif decision.disposition is not AdaptiveExpansionDisposition.REJECTED:
            raise AdaptiveReplayIntegrityError("unsupported adaptive disposition")

    # Pending proposals form an unresolved suffix.  They still must be valid
    # checked proposals over the current materialized graph, but do not reserve
    # graph-wide budget until the coordinator materializes them.
    for proposal in ordered_proposals[len(ordered_decisions) :]:
        proposed = node_map[proposal.proposed_node_digest]
        if proposal.proposer_node_digest not in materialized:
            raise AdaptiveReplayIntegrityError(
                "pending adaptive proposal has an inert proposer"
            )
        if proposed.root_node_digest != root.node_digest:
            raise AdaptiveReplayIntegrityError("pending child names another root")
        if proposal.proposer_node_digest not in proposed.parent_node_digests:
            raise AdaptiveReplayIntegrityError(
                "pending child omits its proposer parent"
            )
        references = {
            *proposed.parent_node_digests,
            *proposed.dependency_node_digests,
        }
        prior_targets = {
            item.proposed_node_digest
            for item in ordered_proposals[: proposal.ordinal]
        }
        if not references.issubset({*materialized, *prior_targets}):
            raise AdaptiveReplayIntegrityError(
                "pending child references a future or unknown node"
            )
        expected_depth = 1 + max(node_map[item].depth for item in references)
        if proposed.depth != expected_depth:
            raise AdaptiveReplayIntegrityError("pending child has wrong depth")

    activation_map: dict[str, AdaptiveNodeActivation] = {}
    activated_campaigns: set[str] = set()
    for activation in ordered_activations:
        node = materialized.get(activation.node_digest)
        if node is None:
            raise AdaptiveReplayIntegrityError(
                "adaptive activation names a non-materialized node"
            )
        if activation.node_digest in activation_map:
            raise AdaptiveReplayIntegrityError("adaptive node activated more than once")
        if activation.node_campaign_digest in activated_campaigns:
            raise AdaptiveReplayIntegrityError(
                "adaptive campaign is bound to multiple nodes"
            )
        expected_prerequisites = tuple(
            sorted({*node.parent_node_digests, *node.dependency_node_digests})
        )
        actual_prerequisites = tuple(
            item.node_digest for item in activation.prerequisite_terminals
        )
        if actual_prerequisites != expected_prerequisites:
            raise AdaptiveReplayIntegrityError(
                "adaptive activation does not exactly cover prerequisites"
            )
        activation_map[activation.node_digest] = activation
        activated_campaigns.add(activation.node_campaign_digest)

    terminal_map: dict[str, AdaptiveNodeTerminal] = {}
    terminal_by_digest: dict[str, AdaptiveNodeTerminal] = {}
    for terminal in ordered_terminals:
        activation = activation_map.get(terminal.node_digest)
        if activation is None:
            raise AdaptiveReplayIntegrityError(
                "adaptive terminal precedes or lacks activation"
            )
        if terminal.node_digest in terminal_map:
            raise AdaptiveReplayIntegrityError("adaptive node has multiple terminals")
        if (
            terminal.activation_digest != activation.activation_digest
            or terminal.campaign_digest != activation.node_campaign_digest
        ):
            raise AdaptiveReplayIntegrityError(
                "adaptive terminal differs from its activation binding"
            )
        node_budget = materialized[terminal.node_digest].requested_budget
        exceeds_requested_budget = (
            terminal.actual_wall_time_ms > node_budget.max_wall_time_ms
            or terminal.actual_tool_calls > node_budget.max_tool_calls
            or terminal.actual_search_events > node_budget.max_search_events
            or terminal.actual_output_bytes > node_budget.max_output_bytes
        )
        if (
            exceeds_requested_budget
            and terminal.disposition is not AdaptiveNodeTerminalDisposition.FAILED
        ):
            raise AdaptiveReplayIntegrityError(
                "non-failed adaptive terminal exceeds its requested node budget"
            )
        terminal_map[terminal.node_digest] = terminal
        terminal_by_digest[terminal.terminal_digest] = terminal

    # Every activation prerequisite is a completed exact node/campaign pair.
    for activation in ordered_activations:
        for prerequisite in activation.prerequisite_terminals:
            prior_activation = activation_map.get(prerequisite.node_digest)
            prior_terminal = terminal_map.get(prerequisite.node_digest)
            if prior_activation is None or prior_terminal is None:
                raise AdaptiveReplayIntegrityError(
                    "adaptive activation prerequisite is not terminal"
                )
            if (
                prerequisite.campaign_digest != prior_activation.node_campaign_digest
                or prerequisite.campaign_terminal_digest
                != prior_terminal.campaign_terminal_digest
            ):
                raise AdaptiveReplayIntegrityError(
                    "adaptive activation prerequisite terminal binding differs"
                )

    # Checked proposals must come from the exact terminal campaign and final
    # step, and must name bytes present in that terminal's checked packet.
    for proposal in ordered_proposals:
        proposer_terminal = terminal_by_digest.get(
            proposal.proposer_node_terminal_digest
        )
        if proposer_terminal is None:
            raise AdaptiveReplayIntegrityError(
                "adaptive proposal lacks its proposer node terminal"
            )
        if (
            proposer_terminal.node_digest != proposal.proposer_node_digest
            or proposer_terminal.campaign_digest != proposal.proposer_campaign_digest
            or proposer_terminal.final_step_terminal_digest
            != proposal.proposer_step_terminal_digest
        ):
            raise AdaptiveReplayIntegrityError(
                "adaptive proposal provenance differs from proposer terminal"
            )
        if proposal.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE:
            expected = adaptive_retry_check_digest(node_map[proposal.proposer_node_digest], proposer_terminal,
                node_map[proposal.proposed_node_digest], spec.coordinator_policy_digest)
            if proposal.proposal_check_digest != expected or proposal.proposer_input_digests != (proposer_terminal.terminal_digest,):
                raise AdaptiveReplayIntegrityError("operational retry evidence differs from the failed terminal")
            continue
        checked_material = {
            *proposer_terminal.check_result_digests,
            *proposer_terminal.output_digests,
        }
        if proposer_terminal.checked_packet_digest is not None:
            checked_material.add(proposer_terminal.checked_packet_digest)
        if proposal.proposal_check_digest not in proposer_terminal.check_result_digests:
            raise AdaptiveReplayIntegrityError(
                "adaptive proposal check is absent from terminal check results"
            )
        if not set(proposal.proposer_input_digests).issubset(checked_material):
            raise AdaptiveReplayIntegrityError(
                "adaptive proposal input is absent from checked terminal material"
            )

    pending = ordered_proposals[len(ordered_decisions) :]
    if len(pending) > MAX_ADAPTIVE_REFERENCES:
        raise AdaptiveReplayIntegrityError(
            "adaptive pending-proposal count exceeds its replay cap"
        )
    pending_by_proposer: dict[str, int] = {}
    for proposal in pending:
        pending_by_proposer[proposal.proposer_node_digest] = (
            pending_by_proposer.get(proposal.proposer_node_digest, 0) + 1
        )
    if any(
        count > limits.max_children_per_node
        for count in pending_by_proposer.values()
    ):
        raise AdaptiveReplayIntegrityError(
            "adaptive proposer has too many pending successors"
        )

    # The root is the only node allowed to activate without prerequisites.
    if ordered_activations and ordered_activations[0].node_digest != root.node_digest:
        raise AdaptiveReplayIntegrityError("adaptive root must be activated first")

    running = tuple(sorted(set(activation_map) - set(terminal_map)))
    if len(running) > limits.max_concurrent_nodes:
        raise AdaptiveReplayIntegrityError(
            "adaptive active-node count exceeds concurrency budget"
        )

    reserve_used = sum(handoff_reserve_source_counts.values())
    expected_reserve_used = (
        0
        if limits.handoff_reserve_nodes is None
        else max(
            0,
            # A reserve is valid only for a finite exploration budget.
            len(materialized) - (limits.max_nodes - limits.handoff_reserve_nodes),
        )
    )
    if reserve_used != expected_reserve_used:
        raise AdaptiveReplayIntegrityError(
            "adaptive handoff-reserve accounting differs from materialization"
        )

    return AdaptiveReplayState(
        spec=spec,
        root_node=root,
        all_nodes=tuple(sorted(node_records, key=lambda item: item.node_digest)),
        materialized_nodes=tuple(materialized_order),
        proposals=ordered_proposals,
        decisions=ordered_decisions,
        pending_proposals=pending,
        activations=ordered_activations,
        node_terminals=ordered_terminals,
        active_node_digests=running,
        handoff_reserve_used=reserve_used,
        handoff_reserve_source_counts=tuple(
            sorted(handoff_reserve_source_counts.items())
        ),
        total_requested_wall_time_ms=requested_wall,
        total_requested_tool_calls=requested_tools,
        total_requested_search_events=requested_search,
        total_requested_output_bytes=requested_output,
        total_actual_wall_time_ms=sum(item.actual_wall_time_ms for item in ordered_terminals),
        total_actual_tool_calls=sum(item.actual_tool_calls for item in ordered_terminals),
        total_actual_search_events=sum(
            item.actual_search_events for item in ordered_terminals
        ),
        total_actual_output_bytes=sum(item.actual_output_bytes for item in ordered_terminals),
    )


class AdaptiveJournal:
    """Append/load/resume adapter for adaptive records in a SQLite ledger."""

    interface_version: ClassVar[str] = "proofgraph.research.adaptive-journal/1"

    def __init__(self, ledger: SQLiteLedger) -> None:
        if type(ledger) is not SQLiteLedger:
            raise TypeError("AdaptiveJournal requires an exact SQLiteLedger")
        self.ledger = ledger

    def append_exploration(
        self,
        spec: AdaptiveExplorationSpec,
    ) -> AdaptiveExplorationSpec:
        self._require_model(spec, AdaptiveExplorationSpec)
        return self._append(
            ADAPTIVE_EXPLORATION_SPEC_RECORD_KIND,
            spec,
        )

    def append_node(self, node: AdaptiveNodeSpec) -> AdaptiveNodeSpec:
        self._require_model(node, AdaptiveNodeSpec)
        if self._is_exact(ADAPTIVE_NODE_SPEC_RECORD_KIND, node):
            return node
        spec = self.load_exploration(node.exploration_digest)
        if node.exploration_digest != spec.exploration_digest:
            raise AdaptiveReplayIntegrityError("adaptive node crosses explorations")
        # A non-root node is inert until a proposal names it. Only a new root
        # needs to check the journal for an existing one.
        if node.root_node_digest is None:
            existing = self._records_for(
                ADAPTIVE_NODE_SPEC_RECORD_KIND,
                AdaptiveNodeSpec,
                node.exploration_digest,
                self.ledger.records(kind=ADAPTIVE_NODE_SPEC_RECORD_KIND),
            )
            if any(item.root_node_digest is None for item in existing):
                raise AdaptiveReplayIntegrityError("adaptive exploration already has a root")
        return self._append(ADAPTIVE_NODE_SPEC_RECORD_KIND, node)

    def append_proposal(
        self,
        proposal: AdaptiveSuccessorProposal,
    ) -> AdaptiveSuccessorProposal:
        return self._validated_append(
            ADAPTIVE_SUCCESSOR_PROPOSAL_RECORD_KIND,
            proposal,
            AdaptiveSuccessorProposal,
            "proposals",
        )

    def append_decision(
        self,
        decision: AdaptiveExpansionDecision,
    ) -> AdaptiveExpansionDecision:
        return self._validated_append(
            ADAPTIVE_EXPANSION_DECISION_RECORD_KIND,
            decision,
            AdaptiveExpansionDecision,
            "decisions",
        )

    def append_activation(
        self,
        activation: AdaptiveNodeActivation,
    ) -> AdaptiveNodeActivation:
        return self._validated_append(
            ADAPTIVE_NODE_ACTIVATION_RECORD_KIND,
            activation,
            AdaptiveNodeActivation,
            "activations",
        )

    def append_node_terminal(
        self,
        terminal: AdaptiveNodeTerminal,
    ) -> AdaptiveNodeTerminal:
        return self._validated_append(
            ADAPTIVE_NODE_TERMINAL_RECORD_KIND,
            terminal,
            AdaptiveNodeTerminal,
            "node_terminals",
        )

    def load_exploration(self, exploration_digest: str) -> AdaptiveExplorationSpec:
        return self._load_one(
            exploration_digest,
            ADAPTIVE_EXPLORATION_SPEC_RECORD_KIND,
            AdaptiveExplorationSpec,
        )

    def load_node(self, node_digest: str) -> AdaptiveNodeSpec:
        return self._load_one(
            node_digest,
            ADAPTIVE_NODE_SPEC_RECORD_KIND,
            AdaptiveNodeSpec,
        )

    def load_proposal(self, proposal_digest: str) -> AdaptiveSuccessorProposal:
        return self._load_one(
            proposal_digest,
            ADAPTIVE_SUCCESSOR_PROPOSAL_RECORD_KIND,
            AdaptiveSuccessorProposal,
        )

    def load_decision(self, decision_digest: str) -> AdaptiveExpansionDecision:
        return self._load_one(
            decision_digest,
            ADAPTIVE_EXPANSION_DECISION_RECORD_KIND,
            AdaptiveExpansionDecision,
        )

    def load_activation(self, activation_digest: str) -> AdaptiveNodeActivation:
        return self._load_one(
            activation_digest,
            ADAPTIVE_NODE_ACTIVATION_RECORD_KIND,
            AdaptiveNodeActivation,
        )

    def load_node_terminal(self, terminal_digest: str) -> AdaptiveNodeTerminal:
        return self._load_one(
            terminal_digest,
            ADAPTIVE_NODE_TERMINAL_RECORD_KIND,
            AdaptiveNodeTerminal,
        )

    def resume(self, exploration_digest: str) -> AdaptiveReplayState:
        canonical = _digest(exploration_digest, "exploration_digest")
        spec = self.load_exploration(canonical)
        groups = self.ledger.records_by_kind(
            ADAPTIVE_NODE_SPEC_RECORD_KIND,
            ADAPTIVE_SUCCESSOR_PROPOSAL_RECORD_KIND,
            ADAPTIVE_EXPANSION_DECISION_RECORD_KIND,
            ADAPTIVE_NODE_ACTIVATION_RECORD_KIND,
            ADAPTIVE_NODE_TERMINAL_RECORD_KIND,
        )

        def exploration_records(kind: str, model_type: type[ModelT]) -> tuple[ModelT, ...]:
            return self._records_for(kind, model_type, canonical, groups[kind])

        # Ledger reads verify the bytes and from_dict verifies each model.
        return _fold_adaptive_records(
            spec,
            exploration_records(ADAPTIVE_NODE_SPEC_RECORD_KIND, AdaptiveNodeSpec),
            exploration_records(ADAPTIVE_SUCCESSOR_PROPOSAL_RECORD_KIND, AdaptiveSuccessorProposal),
            exploration_records(ADAPTIVE_EXPANSION_DECISION_RECORD_KIND, AdaptiveExpansionDecision),
            exploration_records(ADAPTIVE_NODE_ACTIVATION_RECORD_KIND, AdaptiveNodeActivation),
            exploration_records(ADAPTIVE_NODE_TERMINAL_RECORD_KIND, AdaptiveNodeTerminal),
        )

    def _validated_append(
        self,
        kind: str,
        model: ModelT,
        model_type: type[ModelT],
        collection: str,
    ) -> ModelT:
        self._require_model(model, model_type)
        if self._is_exact(kind, model):
            return model
        exploration_digest = getattr(model, "exploration_digest")
        state = self.resume(exploration_digest)
        components: dict[str, tuple[StrictModel, ...]] = {
            "proposals": state.proposals,
            "decisions": state.decisions,
            "activations": state.activations,
            "node_terminals": state.node_terminals,
        }
        components[collection] = (*components[collection], model)
        _fold_adaptive_records(
            state.spec,
            state.all_nodes,
            components["proposals"],  # type: ignore[arg-type]
            components["decisions"],  # type: ignore[arg-type]
            components["activations"],  # type: ignore[arg-type]
            components["node_terminals"],  # type: ignore[arg-type]
        )
        return self._append(kind, model)

    @staticmethod
    def _require_model(model: ModelT, model_type: type[ModelT]) -> None:
        if type(model) is not model_type:
            raise TypeError(f"expected exact {model_type.__name__}")
        model.__post_init__()
        model.require_valid_digest()

    def _append(self, kind: str, model: ModelT) -> ModelT:
        identity_field = type(model).IDENTITY_FIELD
        if type(identity_field) is not str:
            raise TypeError("adaptive journal model has no identity field")
        identity = getattr(model, identity_field)
        self.ledger.append_record(
            kind,
            canonical_json_bytes(model.to_dict()),
            identity_field=identity_field,
            expected_id=identity,
        )
        return model

    def _is_exact(self, kind: str, model: ModelT) -> bool:
        identity_field = type(model).IDENTITY_FIELD
        if type(identity_field) is not str:
            raise TypeError("adaptive journal model has no identity field")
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
            raise AdaptiveReplayIntegrityError(
                "adaptive identity names another immutable record"
            )
        return True

    def _load_one(
        self,
        digest_value: str,
        kind: str,
        model_type: type[ModelT],
    ) -> ModelT:
        canonical = _digest(digest_value, f"{model_type.__name__} identity")
        try:
            record = self.ledger.get_record(canonical)
        except KeyError as exc:
            raise AdaptiveReplayIntegrityError(
                f"missing durable {kind} record {canonical}"
            ) from exc
        return self._parse(record, kind, model_type)

    def _records_for(
        self,
        kind: str,
        model_type: type[ModelT],
        exploration_digest: str,
        records: tuple[CanonicalRecord, ...],
    ) -> tuple[ModelT, ...]:
        result: list[ModelT] = []
        for record in records:
            model = self._parse(record, kind, model_type)
            if getattr(model, "exploration_digest") == exploration_digest:
                result.append(model)
        return tuple(result)

    @staticmethod
    def _parse(
        record: CanonicalRecord,
        kind: str,
        model_type: type[ModelT],
    ) -> ModelT:
        if record.kind != kind:
            raise AdaptiveReplayIntegrityError(
                f"adaptive record kind differs from {kind!r}"
            )
        try:
            decoded = json.loads(record.canonical_bytes.decode("utf-8"))
            model = model_type.from_dict(decoded)
        except (TypeError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise AdaptiveReplayIntegrityError(
                f"invalid canonical {kind} record"
            ) from exc
        if type(model) is not model_type:
            raise AdaptiveReplayIntegrityError(
                f"decoded {kind} record has another model type"
            )
        identity_field = model_type.IDENTITY_FIELD
        if type(identity_field) is not str:
            raise AdaptiveReplayIntegrityError(
                f"{kind} model has no identity field"
            )
        if getattr(model, identity_field) != record.content_id:
            raise AdaptiveReplayIntegrityError(
                f"{kind} ledger identity differs from model identity"
            )
        return model


resolve_strict_model_annotations(
    AdaptiveNodeBudget,
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveNodeSpec,
    AdaptiveSuccessorProposal,
    AdaptiveExpansionDecision,
    AdaptivePrerequisiteTerminal,
    AdaptiveNodeActivation,
    AdaptiveNodeTerminal,
)


__all__ = [
    "ADAPTIVE_EXPANSION_DECISION_PROFILE",
    "ADAPTIVE_EXPANSION_DECISION_RECORD_KIND",
    "ADAPTIVE_EXPLORATION_SPEC_PROFILE",
    "ADAPTIVE_EXPLORATION_SPEC_RECORD_KIND",
    "ADAPTIVE_NODE_ACTIVATION_PROFILE",
    "ADAPTIVE_NODE_ACTIVATION_RECORD_KIND",
    "ADAPTIVE_NODE_SPEC_PROFILE",
    "ADAPTIVE_NODE_SPEC_RECORD_KIND",
    "ADAPTIVE_NODE_TERMINAL_PROFILE",
    "ADAPTIVE_NODE_TERMINAL_RECORD_KIND",
    "ADAPTIVE_SUCCESSOR_PROPOSAL_PROFILE",
    "ADAPTIVE_RETRY_PROPOSAL_PROFILE",
    "adaptive_retry_check_digest",
    "ADAPTIVE_SUCCESSOR_PROPOSAL_RECORD_KIND",
    "AdaptiveExpansionDecision",
    "AdaptiveExpansionDisposition",
    "AdaptiveExplorationBudget",
    "AdaptiveExplorationSpec",
    "AdaptiveJournal",
    "AdaptiveNodeActivation",
    "AdaptiveNodeBudget",
    "AdaptiveNodeKind",
    "AdaptiveNodeSpec",
    "AdaptiveNodeTerminal",
    "AdaptiveNodeTerminalDisposition",
    "AdaptivePrerequisiteTerminal",
    "AdaptiveReplayIntegrityError",
    "AdaptiveReplayState",
    "AdaptiveSuccessorProposal",
    "reduce_adaptive_records",
]
