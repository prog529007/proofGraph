"""Append-only persistence and deterministic replay for research campaigns.

The journal deliberately uses :class:`proofgraph.ledger.SQLiteLedger` as its
only record store and :class:`proofgraph.storage.ContentAddressedStore` as its
only byte store.  It adds no mutable projection: a campaign is reconstructed by
folding immutable decisions and step terminals ordered by their explicit
ordinal and previous-terminal link.

Component records (actions, envelopes, submissions, telemetry, checks, and
graph deltas) remain owned by their defining modules.  A decision or terminal
is committed only after every component and byte digest it names is durable.
Consequently, a crash may leave harmless orphan components, but never a
committed journal step with missing inputs.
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
    validate_digest,
)
from proofgraph.errors import IntegrityError
from proofgraph.ledger import CanonicalRecord, SQLiteLedger
from proofgraph.models import Artifact, Claim, EvidenceEdge, StrictModel
from proofgraph.research import (
    MAX_CONTEXT_DIGESTS,
    MAX_OUTPUT_BLOBS,
    NO_AUTHORITY,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchSubmission,
)
from proofgraph.storage import ContentAddressedStore

from ._schema_cache import resolve_strict_model_annotations
from .models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchCampaignLimits,
    ResearchCheckResult,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)


CAMPAIGN_SPEC_RECORD_KIND = "ResearchCampaignSpec"
INITIAL_GRAPH_RECORD_KIND = "ResearchInitialGraph"
STEP_DECISION_RECORD_KIND = "ResearchStepDecision"
STEP_TERMINAL_RECORD_KIND = "ResearchStepTerminal"
CAMPAIGN_TERMINAL_RECORD_KIND = "ResearchCampaignTerminal"

ACTION_RECORD_KIND = "ResearchActionBinding"
ENVELOPE_RECORD_KIND = "ResearchNodeEnvelope"
SUBMISSION_RECORD_KIND = "ResearchSubmission"
TELEMETRY_RECORD_KIND = "ResearchNodeTelemetry"
CHECK_RECORD_KIND = "ResearchCheckResult"
DELTA_RECORD_KIND = "ResearchGraphDelta"

CAMPAIGN_SPEC_PROFILE = "proofgraph.research.campaign-spec/1"
INITIAL_GRAPH_PROFILE = "proofgraph.research.initial-graph/1"
LEGACY_STEP_DECISION_PROFILE = "proofgraph.research.step-decision/1"
STEP_DECISION_PROFILE = "proofgraph.research.step-decision/2"
STEP_TERMINAL_PROFILE = "proofgraph.research.step-terminal/1"
CAMPAIGN_TERMINAL_PROFILE = "proofgraph.research.campaign-terminal/1"
ORDERED_FIRST_SELECTOR = "proofgraph.research.selector.ordered-first/1"
FRONTIER_TRANSITION_PROFILE = "proofgraph.research.frontier-transition/1"

MAX_CANDIDATE_ACTIONS = 10_000
MAX_STEP_BLOBS = MAX_CONTEXT_DIGESTS + 1
MAX_TERMINAL_BLOBS = MAX_STEP_BLOBS + (2 * MAX_OUTPUT_BLOBS)
MAX_STEP_WALL_TIME_MS = 365 * 24 * 60 * 60 * 1000
MAX_STEP_OUTPUT_BYTES = 1 << 40

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")


class ResearchJournalIntegrityError(IntegrityError):
    """Persisted research-journal records do not form one valid chain."""


class ResearchStepOutcome(str, Enum):
    COMPLETED = "completed"
    INCONCLUSIVE = "inconclusive"
    FAILED = "failed"


class ResearchStopReason(str, Enum):
    COMPLETED = "completed"
    NO_ACTIONS = "no_actions"
    STEP_LIMIT = "step_limit"
    FAILURE_LIMIT = "failure_limit"
    WALL_TIME_LIMIT = "wall_time_limit"
    OUTPUT_LIMIT = "output_limit"
    REQUESTED_STOP = "requested_stop"
    ERROR = "error"


def _fail(message: str) -> None:
    raise SchemaValidationError(message)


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


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a lowercase research token")
    return value


def _nonnegative(value: object, label: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        _fail(f"{label} is outside its nonnegative bound")
    return value


def _sorted_digests(
    values: tuple[str, ...],
    label: str,
    *,
    maximum: int = MAX_STEP_BLOBS,
) -> None:
    if len(values) > maximum:
        _fail(f"{label} exceeds its count cap")
    for index, value in enumerate(values):
        _digest(value, f"{label}[{index}]")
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
        _fail("research journal authority/profile constants changed")
    if type(closure_created) is not bool or closure_created:
        _fail("research journal records cannot create closure")
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        _fail("research journal records cannot create authoritative status")


def research_frontier_digest(
    previous_frontier_digest: str,
    action_digest: str,
    delta_digest: str,
    outcome: ResearchStepOutcome,
) -> str:
    """Return the semantic frontier identity for one committed transition."""

    previous = _digest(previous_frontier_digest, "previous_frontier_digest")
    action = _digest(action_digest, "action_digest")
    delta = _digest(delta_digest, "delta_digest")
    if type(outcome) is not ResearchStepOutcome:
        _fail("outcome has wrong type")
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_digest": action,
                "delta_digest": delta,
                "outcome": outcome.value,
                "previous_frontier_digest": previous,
                "profile": FRONTIER_TRANSITION_PROFILE,
                "schema_version": SCHEMA_VERSION,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchInitialGraph(StrictModel):
    """Self-contained campaign seed, excluding the campaign-digest cycle."""

    IDENTITY_FIELD: ClassVar[str] = "initial_state_digest"

    schema_version: int = SCHEMA_VERSION
    initial_state_digest: str = ""
    root_question_digest: str
    artifacts: tuple[Artifact, ...]
    claims: tuple[Claim, ...]
    edges: tuple[EvidenceEdge, ...]
    assessments: tuple[ResearchAssessment, ...]
    opaque_observation_digests: tuple[str, ...]
    profile: str = INITIAL_GRAPH_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(
            self.initial_state_digest,
            "ResearchInitialGraph.initial_state_digest",
            draft=True,
        )
        _digest(
            self.root_question_digest,
            "ResearchInitialGraph.root_question_digest",
        )
        # Reuse the frozen state-view validator for graph references, sorted
        # identities, dependency cycles, and assessment payload availability.
        ResearchStateView(
            campaign_digest=self.root_question_digest,
            root_question_digest=self.root_question_digest,
            frontier_digest=self.root_question_digest,
            completed_steps=0,
            failed_steps=0,
            completed_actions=(),
            artifacts=self.artifacts,
            claims=self.claims,
            edges=self.edges,
            assessments=self.assessments,
            opaque_observation_digests=self.opaque_observation_digests,
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=INITIAL_GRAPH_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def materialize(
        self,
        *,
        campaign_digest: str,
        frontier_digest: str,
    ) -> ResearchStateView:
        """Materialize the cycle-free seed as a campaign-bound state view."""

        self.require_valid_digest()
        return ResearchStateView(
            campaign_digest=campaign_digest,
            root_question_digest=self.root_question_digest,
            frontier_digest=frontier_digest,
            completed_steps=0,
            failed_steps=0,
            completed_actions=(),
            artifacts=self.artifacts,
            claims=self.claims,
            edges=self.edges,
            assessments=self.assessments,
            opaque_observation_digests=self.opaque_observation_digests,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchCampaignSpec(StrictModel):
    """Immutable campaign identity and aggregate budget."""

    IDENTITY_FIELD: ClassVar[str] = "campaign_digest"

    schema_version: int = SCHEMA_VERSION
    campaign_digest: str = ""
    root_question_digest: str
    initial_state_digest: str
    initial_frontier_digest: str
    adapter_id: str
    limits: ResearchCampaignLimits
    selector_profile: str = ORDERED_FIRST_SELECTOR
    profile: str = CAMPAIGN_SPEC_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.campaign_digest, "ResearchCampaignSpec.campaign_digest", draft=True)
        _digest(self.root_question_digest, "ResearchCampaignSpec.root_question_digest")
        _digest(self.initial_state_digest, "ResearchCampaignSpec.initial_state_digest")
        _digest(self.initial_frontier_digest, "ResearchCampaignSpec.initial_frontier_digest")
        if self.initial_frontier_digest != self.initial_state_digest:
            _fail("ResearchCampaignSpec initial frontier must equal its seed digest")
        _token(self.adapter_id, "ResearchCampaignSpec.adapter_id")
        if type(self.limits) is not ResearchCampaignLimits:
            _fail("ResearchCampaignSpec.limits has wrong type")
        self.limits.__post_init__()
        if self.selector_profile != ORDERED_FIRST_SELECTOR:
            _fail("ResearchCampaignSpec.selector_profile changed")
        _authority_constants(
            profile=self.profile,
            expected_profile=CAMPAIGN_SPEC_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchStepDecision(StrictModel):
    """One durable ordered-first scheduling choice made before execution."""

    IDENTITY_FIELD: ClassVar[str] = "decision_digest"

    schema_version: int = SCHEMA_VERSION
    decision_digest: str = ""
    campaign_digest: str
    ordinal: int
    previous_terminal_digest: str | None = None
    frontier_digest: str
    coordinator_derivation_identity_digest: str | None = None
    candidate_action_digests: tuple[str, ...]
    selected_action_digest: str
    selected_envelope_digest: str
    input_blob_digests: tuple[str, ...]
    new_input_blob_digests: tuple[str, ...]
    profile: str = STEP_DECISION_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.decision_digest, "ResearchStepDecision.decision_digest", draft=True)
        _digest(self.campaign_digest, "ResearchStepDecision.campaign_digest")
        _digest(self.frontier_digest, "ResearchStepDecision.frontier_digest")
        if self.profile == LEGACY_STEP_DECISION_PROFILE:
            if self.coordinator_derivation_identity_digest is not None:
                _fail(
                    "legacy ResearchStepDecision cannot carry a coordinator "
                    "derivation identity"
                )
        elif self.profile == STEP_DECISION_PROFILE:
            if self.coordinator_derivation_identity_digest is None:
                _fail(
                    "current ResearchStepDecision requires a coordinator "
                    "derivation identity"
                )
            _digest(
                self.coordinator_derivation_identity_digest,
                "ResearchStepDecision.coordinator_derivation_identity_digest",
            )
        else:
            _fail("ResearchStepDecision profile is unsupported")
        _digest(self.selected_action_digest, "ResearchStepDecision.selected_action_digest")
        _digest(self.selected_envelope_digest, "ResearchStepDecision.selected_envelope_digest")
        _optional_digest(
            self.previous_terminal_digest,
            "ResearchStepDecision.previous_terminal_digest",
        )
        _nonnegative(self.ordinal, "ResearchStepDecision.ordinal", 100_000)
        if not self.candidate_action_digests:
            _fail("ResearchStepDecision.candidate_action_digests cannot be empty")
        if len(self.candidate_action_digests) > MAX_CANDIDATE_ACTIONS:
            _fail("ResearchStepDecision candidate set exceeds its count cap")
        for index, value in enumerate(self.candidate_action_digests):
            _digest(value, f"ResearchStepDecision.candidate_action_digests[{index}]")
        if len(self.candidate_action_digests) != len(set(self.candidate_action_digests)):
            _fail("ResearchStepDecision candidate actions must be duplicate-free")
        if self.selected_action_digest != self.candidate_action_digests[0]:
            _fail("ResearchStepDecision must select the first ordered candidate")
        _sorted_digests(
            self.input_blob_digests,
            "ResearchStepDecision.input_blob_digests",
        )
        _sorted_digests(
            self.new_input_blob_digests,
            "ResearchStepDecision.new_input_blob_digests",
        )
        if not self.input_blob_digests:
            _fail("ResearchStepDecision.input_blob_digests cannot be empty")
        if not set(self.new_input_blob_digests).issubset(self.input_blob_digests):
            _fail("ResearchStepDecision new input bytes are not selected inputs")
        _authority_constants(
            profile=self.profile,
            # The profile/optional-identity pair was constrained above.  Using
            # the selected supported profile here preserves the common
            # authority checks without reinterpreting legacy canonical bytes.
            expected_profile=self.profile,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchStepTerminal(StrictModel):
    """Committed terminal facts for one selected research step."""

    IDENTITY_FIELD: ClassVar[str] = "terminal_digest"

    schema_version: int = SCHEMA_VERSION
    terminal_digest: str = ""
    campaign_digest: str
    ordinal: int
    previous_terminal_digest: str | None = None
    decision_digest: str
    action_digest: str
    outcome: ResearchStepOutcome
    submission_digest: str | None = None
    telemetry_digest: str
    check_result_digest: str | None = None
    delta_digest: str
    resulting_frontier_digest: str
    ordinary_blob_digests: tuple[str, ...]
    quarantined_blob_digests: tuple[str, ...]
    derived_blob_digests: tuple[str, ...]
    promoted_blob_digests: tuple[str, ...]
    charged_output_bytes: int
    charged_wall_time_ms: int
    profile: str = STEP_TERMINAL_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "terminal_digest",
            "campaign_digest",
            "decision_digest",
            "action_digest",
            "telemetry_digest",
            "delta_digest",
            "resulting_frontier_digest",
        ):
            _digest(
                getattr(self, name),
                f"ResearchStepTerminal.{name}",
                draft=name == "terminal_digest",
            )
        _optional_digest(
            self.previous_terminal_digest,
            "ResearchStepTerminal.previous_terminal_digest",
        )
        _optional_digest(self.submission_digest, "ResearchStepTerminal.submission_digest")
        _optional_digest(
            self.check_result_digest,
            "ResearchStepTerminal.check_result_digest",
        )
        _nonnegative(self.ordinal, "ResearchStepTerminal.ordinal", 100_000)
        _sorted_digests(
            self.ordinary_blob_digests,
            "ResearchStepTerminal.ordinary_blob_digests",
            maximum=MAX_TERMINAL_BLOBS,
        )
        _sorted_digests(
            self.quarantined_blob_digests,
            "ResearchStepTerminal.quarantined_blob_digests",
            maximum=MAX_OUTPUT_BLOBS,
        )
        _sorted_digests(
            self.derived_blob_digests,
            "ResearchStepTerminal.derived_blob_digests",
            maximum=MAX_OUTPUT_BLOBS,
        )
        _sorted_digests(
            self.promoted_blob_digests,
            "ResearchStepTerminal.promoted_blob_digests",
            maximum=MAX_OUTPUT_BLOBS,
        )
        if not set(self.derived_blob_digests).issubset(self.ordinary_blob_digests):
            _fail("ResearchStepTerminal derived bytes must be ordinary")
        if not set(self.promoted_blob_digests).issubset(self.ordinary_blob_digests):
            _fail("ResearchStepTerminal promoted bytes must be ordinary")
        _nonnegative(
            self.charged_output_bytes,
            "ResearchStepTerminal.charged_output_bytes",
            MAX_STEP_OUTPUT_BYTES,
        )
        _nonnegative(
            self.charged_wall_time_ms,
            "ResearchStepTerminal.charged_wall_time_ms",
            MAX_STEP_WALL_TIME_MS,
        )
        if self.check_result_digest is not None and self.submission_digest is None:
            _fail("ResearchStepTerminal check result requires a submission")
        _authority_constants(
            profile=self.profile,
            expected_profile=STEP_TERMINAL_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchCampaignTerminal(StrictModel):
    """Immutable marker that prevents any later decision for a campaign."""

    IDENTITY_FIELD: ClassVar[str] = "campaign_terminal_digest"

    schema_version: int = SCHEMA_VERSION
    campaign_terminal_digest: str = ""
    campaign_digest: str
    head_step_terminal_digest: str | None = None
    completed_steps: int
    failed_steps: int
    total_output_bytes: int
    total_wall_time_ms: int
    stop_reason: ResearchStopReason
    profile: str = CAMPAIGN_TERMINAL_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(
            self.campaign_terminal_digest,
            "ResearchCampaignTerminal.campaign_terminal_digest",
            draft=True,
        )
        _digest(self.campaign_digest, "ResearchCampaignTerminal.campaign_digest")
        _optional_digest(
            self.head_step_terminal_digest,
            "ResearchCampaignTerminal.head_step_terminal_digest",
        )
        _nonnegative(self.completed_steps, "ResearchCampaignTerminal.completed_steps", 100_000)
        _nonnegative(self.failed_steps, "ResearchCampaignTerminal.failed_steps", 100_000)
        if self.failed_steps > self.completed_steps:
            _fail("ResearchCampaignTerminal.failed_steps exceeds completed_steps")
        _nonnegative(
            self.total_output_bytes,
            "ResearchCampaignTerminal.total_output_bytes",
            MAX_STEP_OUTPUT_BYTES * 100_000,
        )
        _nonnegative(
            self.total_wall_time_ms,
            "ResearchCampaignTerminal.total_wall_time_ms",
            MAX_STEP_WALL_TIME_MS * 100_000,
        )
        if (self.completed_steps == 0) != (self.head_step_terminal_digest is None):
            _fail("ResearchCampaignTerminal head differs from completed step count")
        _authority_constants(
            profile=self.profile,
            expected_profile=CAMPAIGN_TERMINAL_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True)
class ResearchJournalState:
    """Deterministically reconstructed campaign journal state."""

    spec: ResearchCampaignSpec
    initial_graph: ResearchInitialGraph
    initial_state: ResearchStateView
    decisions: tuple[ResearchStepDecision, ...]
    step_terminals: tuple[ResearchStepTerminal, ...]
    open_decision: ResearchStepDecision | None
    campaign_terminal: ResearchCampaignTerminal | None
    head_step_terminal_digest: str | None
    completed_steps: int
    failed_steps: int
    total_output_bytes: int
    total_wall_time_ms: int
    frontier_digest: str

    @property
    def next_ordinal(self) -> int:
        return self.completed_steps

    @property
    def is_terminal(self) -> bool:
        return self.campaign_terminal is not None


def reduce_research_journal(
    spec: ResearchCampaignSpec,
    initial_graph: ResearchInitialGraph,
    decisions: tuple[ResearchStepDecision, ...],
    step_terminals: tuple[ResearchStepTerminal, ...],
    campaign_terminals: tuple[ResearchCampaignTerminal, ...] = (),
) -> ResearchJournalState:
    """Fold digest-ordered ledger records into one unique ordinal chain."""

    if type(spec) is not ResearchCampaignSpec:
        raise ResearchJournalIntegrityError("journal spec has wrong type")
    spec.require_valid_digest()
    if type(initial_graph) is not ResearchInitialGraph:
        raise ResearchJournalIntegrityError("journal initial graph has wrong type")
    initial_graph.require_valid_digest()
    if (
        initial_graph.initial_state_digest != spec.initial_state_digest
        or initial_graph.root_question_digest != spec.root_question_digest
        or spec.initial_frontier_digest != initial_graph.initial_state_digest
    ):
        raise ResearchJournalIntegrityError("journal initial graph differs from campaign spec")
    for values, expected, label in (
        (decisions, ResearchStepDecision, "decisions"),
        (step_terminals, ResearchStepTerminal, "step terminals"),
        (campaign_terminals, ResearchCampaignTerminal, "campaign terminals"),
    ):
        if type(values) is not tuple or any(type(item) is not expected for item in values):
            raise ResearchJournalIntegrityError(f"journal {label} have wrong type")
        for item in values:
            item.require_valid_digest()
            if item.campaign_digest != spec.campaign_digest:
                raise ResearchJournalIntegrityError(
                    f"journal {label} contain another campaign"
                )

    ordered_decisions = tuple(
        sorted(decisions, key=lambda item: (item.ordinal, item.decision_digest))
    )
    decision_ordinals = tuple(item.ordinal for item in ordered_decisions)
    if decision_ordinals != tuple(range(len(ordered_decisions))):
        raise ResearchJournalIntegrityError(
            "research decision ordinals contain a fork or gap"
        )
    if len(ordered_decisions) > spec.limits.max_steps:
        raise ResearchJournalIntegrityError("research decisions exceed step budget")

    ordered_terminals = tuple(
        sorted(step_terminals, key=lambda item: (item.ordinal, item.terminal_digest))
    )
    terminal_ordinals = tuple(item.ordinal for item in ordered_terminals)
    if terminal_ordinals != tuple(range(len(ordered_terminals))):
        raise ResearchJournalIntegrityError(
            "research step-terminal ordinals contain a fork or gap"
        )
    if len(ordered_decisions) not in {
        len(ordered_terminals),
        len(ordered_terminals) + 1,
    }:
        raise ResearchJournalIntegrityError(
            "research decisions and terminals do not form one chain"
        )

    previous_terminal: str | None = None
    current_frontier = spec.initial_frontier_digest
    total_output = 0
    total_wall = 0
    failed_steps = 0
    for ordinal, decision in enumerate(ordered_decisions):
        if (
            decision.ordinal != ordinal
            or decision.previous_terminal_digest != previous_terminal
            or decision.frontier_digest != current_frontier
        ):
            raise ResearchJournalIntegrityError(
                "research decision differs from its prior terminal/frontier"
            )
        if ordinal >= len(ordered_terminals):
            continue
        terminal = ordered_terminals[ordinal]
        if (
            terminal.previous_terminal_digest != previous_terminal
            or terminal.decision_digest != decision.decision_digest
            or terminal.action_digest != decision.selected_action_digest
        ):
            raise ResearchJournalIntegrityError(
                "research step terminal differs from its decision or predecessor"
            )
        previous_terminal = terminal.terminal_digest
        expected_resulting_frontier = research_frontier_digest(
            current_frontier,
            terminal.action_digest,
            terminal.delta_digest,
            terminal.outcome,
        )
        if terminal.resulting_frontier_digest != expected_resulting_frontier:
            raise ResearchJournalIntegrityError(
                "research terminal resulting frontier differs from its semantic transition"
            )
        current_frontier = terminal.resulting_frontier_digest
        total_output += terminal.charged_output_bytes
        total_wall += terminal.charged_wall_time_ms
        if total_output > spec.limits.max_total_output_bytes:
            raise ResearchJournalIntegrityError(
                "research step terminals exceed the campaign output budget"
            )
        if total_wall > spec.limits.max_wall_time_ms:
            raise ResearchJournalIntegrityError(
                "research step terminals exceed the campaign wall-time budget"
            )
        if terminal.outcome is not ResearchStepOutcome.COMPLETED:
            failed_steps += 1

    open_decision = (
        ordered_decisions[-1]
        if len(ordered_decisions) == len(ordered_terminals) + 1
        else None
    )
    if len(campaign_terminals) > 1:
        raise ResearchJournalIntegrityError("research campaign terminal fork detected")
    campaign_terminal = campaign_terminals[0] if campaign_terminals else None
    if campaign_terminal is not None:
        if open_decision is not None:
            raise ResearchJournalIntegrityError(
                "terminal research campaign retains an open decision"
            )
        expected = (
            previous_terminal,
            len(ordered_terminals),
            failed_steps,
            total_output,
            total_wall,
        )
        actual = (
            campaign_terminal.head_step_terminal_digest,
            campaign_terminal.completed_steps,
            campaign_terminal.failed_steps,
            campaign_terminal.total_output_bytes,
            campaign_terminal.total_wall_time_ms,
        )
        if actual != expected:
            raise ResearchJournalIntegrityError(
                "research campaign terminal differs from its folded chain"
            )

    return ResearchJournalState(
        spec=spec,
        initial_graph=initial_graph,
        initial_state=initial_graph.materialize(
            campaign_digest=spec.campaign_digest,
            frontier_digest=spec.initial_frontier_digest,
        ),
        decisions=ordered_decisions,
        step_terminals=ordered_terminals,
        open_decision=open_decision,
        campaign_terminal=campaign_terminal,
        head_step_terminal_digest=previous_terminal,
        completed_steps=len(ordered_terminals),
        failed_steps=failed_steps,
        total_output_bytes=total_output,
        total_wall_time_ms=total_wall,
        frontier_digest=current_frontier,
    )


ModelT = TypeVar(
    "ModelT",
    ResearchInitialGraph,
    ResearchCampaignSpec,
    ResearchStepDecision,
    ResearchStepTerminal,
    ResearchCampaignTerminal,
    ResearchActionBinding,
    ResearchCheckResult,
    ResearchGraphDelta,
)

_BlobReadCache = dict[tuple[bool, str], int]


class ResearchJournal:
    """Single-writer append API with fail-closed deterministic replay."""

    interface_version: ClassVar[str] = "proofgraph.research.journal/1"

    def __init__(
        self,
        ledger: SQLiteLedger,
        store: ContentAddressedStore,
    ) -> None:
        if type(ledger) is not SQLiteLedger:
            raise TypeError("ResearchJournal requires an exact SQLiteLedger")
        if not isinstance(store, ContentAddressedStore):
            raise TypeError("ResearchJournal requires a ContentAddressedStore")
        self.ledger = ledger
        self.store = store

    def persist_initial_graph(
        self,
        initial_graph: ResearchInitialGraph,
    ) -> ResearchInitialGraph:
        if type(initial_graph) is not ResearchInitialGraph:
            raise TypeError("initial_graph must be an exact ResearchInitialGraph")
        initial_graph.require_valid_digest()
        self._append_model(INITIAL_GRAPH_RECORD_KIND, initial_graph)
        return self.load_initial_graph(initial_graph.initial_state_digest)

    def load_initial_graph(self, initial_state_digest: str) -> ResearchInitialGraph:
        record = self._get_kind(initial_state_digest, INITIAL_GRAPH_RECORD_KIND)
        return self._parse_record(record, INITIAL_GRAPH_RECORD_KIND, ResearchInitialGraph)

    def persist_proposed_action(
        self,
        action: ProposedResearchAction,
    ) -> ProposedResearchAction:
        if type(action) is not ProposedResearchAction:
            raise TypeError("action must be an exact ProposedResearchAction")
        action.__post_init__()
        for blob in action.new_input_blobs:
            self.store.put(blob.payload, expected_id=blob.payload_digest)
        self.ledger.append_record(
            ENVELOPE_RECORD_KIND,
            action.envelope.to_bytes(),
            expected_id=action.envelope.payload_digest,
        )
        self._append_model(ACTION_RECORD_KIND, action.binding)
        return self.load_proposed_action(action.binding.action_digest)

    def load_proposed_action(self, action_digest: str) -> ProposedResearchAction:
        binding = self._parse_record(
            self._get_kind(action_digest, ACTION_RECORD_KIND),
            ACTION_RECORD_KIND,
            ResearchActionBinding,
        )
        envelope_record = self._get_kind(binding.node_envelope_digest, ENVELOPE_RECORD_KIND)
        try:
            envelope = ResearchNodeEnvelope.from_bytes(envelope_record.canonical_bytes)
            return ProposedResearchAction(binding, envelope)
        except (TypeError, ValueError) as exc:
            raise ResearchJournalIntegrityError("persisted research action is invalid") from exc

    def persist_attempt(self, attempt: CheckedResearchAttempt) -> CheckedResearchAttempt:
        if type(attempt) is not CheckedResearchAttempt:
            raise TypeError("attempt must be an exact CheckedResearchAttempt")
        attempt.__post_init__()
        self.persist_proposed_action(attempt.action)
        if attempt.submission is not None:
            for blob in attempt.submission.outputs:
                self.store.put_quarantined(blob.payload, expected_id=blob.payload_digest)
            self.ledger.append_record(
                SUBMISSION_RECORD_KIND,
                attempt.submission.to_bytes(),
                expected_id=attempt.submission.payload_digest,
            )
        self.ledger.append_record(
            TELEMETRY_RECORD_KIND,
            attempt.telemetry.to_bytes(),
            expected_id=attempt.telemetry.payload_digest,
        )
        if attempt.check_result is not None:
            self._append_model(CHECK_RECORD_KIND, attempt.check_result)
        return self.load_checked_attempt(
            action_digest=attempt.action.binding.action_digest,
            submission_digest=(
                None if attempt.submission is None else attempt.submission.payload_digest
            ),
            telemetry_digest=attempt.telemetry.payload_digest,
            check_result_digest=(
                None if attempt.check_result is None else attempt.check_result.check_digest
            ),
        )

    def load_checked_attempt(
        self,
        *,
        action_digest: str,
        submission_digest: str | None,
        telemetry_digest: str,
        check_result_digest: str | None,
    ) -> CheckedResearchAttempt:
        action = self.load_proposed_action(action_digest)
        submission: ResearchSubmission | None = None
        if submission_digest is not None:
            record = self._get_kind(submission_digest, SUBMISSION_RECORD_KIND)
            try:
                submission = ResearchSubmission.from_bytes(
                    record.canonical_bytes,
                    envelope=action.envelope,
                )
            except (TypeError, ValueError) as exc:
                raise ResearchJournalIntegrityError("persisted submission is invalid") from exc
        telemetry_record = self._get_kind(telemetry_digest, TELEMETRY_RECORD_KIND)
        try:
            telemetry = ResearchNodeTelemetry.from_bytes(telemetry_record.canonical_bytes)
        except (TypeError, ValueError) as exc:
            raise ResearchJournalIntegrityError("persisted telemetry is invalid") from exc
        check = None
        if check_result_digest is not None:
            check = self._parse_record(
                self._get_kind(check_result_digest, CHECK_RECORD_KIND),
                CHECK_RECORD_KIND,
                ResearchCheckResult,
            )
        try:
            return CheckedResearchAttempt(action, submission, telemetry, check)
        except (TypeError, ValueError) as exc:
            raise ResearchJournalIntegrityError("persisted attempt is not cross-bound") from exc

    def persist_delta(
        self,
        delta: ResearchGraphDelta,
        *,
        new_blobs: tuple[ResearchOutputBlob, ...] = (),
        promoted_output_digests: tuple[str, ...] = (),
        materialized_output_digests: tuple[str, ...] = (),
    ) -> ResearchGraphDelta:
        if type(delta) is not ResearchGraphDelta:
            raise TypeError("delta must be an exact ResearchGraphDelta")
        delta.require_valid_digest()
        if type(new_blobs) is not tuple or any(
            type(blob) is not ResearchOutputBlob for blob in new_blobs
        ):
            raise TypeError("new_blobs must be an exact ResearchOutputBlob tuple")
        _sorted_digests(promoted_output_digests, "promoted_output_digests")
        _sorted_digests(
            materialized_output_digests,
            "materialized_output_digests",
        )
        for blob in new_blobs:
            blob.__post_init__()
            self.store.put(blob.payload, expected_id=blob.payload_digest)
        for digest_value in sorted(
            {*promoted_output_digests, *materialized_output_digests}
        ):
            payload = self.store.get_quarantined(digest_value)
            self.store.put(payload, expected_id=digest_value)
        self._append_model(DELTA_RECORD_KIND, delta)
        return self.load_delta(delta.delta_digest)

    def persist_derived_delta(
        self,
        derived: DerivedResearchDelta,
        *,
        promoted_output_digests: tuple[str, ...] = (),
        materialized_output_digests: tuple[str, ...] = (),
    ) -> ResearchGraphDelta:
        if type(derived) is not DerivedResearchDelta:
            raise TypeError("derived must be an exact DerivedResearchDelta")
        derived.__post_init__()
        return self.persist_delta(
            derived.delta,
            new_blobs=derived.new_blobs,
            promoted_output_digests=promoted_output_digests,
            materialized_output_digests=materialized_output_digests,
        )

    def load_delta(self, delta_digest: str) -> ResearchGraphDelta:
        return self._parse_record(
            self._get_kind(delta_digest, DELTA_RECORD_KIND),
            DELTA_RECORD_KIND,
            ResearchGraphDelta,
        )

    def append_campaign(self, spec: ResearchCampaignSpec) -> ResearchCampaignSpec:
        if type(spec) is not ResearchCampaignSpec:
            raise TypeError("spec must be an exact ResearchCampaignSpec")
        spec.require_valid_digest()
        initial_graph = self.load_initial_graph(spec.initial_state_digest)
        if initial_graph.root_question_digest != spec.root_question_digest:
            raise ResearchJournalIntegrityError("campaign seed root differs from spec")
        self._append_model(CAMPAIGN_SPEC_RECORD_KIND, spec)
        self.resume(spec.campaign_digest)
        return spec

    def append_decision(self, decision: ResearchStepDecision) -> ResearchStepDecision:
        if type(decision) is not ResearchStepDecision:
            raise TypeError("decision must be an exact ResearchStepDecision")
        decision.require_valid_digest()
        state = self.resume(decision.campaign_digest)
        if self._is_exact_record(STEP_DECISION_RECORD_KIND, decision):
            return decision
        if (
            decision.profile != STEP_DECISION_PROFILE
            or decision.coordinator_derivation_identity_digest is None
        ):
            raise ResearchJournalIntegrityError(
                "cannot append a new legacy research decision"
            )
        if state.campaign_terminal is not None:
            raise ResearchJournalIntegrityError("research campaign is already terminal")
        if state.open_decision is not None:
            raise ResearchJournalIntegrityError("research campaign already has an open decision")
        if self._budget_stops_new_decision(state):
            raise ResearchJournalIntegrityError("research campaign budget forbids another decision")
        reduce_research_journal(
            state.spec,
            state.initial_graph,
            (*state.decisions, decision),
            state.step_terminals,
        )
        self._require_decision_components(
            state.spec,
            decision,
            prior_output_bytes=state.total_output_bytes,
            prior_wall_time_ms=state.total_wall_time_ms,
        )
        self._append_model(STEP_DECISION_RECORD_KIND, decision)
        self.resume(decision.campaign_digest)
        return decision

    def append_step_terminal(
        self,
        terminal: ResearchStepTerminal,
    ) -> ResearchStepTerminal:
        if type(terminal) is not ResearchStepTerminal:
            raise TypeError("terminal must be an exact ResearchStepTerminal")
        terminal.require_valid_digest()
        state = self.resume(terminal.campaign_digest)
        if self._is_exact_record(STEP_TERMINAL_RECORD_KIND, terminal):
            return terminal
        if state.campaign_terminal is not None:
            raise ResearchJournalIntegrityError("research campaign is already terminal")
        if state.open_decision is None:
            raise ResearchJournalIntegrityError("research campaign has no open decision")
        candidate = reduce_research_journal(
            state.spec,
            state.initial_graph,
            state.decisions,
            (*state.step_terminals, terminal),
        )
        self._require_terminal_components(state.open_decision, terminal)
        self._append_model(STEP_TERMINAL_RECORD_KIND, terminal)
        resumed = self.resume(terminal.campaign_digest)
        if resumed != candidate:
            raise ResearchJournalIntegrityError("persisted research terminal replay changed")
        return terminal

    def append_campaign_terminal(
        self,
        terminal: ResearchCampaignTerminal,
    ) -> ResearchCampaignTerminal:
        if type(terminal) is not ResearchCampaignTerminal:
            raise TypeError("terminal must be an exact ResearchCampaignTerminal")
        terminal.require_valid_digest()
        state = self.resume(terminal.campaign_digest)
        if self._is_exact_record(CAMPAIGN_TERMINAL_RECORD_KIND, terminal):
            return terminal
        if state.campaign_terminal is not None:
            raise ResearchJournalIntegrityError("research campaign already has a terminal")
        if state.open_decision is not None:
            raise ResearchJournalIntegrityError("cannot terminate a campaign with an open decision")
        candidate = reduce_research_journal(
            state.spec,
            state.initial_graph,
            state.decisions,
            state.step_terminals,
            (terminal,),
        )
        self._append_model(CAMPAIGN_TERMINAL_RECORD_KIND, terminal)
        resumed = self.resume(terminal.campaign_digest)
        if resumed != candidate:
            raise ResearchJournalIntegrityError("persisted campaign-terminal replay changed")
        return terminal

    def resume(self, campaign_digest: str) -> ResearchJournalState:
        canonical_campaign = validate_digest(campaign_digest)
        try:
            spec_record = self.ledger.get_record(canonical_campaign)
        except KeyError as exc:
            raise ResearchJournalIntegrityError("research campaign is not persisted") from exc
        spec = self._parse_record(
            spec_record,
            CAMPAIGN_SPEC_RECORD_KIND,
            ResearchCampaignSpec,
        )
        initial_graph = self.load_initial_graph(spec.initial_state_digest)
        decisions = tuple(
            item
            for item in self._records(STEP_DECISION_RECORD_KIND, ResearchStepDecision)
            if item.campaign_digest == canonical_campaign
        )
        step_terminals = tuple(
            item
            for item in self._records(STEP_TERMINAL_RECORD_KIND, ResearchStepTerminal)
            if item.campaign_digest == canonical_campaign
        )
        campaign_terminals = tuple(
            item
            for item in self._records(
                CAMPAIGN_TERMINAL_RECORD_KIND,
                ResearchCampaignTerminal,
            )
            if item.campaign_digest == canonical_campaign
        )
        state = reduce_research_journal(
            spec,
            initial_graph,
            decisions,
            step_terminals,
            campaign_terminals,
        )
        blob_cache: _BlobReadCache = {}
        prior_output_bytes = 0
        prior_wall_time_ms = 0
        for index, decision in enumerate(state.decisions):
            self._require_decision_components(
                spec,
                decision,
                prior_output_bytes=prior_output_bytes,
                prior_wall_time_ms=prior_wall_time_ms,
                blob_cache=blob_cache,
            )
            if index < len(state.step_terminals):
                terminal = state.step_terminals[index]
                self._require_terminal_components(
                    decision,
                    terminal,
                    blob_cache=blob_cache,
                )
                prior_output_bytes += terminal.charged_output_bytes
                prior_wall_time_ms += terminal.charged_wall_time_ms
        return state

    def _budget_stops_new_decision(self, state: ResearchJournalState) -> bool:
        limits = state.spec.limits
        failure_limit = (
            state.failed_steps > 0
            if limits.max_failures == 0
            else state.failed_steps >= limits.max_failures
        )
        return (
            state.completed_steps >= limits.max_steps
            or failure_limit
            or state.total_wall_time_ms >= limits.max_wall_time_ms
            or state.total_output_bytes >= limits.max_total_output_bytes
        )

    def _require_decision_components(
        self,
        spec: ResearchCampaignSpec,
        decision: ResearchStepDecision,
        *,
        prior_output_bytes: int,
        prior_wall_time_ms: int,
        blob_cache: _BlobReadCache | None = None,
    ) -> None:
        verified_blobs = {} if blob_cache is None else blob_cache
        if decision.campaign_digest != spec.campaign_digest:
            raise ResearchJournalIntegrityError("decision names another campaign")
        selected_binding: ResearchActionBinding | None = None
        selected_envelope: ResearchNodeEnvelope | None = None
        for action_digest in decision.candidate_action_digests:
            action_record = self._get_kind(action_digest, ACTION_RECORD_KIND)
            binding = self._parse_record(
                action_record,
                ACTION_RECORD_KIND,
                ResearchActionBinding,
            )
            if binding.adapter_id != spec.adapter_id:
                raise ResearchJournalIntegrityError(
                    "decision candidate is routed to another adapter"
                )
            envelope_record = self._get_kind(
                binding.node_envelope_digest,
                ENVELOPE_RECORD_KIND,
            )
            try:
                envelope = ResearchNodeEnvelope.from_bytes(envelope_record.canonical_bytes)
            except (TypeError, ValueError) as exc:
                raise ResearchJournalIntegrityError(
                    "decision candidate envelope is invalid"
                ) from exc
            if envelope.payload_digest != binding.node_envelope_digest:
                raise ResearchJournalIntegrityError(
                    "decision candidate envelope identity differs"
                )
            if envelope.frontier_digest != decision.frontier_digest:
                raise ResearchJournalIntegrityError(
                    "decision candidate belongs to another frontier"
                )
            if action_digest == decision.selected_action_digest:
                selected_binding = binding
                selected_envelope = envelope
        assert selected_binding is not None and selected_envelope is not None
        if selected_binding.node_envelope_digest != decision.selected_envelope_digest:
            raise ResearchJournalIntegrityError(
                "selected action/envelope decision binding differs"
            )
        required_inputs = {
            selected_envelope.target_digest,
            *selected_envelope.context_digests,
        }
        if set(decision.input_blob_digests) != required_inputs:
            raise ResearchJournalIntegrityError(
                "decision input bytes differ from selected target/contexts"
            )
        for digest_value in decision.input_blob_digests:
            self._require_blob(
                digest_value,
                quarantined=False,
                blob_cache=verified_blobs,
            )
        new_input_bytes = sum(
            self._require_blob(
                digest_value,
                quarantined=False,
                blob_cache=verified_blobs,
            )
            for digest_value in decision.new_input_blob_digests
        )
        if (
            prior_output_bytes
            + new_input_bytes
            + selected_envelope.budget.max_total_output_bytes
            > spec.limits.max_total_output_bytes
        ):
            raise ResearchJournalIntegrityError(
                "research decision exceeds the remaining campaign output reserve"
            )
        if (
            prior_wall_time_ms + selected_envelope.budget.max_wall_time_ms
            > spec.limits.max_wall_time_ms
        ):
            raise ResearchJournalIntegrityError(
                "research decision exceeds the remaining campaign wall-time reserve"
            )

    def _require_terminal_components(
        self,
        decision: ResearchStepDecision,
        terminal: ResearchStepTerminal,
        *,
        blob_cache: _BlobReadCache | None = None,
    ) -> None:
        verified_blobs = {} if blob_cache is None else blob_cache
        attempt = self.load_checked_attempt(
            action_digest=decision.selected_action_digest,
            submission_digest=terminal.submission_digest,
            telemetry_digest=terminal.telemetry_digest,
            check_result_digest=terminal.check_result_digest,
        )
        action = attempt.action
        submission = attempt.submission
        telemetry = attempt.telemetry
        check = attempt.check_result
        delta = self.load_delta(terminal.delta_digest)
        expected_check = None if check is None else check.check_digest
        if (
            delta.action_digest != decision.selected_action_digest
            or delta.check_result_digest != expected_check
        ):
            raise ResearchJournalIntegrityError(
                "research terminal delta differs from its action/check"
            )
        if check is not None and check.verdict is ResearchCheckVerdict.VALID_CANDIDATE:
            expected_outcome = ResearchStepOutcome.COMPLETED
            expected_promoted = check.checked_output_digests
        elif (
            telemetry.outcome == "inconclusive"
            or (
                check is not None
                and check.verdict is ResearchCheckVerdict.INCONCLUSIVE
            )
        ):
            expected_outcome = ResearchStepOutcome.INCONCLUSIVE
            expected_promoted = ()
        else:
            expected_outcome = ResearchStepOutcome.FAILED
            expected_promoted = ()
        if terminal.outcome is not expected_outcome:
            raise ResearchJournalIntegrityError(
                "research terminal outcome differs from worker/checker facts"
            )
        if terminal.promoted_blob_digests != expected_promoted:
            raise ResearchJournalIntegrityError(
                "research terminal promoted bytes differ from valid checked outputs"
            )
        output_digests = (
            ()
            if submission is None
            else tuple(sorted({item.payload_digest for item in submission.outputs}))
        )
        if terminal.quarantined_blob_digests != output_digests:
            raise ResearchJournalIntegrityError(
                "research terminal quarantine differs from submission outputs"
            )
        referenced_payloads = {
            *(artifact.payload_digest for artifact in delta.artifacts),
            *delta.opaque_observation_digests,
        }
        materialized_outputs = referenced_payloads & set(output_digests)
        expected_ordinary = tuple(
            sorted(
                {
                    *decision.input_blob_digests,
                    *terminal.derived_blob_digests,
                    *terminal.promoted_blob_digests,
                    *materialized_outputs,
                }
            )
        )
        if terminal.ordinary_blob_digests != expected_ordinary:
            raise ResearchJournalIntegrityError(
                "research terminal ordinary bytes differ from inputs/derived/materialized bytes"
            )
        new_input_bytes = sum(
            self._require_blob(
                value,
                quarantined=False,
                blob_cache=verified_blobs,
            )
            for value in decision.new_input_blob_digests
        )
        submission_bytes = 0 if submission is None else sum(
            item.size_bytes for item in submission.outputs
        )
        derived_bytes = sum(
            self._require_blob(
                value,
                quarantined=False,
                blob_cache=verified_blobs,
            )
            for value in terminal.derived_blob_digests
        )
        if (
            submission_bytes + derived_bytes
            > action.envelope.budget.max_total_output_bytes
        ):
            raise ResearchJournalIntegrityError(
                "research worker and adapter outputs exceed the node byte budget"
            )
        if terminal.charged_output_bytes != (
            new_input_bytes + submission_bytes + derived_bytes
        ):
            raise ResearchJournalIntegrityError(
                "research terminal output charge differs from produced bytes"
            )
        expected_wall = (
            action.envelope.budget.max_wall_time_ms
            if telemetry.wall_time_ms is None
            else min(
                telemetry.wall_time_ms,
                action.envelope.budget.max_wall_time_ms,
            )
        )
        if terminal.charged_wall_time_ms != expected_wall:
            raise ResearchJournalIntegrityError(
                "research terminal wall-time charge differs from telemetry"
            )
        for digest_value in terminal.ordinary_blob_digests:
            self._require_blob(
                digest_value,
                quarantined=False,
                blob_cache=verified_blobs,
            )
        for digest_value in terminal.quarantined_blob_digests:
            self._require_blob(
                digest_value,
                quarantined=True,
                blob_cache=verified_blobs,
            )

    def _require_blob(
        self,
        digest_value: str,
        *,
        quarantined: bool,
        blob_cache: _BlobReadCache,
    ) -> int:
        cache_key = (quarantined, digest_value)
        cached_size = blob_cache.get(cache_key)
        if cached_size is not None:
            return cached_size
        try:
            payload = (
                self.store.get_quarantined(digest_value)
                if quarantined
                else self.store.get(digest_value)
            )
        except (KeyError, OSError, ValueError) as exc:
            namespace = "quarantined" if quarantined else "ordinary"
            raise ResearchJournalIntegrityError(
                f"missing {namespace} research blob {digest_value}"
            ) from exc
        if sha256_digest(payload) != digest_value:
            raise ResearchJournalIntegrityError(
                f"research blob bytes differ from {digest_value}"
            )
        payload_size = len(payload)
        blob_cache[cache_key] = payload_size
        return payload_size

    def _append_model(self, kind: str, model: object) -> CanonicalRecord:
        identity_field = getattr(type(model), "IDENTITY_FIELD", None)
        if type(identity_field) is not str:
            raise TypeError("journal model has no identity field")
        identity = getattr(model, identity_field)
        payload = canonical_json_bytes(model.to_dict())  # type: ignore[attr-defined]
        return self.ledger.append_record(
            kind,
            payload,
            identity_field=identity_field,
            expected_id=identity,
        )

    def _is_exact_record(self, kind: str, model: object) -> bool:
        identity_field = getattr(type(model), "IDENTITY_FIELD", None)
        if type(identity_field) is not str:
            raise TypeError("journal model has no identity field")
        identity = getattr(model, identity_field)
        try:
            record = self.ledger.get_record(identity)
        except KeyError:
            return False
        expected = canonical_json_bytes(model.to_dict())  # type: ignore[attr-defined]
        if record.kind != kind or record.canonical_bytes != expected:
            raise ResearchJournalIntegrityError(
                "journal identity already names another immutable record"
            )
        return True

    def _get_kind(self, digest_value: str, kind: str) -> CanonicalRecord:
        try:
            record = self.ledger.get_record(digest_value)
        except KeyError as exc:
            raise ResearchJournalIntegrityError(
                f"missing durable {kind} record {digest_value}"
            ) from exc
        if record.kind != kind:
            raise ResearchJournalIntegrityError(
                f"record {digest_value} has kind {record.kind!r}, expected {kind!r}"
            )
        return record

    def _records(self, kind: str, model_type: type[ModelT]) -> tuple[ModelT, ...]:
        return tuple(
            self._parse_record(record, kind, model_type)
            for record in self.ledger.records(kind=kind)
        )

    @staticmethod
    def _parse_record(
        record: CanonicalRecord,
        kind: str,
        model_type: type[ModelT],
    ) -> ModelT:
        if record.kind != kind:
            raise ResearchJournalIntegrityError(
                f"journal record kind differs from {kind!r}"
            )
        try:
            decoded = json.loads(record.canonical_bytes.decode("utf-8"))
            model = model_type.from_dict(decoded)
        except (TypeError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ResearchJournalIntegrityError(
                f"invalid canonical {kind} record"
            ) from exc
        identity_field = model_type.IDENTITY_FIELD
        assert identity_field is not None
        if getattr(model, identity_field) != record.content_id:
            raise ResearchJournalIntegrityError(
                f"{kind} ledger identity differs from its model identity"
            )
        return model


resolve_strict_model_annotations(
    ResearchInitialGraph,
    ResearchCampaignSpec,
    ResearchStepDecision,
    ResearchStepTerminal,
    ResearchCampaignTerminal,
)


__all__ = [
    "ACTION_RECORD_KIND",
    "CAMPAIGN_SPEC_RECORD_KIND",
    "CAMPAIGN_TERMINAL_RECORD_KIND",
    "CHECK_RECORD_KIND",
    "DELTA_RECORD_KIND",
    "ENVELOPE_RECORD_KIND",
    "FRONTIER_TRANSITION_PROFILE",
    "INITIAL_GRAPH_RECORD_KIND",
    "LEGACY_STEP_DECISION_PROFILE",
    "MAX_CANDIDATE_ACTIONS",
    "ORDERED_FIRST_SELECTOR",
    "ResearchCampaignSpec",
    "ResearchCampaignTerminal",
    "ResearchInitialGraph",
    "ResearchJournal",
    "ResearchJournalIntegrityError",
    "ResearchJournalState",
    "ResearchStepDecision",
    "ResearchStepOutcome",
    "ResearchStepTerminal",
    "ResearchStopReason",
    "STEP_DECISION_PROFILE",
    "STEP_DECISION_RECORD_KIND",
    "STEP_TERMINAL_RECORD_KIND",
    "SUBMISSION_RECORD_KIND",
    "TELEMETRY_RECORD_KIND",
    "reduce_research_journal",
    "research_frontier_digest",
]
