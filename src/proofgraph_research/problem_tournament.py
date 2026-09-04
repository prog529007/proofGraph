"""Bounded, authority-inert feasibility tournaments for research problems.

This module ranks *research targets*, not mathematical truth.  Candidate
dossiers bind exact statement and evidence payload digests; evaluators return
criterion-by-criterion comparative estimates; the coordinator deterministically
aggregates those estimates into round-robin standings.  Every persisted record
states that it creates no claim status or closure.

The workflow is deliberately independent of a concrete model provider.  A
caller may run each :class:`TournamentEvaluationTask` through the ordinary
ProofGraph research-node boundary (and therefore its resource budgets), then
call :func:`score_problem_tournament`.  For small/local experiments,
:func:`run_problem_tournament` provides a bounded synchronous composition with
no retries.  An all-abstain ballot is the canonical way to preserve an
evaluator failure or lack of evidence; missing tasks are never silently
imputed.

The final report can be returned as a :class:`~proofgraph.research.ResearchOutputBlob`.
If its payload digest is included in a research graph delta's opaque observation
digests, the existing observer and web UI expose it without acquiring any new
authority or mutation endpoint.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum
import re
from typing import ClassVar, Protocol, runtime_checkable

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    validate_digest,
)
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY, ResearchOutputBlob


TOURNAMENT_DOSSIER_PROFILE = "proofgraph.research.problem-dossier/1"
TOURNAMENT_RUBRIC_PROFILE = "proofgraph.research.feasibility-rubric/1"
TOURNAMENT_SPEC_PROFILE = "proofgraph.research.problem-tournament-spec/1"
TOURNAMENT_PAIRING_PROFILE = "proofgraph.research.problem-pairing/1"
TOURNAMENT_TASK_PROFILE = "proofgraph.research.problem-evaluation-task/1"
TOURNAMENT_BALLOT_PROFILE = "proofgraph.research.problem-feasibility-ballot/1"
TOURNAMENT_MATCH_PROFILE = "proofgraph.research.problem-match-result/1"
TOURNAMENT_REPORT_PROFILE = "proofgraph.research.problem-tournament-report/1"

ROUND_ROBIN_SCHEDULE_PROFILE = "proofgraph.research.schedule.round-robin/1"
WEIGHTED_SCORE_AGGREGATION_PROFILE = (
    "proofgraph.research.aggregation.evidence-covered-weighted-score/1"
)
DETERMINISTIC_TIEBREAK_PROFILE = (
    "points,score-difference,wins,opponent-points,rubric-criteria,candidate-id/1"
)
TOURNAMENT_REPORT_MEDIA_TYPE = (
    "application/vnd.proofgraph.problem-feasibility-tournament+json"
)

MAX_TOURNAMENT_CANDIDATES = 32
MAX_TOURNAMENT_CRITERIA = 16
MAX_TOURNAMENT_EVALUATORS = 8
MAX_TOURNAMENT_EVIDENCE_ITEMS = 256
MAX_TOURNAMENT_EVALUATIONS = 4096
MAX_UNCERTAINTY_CODES = 64
MAX_TEXT_BYTES = 4096

_TOKEN_RE = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")


class ProblemTournamentError(ValueError):
    """A tournament declaration, ballot, or deterministic replay is invalid."""


class TournamentEvaluatorKind(str, Enum):
    HUMAN = "human"
    MODEL = "model"
    TOOL = "tool"
    HYBRID = "hybrid"


class TournamentEntryClass(str, Enum):
    PROSPECTIVE = "prospective"
    CONTROL = "control"


class EligibilityGateOutcome(str, Enum):
    SATISFIED = "satisfied"
    UNSATISFIED = "unsatisfied"
    UNCERTAIN = "uncertain"


class TournamentPresentationOrder(str, Enum):
    LEFT_FIRST = "left_first"
    RIGHT_FIRST = "right_first"


class CriterionPreference(str, Enum):
    LEFT = "left"
    RIGHT = "right"
    TIE = "tie"
    ABSTAIN = "abstain"


class TournamentMatchStatus(str, Enum):
    COMPLETE = "complete"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


def _fail(message: str) -> None:
    raise SchemaValidationError(message)


def _digest(value: object, label: str, *, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"{label} must be a canonical digest") from exc


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN_RE.fullmatch(value) is None:
        _fail(f"{label} must be a lowercase tournament token")
    return value


def _text(value: object, label: str, *, maximum: int = MAX_TEXT_BYTES) -> str:
    if type(value) is not str or not value or value.strip() != value:
        _fail(f"{label} must be nonempty trimmed text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise SchemaValidationError(f"{label} must be Unicode text") from exc
    if size > maximum:
        _fail(f"{label} exceeds its byte cap")
    return value


def _bounded_int(value: object, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _sorted_unique_tokens(
    values: tuple[str, ...], label: str, *, maximum: int = MAX_UNCERTAINTY_CODES
) -> None:
    if type(values) is not tuple or len(values) > maximum:
        _fail(f"{label} must be a bounded tuple")
    for index, value in enumerate(values):
        _token(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _sorted_unique_digests(
    values: tuple[str, ...], label: str, *, maximum: int
) -> None:
    if type(values) is not tuple or len(values) > maximum:
        _fail(f"{label} must be a bounded tuple")
    for index, value in enumerate(values):
        _digest(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _authority_constants(
    *,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
    mathematical_authority: object,
) -> None:
    if authority_effect != NO_AUTHORITY:
        _fail("tournament records cannot have an authority effect")
    if closure_created is not False or authoritative_status_created is not False:
        _fail("tournament records cannot create closure or claim status")
    if mathematical_authority is not False:
        _fail("feasibility rankings cannot be mathematical authority")


def _round_div(numerator: int, denominator: int) -> int:
    """Round a nonnegative rational half upward using integers only."""

    if numerator < 0 or denominator <= 0:
        raise ProblemTournamentError("internal tournament division is invalid")
    return (2 * numerator + denominator) // (2 * denominator)


@dataclass(frozen=True, slots=True, kw_only=True)
class TournamentEvidenceItem(StrictModel):
    """One exact source/summary binding in a candidate dossier."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    evidence_kind: str
    source_url: str
    source_title: str
    source_date: str | None = None
    retrieved_date: str
    evidence_claim: str
    claim_is_verbatim: bool
    source_payload_digest: str
    summary_payload_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.evidence_digest, "TournamentEvidenceItem.evidence_digest", draft=True)
        _token(self.evidence_kind, "TournamentEvidenceItem.evidence_kind")
        _text(self.source_url, "TournamentEvidenceItem.source_url")
        if (
            not self.source_url.startswith(("https://", "http://"))
            or any(character.isspace() for character in self.source_url)
        ):
            _fail("TournamentEvidenceItem.source_url must be an HTTP(S) URL")
        _text(self.source_title, "TournamentEvidenceItem.source_title")
        if self.source_date is not None and _DATE_RE.fullmatch(self.source_date) is None:
            _fail("TournamentEvidenceItem.source_date must be YYYY-MM-DD when known")
        if _DATE_RE.fullmatch(self.retrieved_date) is None:
            _fail("TournamentEvidenceItem.retrieved_date must be YYYY-MM-DD")
        _text(self.evidence_claim, "TournamentEvidenceItem.evidence_claim")
        if type(self.claim_is_verbatim) is not bool:
            _fail("TournamentEvidenceItem.claim_is_verbatim must be boolean")
        _digest(self.source_payload_digest, "TournamentEvidenceItem.source_payload_digest")
        _digest(self.summary_payload_digest, "TournamentEvidenceItem.summary_payload_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class EligibilityGateAssessment(StrictModel):
    """Dossier-owned evidence for one pre-bracket eligibility gate."""

    schema_version: int = SCHEMA_VERSION
    gate_id: str
    outcome: EligibilityGateOutcome
    evidence_digests: tuple[str, ...]
    rationale_payload_digest: str
    uncertainty_codes: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _token(self.gate_id, "EligibilityGateAssessment.gate_id")
        if type(self.outcome) is not EligibilityGateOutcome:
            _fail("EligibilityGateAssessment.outcome has wrong type")
        _sorted_unique_digests(
            self.evidence_digests,
            "EligibilityGateAssessment.evidence_digests",
            maximum=MAX_TOURNAMENT_EVIDENCE_ITEMS,
        )
        if not self.evidence_digests:
            _fail("an eligibility assessment must cite dossier evidence")
        _digest(
            self.rationale_payload_digest,
            "EligibilityGateAssessment.rationale_payload_digest",
        )
        _sorted_unique_tokens(
            self.uncertainty_codes,
            "EligibilityGateAssessment.uncertainty_codes",
        )
        if self.outcome is EligibilityGateOutcome.UNCERTAIN and not self.uncertainty_codes:
            _fail("an uncertain eligibility gate needs an uncertainty code")


@dataclass(frozen=True, slots=True, kw_only=True)
class ProblemCandidateDossier(StrictModel):
    """Canonical, status-free research material for one candidate problem."""

    IDENTITY_FIELD: ClassVar[str] = "dossier_digest"

    schema_version: int = SCHEMA_VERSION
    dossier_digest: str = ""
    candidate_id: str
    title: str
    entry_class: TournamentEntryClass
    statement_payload_digest: str
    domain_tags: tuple[str, ...]
    evidence_items: tuple[TournamentEvidenceItem, ...]
    eligibility_assessments: tuple[EligibilityGateAssessment, ...]
    declared_uncertainty_codes: tuple[str, ...]
    profile: str = TOURNAMENT_DOSSIER_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.dossier_digest, "ProblemCandidateDossier.dossier_digest", draft=True)
        _token(self.candidate_id, "ProblemCandidateDossier.candidate_id")
        _text(self.title, "ProblemCandidateDossier.title", maximum=512)
        if type(self.entry_class) is not TournamentEntryClass:
            _fail("ProblemCandidateDossier.entry_class has wrong type")
        _digest(
            self.statement_payload_digest,
            "ProblemCandidateDossier.statement_payload_digest",
        )
        _sorted_unique_tokens(
            self.domain_tags,
            "ProblemCandidateDossier.domain_tags",
            maximum=64,
        )
        if not self.domain_tags:
            _fail("ProblemCandidateDossier.domain_tags cannot be empty")
        if not 1 <= len(self.evidence_items) <= MAX_TOURNAMENT_EVIDENCE_ITEMS:
            _fail("ProblemCandidateDossier.evidence_items exceeds its count bound")
        evidence_ids: list[str] = []
        for item in self.evidence_items:
            item.require_valid_digest()
            evidence_ids.append(item.evidence_digest)
        if evidence_ids != sorted(set(evidence_ids)):
            _fail("dossier evidence items must be identity-sorted and duplicate-free")
        gate_ids = tuple(item.gate_id for item in self.eligibility_assessments)
        if gate_ids != tuple(sorted(set(gate_ids))):
            _fail("eligibility assessments must be gate-sorted and unique")
        available_evidence = set(evidence_ids)
        for assessment in self.eligibility_assessments:
            if not set(assessment.evidence_digests) <= available_evidence:
                _fail("eligibility assessment cites evidence outside its dossier")
        _sorted_unique_tokens(
            self.declared_uncertainty_codes,
            "ProblemCandidateDossier.declared_uncertainty_codes",
        )
        if self.profile != TOURNAMENT_DOSSIER_PROFILE:
            _fail("problem dossier profile changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )

    @property
    def evidence_digests(self) -> tuple[str, ...]:
        return tuple(item.evidence_digest for item in self.evidence_items)


@dataclass(frozen=True, slots=True, kw_only=True)
class FeasibilityCriterion(StrictModel):
    """One explicit weighted question and its endpoint scoring anchors."""

    schema_version: int = SCHEMA_VERSION
    criterion_id: str
    title: str
    question: str
    score_zero_anchor: str
    score_hundred_anchor: str
    weight_basis_points: int

    def __post_init__(self) -> None:
        super().__post_init__()
        _token(self.criterion_id, "FeasibilityCriterion.criterion_id")
        _text(self.title, "FeasibilityCriterion.title", maximum=512)
        _text(self.question, "FeasibilityCriterion.question")
        _text(self.score_zero_anchor, "FeasibilityCriterion.score_zero_anchor")
        _text(self.score_hundred_anchor, "FeasibilityCriterion.score_hundred_anchor")
        _bounded_int(
            self.weight_basis_points,
            "FeasibilityCriterion.weight_basis_points",
            1,
            10_000,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class FeasibilityEligibilityGate(StrictModel):
    """One mandatory, evidence-bound admission condition for a bracket."""

    schema_version: int = SCHEMA_VERSION
    gate_id: str
    title: str
    question: str
    entry_classes: tuple[TournamentEntryClass, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _token(self.gate_id, "FeasibilityEligibilityGate.gate_id")
        _text(self.title, "FeasibilityEligibilityGate.title", maximum=512)
        _text(self.question, "FeasibilityEligibilityGate.question")
        if not self.entry_classes:
            _fail("an eligibility gate must apply to at least one entry class")
        values = tuple(item.value for item in self.entry_classes)
        if values != tuple(sorted(set(values))):
            _fail("eligibility gate entry classes must be sorted and unique")


@dataclass(frozen=True, slots=True, kw_only=True)
class ProblemTournamentRubric(StrictModel):
    """Explicit comparison and aggregation policy for one tournament."""

    IDENTITY_FIELD: ClassVar[str] = "rubric_digest"

    schema_version: int = SCHEMA_VERSION
    rubric_digest: str = ""
    rubric_id: str
    eligibility_gates: tuple[FeasibilityEligibilityGate, ...]
    criteria: tuple[FeasibilityCriterion, ...]
    tie_break_criterion_ids: tuple[str, ...]
    required_ballots_per_match: int
    minimum_resolved_ballots_per_criterion: int
    tie_margin_basis_points: int
    schedule_profile: str = ROUND_ROBIN_SCHEDULE_PROFILE
    aggregation_profile: str = WEIGHTED_SCORE_AGGREGATION_PROFILE
    tiebreak_profile: str = DETERMINISTIC_TIEBREAK_PROFILE
    profile: str = TOURNAMENT_RUBRIC_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.rubric_digest, "ProblemTournamentRubric.rubric_digest", draft=True)
        _token(self.rubric_id, "ProblemTournamentRubric.rubric_id")
        if not 1 <= len(self.eligibility_gates) <= MAX_TOURNAMENT_CRITERIA:
            _fail("tournament eligibility-gate count is outside its bound")
        gate_ids = tuple(item.gate_id for item in self.eligibility_gates)
        if gate_ids != tuple(sorted(set(gate_ids))):
            _fail("tournament eligibility gates must be id-sorted and unique")
        if not 1 <= len(self.criteria) <= MAX_TOURNAMENT_CRITERIA:
            _fail("tournament criterion count is outside its bound")
        criterion_ids = tuple(item.criterion_id for item in self.criteria)
        if criterion_ids != tuple(sorted(set(criterion_ids))):
            _fail("tournament criteria must be id-sorted and duplicate-free")
        if sum(item.weight_basis_points for item in self.criteria) != 10_000:
            _fail("tournament criterion weights must sum to 10000 basis points")
        if (
            self.tie_break_criterion_ids != tuple(dict.fromkeys(self.tie_break_criterion_ids))
            or set(self.tie_break_criterion_ids) != set(criterion_ids)
        ):
            _fail("tie-break criteria must be an exact criterion permutation")
        _bounded_int(
            self.required_ballots_per_match,
            "ProblemTournamentRubric.required_ballots_per_match",
            1,
            MAX_TOURNAMENT_EVALUATORS,
        )
        _bounded_int(
            self.minimum_resolved_ballots_per_criterion,
            "ProblemTournamentRubric.minimum_resolved_ballots_per_criterion",
            1,
            self.required_ballots_per_match,
        )
        _bounded_int(
            self.tie_margin_basis_points,
            "ProblemTournamentRubric.tie_margin_basis_points",
            0,
            10_000,
        )
        if (
            self.schedule_profile != ROUND_ROBIN_SCHEDULE_PROFILE
            or self.aggregation_profile != WEIGHTED_SCORE_AGGREGATION_PROFILE
            or self.tiebreak_profile != DETERMINISTIC_TIEBREAK_PROFILE
            or self.profile != TOURNAMENT_RUBRIC_PROFILE
        ):
            _fail("tournament rubric policy/profile changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class TournamentEvaluatorSlot(StrictModel):
    """One declared independent evaluation position in every match."""

    IDENTITY_FIELD: ClassVar[str] = "slot_digest"

    schema_version: int = SCHEMA_VERSION
    slot_digest: str = ""
    slot_id: str
    evaluator_kind: TournamentEvaluatorKind
    evaluator_identity_digest: str
    evaluator_profile_digest: str
    independence_group: str
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.slot_digest, "TournamentEvaluatorSlot.slot_digest", draft=True)
        _token(self.slot_id, "TournamentEvaluatorSlot.slot_id")
        if type(self.evaluator_kind) is not TournamentEvaluatorKind:
            _fail("TournamentEvaluatorSlot.evaluator_kind has wrong type")
        _digest(
            self.evaluator_identity_digest,
            "TournamentEvaluatorSlot.evaluator_identity_digest",
        )
        _digest(
            self.evaluator_profile_digest,
            "TournamentEvaluatorSlot.evaluator_profile_digest",
        )
        _token(self.independence_group, "TournamentEvaluatorSlot.independence_group")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ProblemTournamentSpec(StrictModel):
    """Immutable tournament population, evaluator roster, and call bound."""

    IDENTITY_FIELD: ClassVar[str] = "tournament_digest"

    schema_version: int = SCHEMA_VERSION
    tournament_digest: str = ""
    tournament_id: str
    rubric_digest: str
    entry_class: TournamentEntryClass
    dossier_digests: tuple[str, ...]
    evaluator_slots: tuple[TournamentEvaluatorSlot, ...]
    max_evaluations: int
    profile: str = TOURNAMENT_SPEC_PROFILE
    schedule_profile: str = ROUND_ROBIN_SCHEDULE_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.tournament_digest, "ProblemTournamentSpec.tournament_digest", draft=True)
        _token(self.tournament_id, "ProblemTournamentSpec.tournament_id")
        _digest(self.rubric_digest, "ProblemTournamentSpec.rubric_digest")
        if type(self.entry_class) is not TournamentEntryClass:
            _fail("ProblemTournamentSpec.entry_class has wrong type")
        _sorted_unique_digests(
            self.dossier_digests,
            "ProblemTournamentSpec.dossier_digests",
            maximum=MAX_TOURNAMENT_CANDIDATES,
        )
        if not 2 <= len(self.dossier_digests) <= MAX_TOURNAMENT_CANDIDATES:
            _fail("tournament requires between 2 and 32 candidate dossiers")
        if not 1 <= len(self.evaluator_slots) <= MAX_TOURNAMENT_EVALUATORS:
            _fail("tournament evaluator slot count is outside its bound")
        slot_ids: list[str] = []
        slot_digests: list[str] = []
        for slot in self.evaluator_slots:
            slot.require_valid_digest()
            slot_ids.append(slot.slot_id)
            slot_digests.append(slot.slot_digest)
        if slot_ids != sorted(set(slot_ids)) or len(slot_digests) != len(set(slot_digests)):
            _fail("tournament evaluator slots must be id-sorted and unique")
        expected_evaluations = (
            len(self.dossier_digests)
            * (len(self.dossier_digests) - 1)
            // 2
            * len(self.evaluator_slots)
        )
        _bounded_int(
            self.max_evaluations,
            "ProblemTournamentSpec.max_evaluations",
            expected_evaluations,
            MAX_TOURNAMENT_EVALUATIONS,
        )
        if self.profile != TOURNAMENT_SPEC_PROFILE or self.schedule_profile != ROUND_ROBIN_SCHEDULE_PROFILE:
            _fail("tournament spec profile changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )

    @property
    def expected_evaluations(self) -> int:
        return (
            len(self.dossier_digests)
            * (len(self.dossier_digests) - 1)
            // 2
            * len(self.evaluator_slots)
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class TournamentPairing(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "pairing_digest"

    schema_version: int = SCHEMA_VERSION
    pairing_digest: str = ""
    tournament_digest: str
    round_index: int
    pairing_index: int
    left_dossier_digest: str
    right_dossier_digest: str
    profile: str = TOURNAMENT_PAIRING_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.pairing_digest, "TournamentPairing.pairing_digest", draft=True)
        _digest(self.tournament_digest, "TournamentPairing.tournament_digest")
        _bounded_int(self.round_index, "TournamentPairing.round_index", 0, MAX_TOURNAMENT_CANDIDATES)
        _bounded_int(self.pairing_index, "TournamentPairing.pairing_index", 0, MAX_TOURNAMENT_CANDIDATES)
        left = _digest(self.left_dossier_digest, "TournamentPairing.left_dossier_digest")
        right = _digest(self.right_dossier_digest, "TournamentPairing.right_dossier_digest")
        if left == right:
            _fail("a tournament pairing requires distinct dossiers")
        if self.profile != TOURNAMENT_PAIRING_PROFILE:
            _fail("tournament pairing profile changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class TournamentEvaluationTask(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "task_digest"

    schema_version: int = SCHEMA_VERSION
    task_digest: str = ""
    tournament_digest: str
    pairing_digest: str
    rubric_digest: str
    left_dossier_digest: str
    right_dossier_digest: str
    evaluator_slot_digest: str
    presentation_order: TournamentPresentationOrder
    profile: str = TOURNAMENT_TASK_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.task_digest, "TournamentEvaluationTask.task_digest", draft=True)
        for name in (
            "tournament_digest",
            "pairing_digest",
            "rubric_digest",
            "left_dossier_digest",
            "right_dossier_digest",
            "evaluator_slot_digest",
        ):
            _digest(getattr(self, name), f"TournamentEvaluationTask.{name}")
        if self.left_dossier_digest == self.right_dossier_digest:
            _fail("a tournament task requires distinct dossiers")
        if type(self.presentation_order) is not TournamentPresentationOrder:
            _fail("tournament presentation order has wrong type")
        if self.profile != TOURNAMENT_TASK_PROFILE:
            _fail("tournament task profile changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CriterionAssessment(StrictModel):
    """One evaluator's evidence-bound estimate for one rubric criterion."""

    schema_version: int = SCHEMA_VERSION
    criterion_id: str
    preference: CriterionPreference
    left_score: int
    right_score: int
    confidence_basis_points: int
    left_evidence_digests: tuple[str, ...]
    right_evidence_digests: tuple[str, ...]
    uncertainty_codes: tuple[str, ...]
    rationale_payload_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _token(self.criterion_id, "CriterionAssessment.criterion_id")
        if type(self.preference) is not CriterionPreference:
            _fail("CriterionAssessment.preference has wrong type")
        _bounded_int(self.left_score, "CriterionAssessment.left_score", 0, 100)
        _bounded_int(self.right_score, "CriterionAssessment.right_score", 0, 100)
        _bounded_int(
            self.confidence_basis_points,
            "CriterionAssessment.confidence_basis_points",
            0,
            10_000,
        )
        _sorted_unique_digests(
            self.left_evidence_digests,
            "CriterionAssessment.left_evidence_digests",
            maximum=MAX_TOURNAMENT_EVIDENCE_ITEMS,
        )
        _sorted_unique_digests(
            self.right_evidence_digests,
            "CriterionAssessment.right_evidence_digests",
            maximum=MAX_TOURNAMENT_EVIDENCE_ITEMS,
        )
        _sorted_unique_tokens(
            self.uncertainty_codes,
            "CriterionAssessment.uncertainty_codes",
        )
        _digest(
            self.rationale_payload_digest,
            "CriterionAssessment.rationale_payload_digest",
        )
        if self.preference is CriterionPreference.ABSTAIN:
            if (
                self.left_score != 0
                or self.right_score != 0
                or self.confidence_basis_points != 0
                or not self.uncertainty_codes
            ):
                _fail("an abstention must carry zero scores/confidence and uncertainty")
            return
        if not self.left_evidence_digests or not self.right_evidence_digests:
            _fail("a scored assessment needs evidence for both candidates")
        expected = (
            CriterionPreference.LEFT
            if self.left_score > self.right_score
            else CriterionPreference.RIGHT
            if self.right_score > self.left_score
            else CriterionPreference.TIE
        )
        if self.preference is not expected:
            _fail("criterion preference must agree with the declared scores")
        if self.confidence_basis_points < 10_000 and not self.uncertainty_codes:
            _fail("less-than-certain assessments must preserve uncertainty codes")


@dataclass(frozen=True, slots=True, kw_only=True)
class ProblemFeasibilityBallot(StrictModel):
    """One non-authoritative evaluation of one exact pairing/task."""

    IDENTITY_FIELD: ClassVar[str] = "ballot_digest"

    schema_version: int = SCHEMA_VERSION
    ballot_digest: str = ""
    tournament_digest: str
    task_digest: str
    pairing_digest: str
    rubric_digest: str
    left_dossier_digest: str
    right_dossier_digest: str
    evaluator_slot_digest: str
    evaluator_identity_digest: str
    evaluator_kind: TournamentEvaluatorKind
    assessments: tuple[CriterionAssessment, ...]
    declared_limitation_codes: tuple[str, ...]
    profile: str = TOURNAMENT_BALLOT_PROFILE
    estimate_kind: str = "comparative-feasibility"
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.ballot_digest, "ProblemFeasibilityBallot.ballot_digest", draft=True)
        for name in (
            "tournament_digest",
            "task_digest",
            "pairing_digest",
            "rubric_digest",
            "left_dossier_digest",
            "right_dossier_digest",
            "evaluator_slot_digest",
            "evaluator_identity_digest",
        ):
            _digest(getattr(self, name), f"ProblemFeasibilityBallot.{name}")
        if type(self.evaluator_kind) is not TournamentEvaluatorKind:
            _fail("ballot evaluator kind has wrong type")
        if not 1 <= len(self.assessments) <= MAX_TOURNAMENT_CRITERIA:
            _fail("ballot assessment count is outside its bound")
        criterion_ids = tuple(item.criterion_id for item in self.assessments)
        if criterion_ids != tuple(sorted(set(criterion_ids))):
            _fail("ballot assessments must be criterion-sorted and unique")
        _sorted_unique_tokens(
            self.declared_limitation_codes,
            "ProblemFeasibilityBallot.declared_limitation_codes",
        )
        if any(
            item.preference is CriterionPreference.ABSTAIN
            for item in self.assessments
        ) and not self.declared_limitation_codes:
            _fail("a ballot containing abstentions must declare a limitation")
        if self.profile != TOURNAMENT_BALLOT_PROFILE or self.estimate_kind != "comparative-feasibility":
            _fail("tournament ballot profile/estimate kind changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CriterionMatchSummary(StrictModel):
    schema_version: int = SCHEMA_VERSION
    criterion_id: str
    resolved_ballots: int
    abstentions: int
    left_preference_count: int
    right_preference_count: int
    tie_preference_count: int
    left_score_basis_points: int
    right_score_basis_points: int
    mean_confidence_basis_points: int
    dissent_present: bool
    left_evidence_digests: tuple[str, ...]
    right_evidence_digests: tuple[str, ...]
    uncertainty_codes: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _token(self.criterion_id, "CriterionMatchSummary.criterion_id")
        for name in (
            "resolved_ballots",
            "abstentions",
            "left_preference_count",
            "right_preference_count",
            "tie_preference_count",
        ):
            _bounded_int(getattr(self, name), f"CriterionMatchSummary.{name}", 0, MAX_TOURNAMENT_EVALUATORS)
        for name in (
            "left_score_basis_points",
            "right_score_basis_points",
            "mean_confidence_basis_points",
        ):
            _bounded_int(getattr(self, name), f"CriterionMatchSummary.{name}", 0, 10_000)
        if type(self.dissent_present) is not bool:
            _fail("CriterionMatchSummary.dissent_present must be boolean")
        if (
            self.left_preference_count
            + self.right_preference_count
            + self.tie_preference_count
            != self.resolved_ballots
        ):
            _fail("criterion preference counts do not balance")
        _sorted_unique_digests(
            self.left_evidence_digests,
            "CriterionMatchSummary.left_evidence_digests",
            maximum=MAX_TOURNAMENT_EVIDENCE_ITEMS,
        )
        _sorted_unique_digests(
            self.right_evidence_digests,
            "CriterionMatchSummary.right_evidence_digests",
            maximum=MAX_TOURNAMENT_EVIDENCE_ITEMS,
        )
        _sorted_unique_tokens(
            self.uncertainty_codes,
            "CriterionMatchSummary.uncertainty_codes",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class TournamentMatchResult(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "result_digest"

    schema_version: int = SCHEMA_VERSION
    result_digest: str = ""
    tournament_digest: str
    pairing_digest: str
    left_dossier_digest: str
    right_dossier_digest: str
    ballot_digests: tuple[str, ...]
    status: TournamentMatchStatus
    # StrictModel omits ``None`` values from canonical JSON.  A default is
    # therefore required so completed draws and unresolved matches round-trip
    # through ``from_dict`` instead of becoming constructor-invalid records.
    winner_dossier_digest: str | None = None
    left_score_basis_points: int
    right_score_basis_points: int
    left_match_points: int
    right_match_points: int
    criterion_summaries: tuple[CriterionMatchSummary, ...]
    dissent_present: bool
    reason_codes: tuple[str, ...]
    profile: str = TOURNAMENT_MATCH_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.result_digest, "TournamentMatchResult.result_digest", draft=True)
        for name in ("tournament_digest", "pairing_digest", "left_dossier_digest", "right_dossier_digest"):
            _digest(getattr(self, name), f"TournamentMatchResult.{name}")
        _sorted_unique_digests(
            self.ballot_digests,
            "TournamentMatchResult.ballot_digests",
            maximum=MAX_TOURNAMENT_EVALUATORS,
        )
        if type(self.status) is not TournamentMatchStatus:
            _fail("tournament match status has wrong type")
        if self.winner_dossier_digest is not None:
            _digest(self.winner_dossier_digest, "TournamentMatchResult.winner_dossier_digest")
            if self.winner_dossier_digest not in {
                self.left_dossier_digest,
                self.right_dossier_digest,
            }:
                _fail("match winner is not a paired dossier")
        for name in ("left_score_basis_points", "right_score_basis_points"):
            _bounded_int(getattr(self, name), f"TournamentMatchResult.{name}", 0, 10_000)
        for name in ("left_match_points", "right_match_points"):
            _bounded_int(getattr(self, name), f"TournamentMatchResult.{name}", 0, 3)
        criterion_ids = tuple(item.criterion_id for item in self.criterion_summaries)
        if criterion_ids != tuple(sorted(set(criterion_ids))):
            _fail("match criterion summaries must be criterion-sorted and unique")
        if type(self.dissent_present) is not bool:
            _fail("TournamentMatchResult.dissent_present must be boolean")
        _sorted_unique_tokens(self.reason_codes, "TournamentMatchResult.reason_codes")
        if not self.reason_codes:
            _fail("a tournament match result needs a reason code")
        if self.status is TournamentMatchStatus.INSUFFICIENT_EVIDENCE:
            if self.winner_dossier_digest is not None or self.left_match_points != 0 or self.right_match_points != 0:
                _fail("an unresolved match cannot name a winner or award points")
        elif self.winner_dossier_digest is None:
            if self.left_match_points != 1 or self.right_match_points != 1:
                _fail("a completed tie must award one point to each candidate")
        elif self.winner_dossier_digest == self.left_dossier_digest:
            if self.left_match_points != 3 or self.right_match_points != 0:
                _fail("a left win must award 3-0 match points")
        elif self.left_match_points != 0 or self.right_match_points != 3:
            _fail("a right win must award 0-3 match points")
        if self.profile != TOURNAMENT_MATCH_PROFILE:
            _fail("tournament match-result profile changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class StandingCriterionScore(StrictModel):
    schema_version: int = SCHEMA_VERSION
    criterion_id: str
    score_basis_points: int

    def __post_init__(self) -> None:
        super().__post_init__()
        _token(self.criterion_id, "StandingCriterionScore.criterion_id")
        _bounded_int(self.score_basis_points, "StandingCriterionScore.score_basis_points", 0, 10_000)


@dataclass(frozen=True, slots=True, kw_only=True)
class TournamentStanding(StrictModel):
    schema_version: int = SCHEMA_VERSION
    rank: int
    candidate_id: str
    dossier_digest: str
    matches_scheduled: int
    matches_completed: int
    wins: int
    draws: int
    losses: int
    unresolved: int
    tournament_points: int
    score_for_basis_points: int
    score_against_basis_points: int
    score_difference_basis_points: int
    opponent_points: int
    criterion_scores: tuple[StandingCriterionScore, ...]
    substantive_tie: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        _bounded_int(self.rank, "TournamentStanding.rank", 1, MAX_TOURNAMENT_CANDIDATES)
        _token(self.candidate_id, "TournamentStanding.candidate_id")
        _digest(self.dossier_digest, "TournamentStanding.dossier_digest")
        maximum_matches = MAX_TOURNAMENT_CANDIDATES - 1
        for name in ("matches_scheduled", "matches_completed", "wins", "draws", "losses", "unresolved"):
            _bounded_int(getattr(self, name), f"TournamentStanding.{name}", 0, maximum_matches)
        if self.matches_completed + self.unresolved != self.matches_scheduled:
            _fail("standing scheduled-match counts do not balance")
        if self.wins + self.draws + self.losses != self.matches_completed:
            _fail("standing completed-match counts do not balance")
        _bounded_int(self.tournament_points, "TournamentStanding.tournament_points", 0, 3 * maximum_matches)
        max_score = 10_000 * maximum_matches
        _bounded_int(self.score_for_basis_points, "TournamentStanding.score_for_basis_points", 0, max_score)
        _bounded_int(self.score_against_basis_points, "TournamentStanding.score_against_basis_points", 0, max_score)
        _bounded_int(self.score_difference_basis_points, "TournamentStanding.score_difference_basis_points", -max_score, max_score)
        _bounded_int(self.opponent_points, "TournamentStanding.opponent_points", 0, 3 * maximum_matches * maximum_matches)
        criterion_ids = tuple(item.criterion_id for item in self.criterion_scores)
        if criterion_ids != tuple(sorted(set(criterion_ids))):
            _fail("standing criterion scores must be id-sorted and unique")
        if type(self.substantive_tie) is not bool:
            _fail("TournamentStanding.substantive_tie must be boolean")


@dataclass(frozen=True, slots=True, kw_only=True)
class ProblemTournamentReport(StrictModel):
    """Compact manifest and deterministic standings suitable for UI preview."""

    IDENTITY_FIELD: ClassVar[str] = "report_digest"

    schema_version: int = SCHEMA_VERSION
    report_digest: str = ""
    tournament_digest: str
    rubric_digest: str
    entry_class: TournamentEntryClass
    dossier_digests: tuple[str, ...]
    pairing_digests: tuple[str, ...]
    task_digests: tuple[str, ...]
    ballot_digests: tuple[str, ...]
    match_result_digests: tuple[str, ...]
    standings: tuple[TournamentStanding, ...]
    evaluation_count: int
    abstained_assessment_count: int
    dissenting_match_count: int
    unresolved_match_count: int
    profile: str = TOURNAMENT_REPORT_PROFILE
    ranking_semantics: str = "research-priority-only"
    votes_are_mathematical_evidence: bool = False
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.report_digest, "ProblemTournamentReport.report_digest", draft=True)
        _digest(self.tournament_digest, "ProblemTournamentReport.tournament_digest")
        _digest(self.rubric_digest, "ProblemTournamentReport.rubric_digest")
        if type(self.entry_class) is not TournamentEntryClass:
            _fail("ProblemTournamentReport.entry_class has wrong type")
        _sorted_unique_digests(self.dossier_digests, "ProblemTournamentReport.dossier_digests", maximum=MAX_TOURNAMENT_CANDIDATES)
        max_pairings = MAX_TOURNAMENT_CANDIDATES * (MAX_TOURNAMENT_CANDIDATES - 1) // 2
        _sorted_unique_digests(self.pairing_digests, "ProblemTournamentReport.pairing_digests", maximum=max_pairings)
        _sorted_unique_digests(self.task_digests, "ProblemTournamentReport.task_digests", maximum=MAX_TOURNAMENT_EVALUATIONS)
        _sorted_unique_digests(self.ballot_digests, "ProblemTournamentReport.ballot_digests", maximum=MAX_TOURNAMENT_EVALUATIONS)
        _sorted_unique_digests(self.match_result_digests, "ProblemTournamentReport.match_result_digests", maximum=max_pairings)
        ranks = tuple(item.rank for item in self.standings)
        if ranks != tuple(range(1, len(self.standings) + 1)):
            _fail("tournament standings must have contiguous rank order")
        _bounded_int(self.evaluation_count, "ProblemTournamentReport.evaluation_count", 0, MAX_TOURNAMENT_EVALUATIONS)
        _bounded_int(self.abstained_assessment_count, "ProblemTournamentReport.abstained_assessment_count", 0, MAX_TOURNAMENT_EVALUATIONS * MAX_TOURNAMENT_CRITERIA)
        _bounded_int(self.dissenting_match_count, "ProblemTournamentReport.dissenting_match_count", 0, max_pairings)
        _bounded_int(self.unresolved_match_count, "ProblemTournamentReport.unresolved_match_count", 0, max_pairings)
        if (
            self.profile != TOURNAMENT_REPORT_PROFILE
            or self.ranking_semantics != "research-priority-only"
            or self.votes_are_mathematical_evidence is not False
        ):
            _fail("tournament report semantics/profile changed")
        _authority_constants(
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            mathematical_authority=self.mathematical_authority,
        )

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        return canonical_json_bytes(self.to_dict())


@dataclass(frozen=True, slots=True)
class ProblemTournamentRun:
    """All records needed to replay and audit one tournament."""

    spec: ProblemTournamentSpec
    rubric: ProblemTournamentRubric
    dossiers: tuple[ProblemCandidateDossier, ...]
    pairings: tuple[TournamentPairing, ...]
    tasks: tuple[TournamentEvaluationTask, ...]
    ballots: tuple[ProblemFeasibilityBallot, ...]
    match_results: tuple[TournamentMatchResult, ...]
    report: ProblemTournamentReport


@runtime_checkable
class ProblemTournamentEvaluator(Protocol):
    """Provider-independent, one-call-per-task comparative evaluator."""

    def evaluate(
        self,
        task: TournamentEvaluationTask,
        pairing: TournamentPairing,
        left: ProblemCandidateDossier,
        right: ProblemCandidateDossier,
        rubric: ProblemTournamentRubric,
        slot: TournamentEvaluatorSlot,
    ) -> ProblemFeasibilityBallot: ...


def make_problem_tournament_spec(
    *,
    tournament_id: str,
    rubric: ProblemTournamentRubric,
    dossiers: tuple[ProblemCandidateDossier, ...],
    evaluator_slots: tuple[TournamentEvaluatorSlot, ...],
    max_evaluations: int | None = None,
) -> ProblemTournamentSpec:
    """Bind validated dossiers and slots into an immutable tournament spec."""

    rubric.require_valid_digest()
    validated_dossiers = _validate_dossiers(dossiers)
    _require_dossier_eligibility(rubric, validated_dossiers)
    if len(evaluator_slots) != rubric.required_ballots_per_match:
        raise ProblemTournamentError("evaluator slot count differs from rubric")
    ordered_slots = tuple(sorted(evaluator_slots, key=lambda item: item.slot_id))
    for slot in ordered_slots:
        slot.require_valid_digest()
    dossier_digests = tuple(sorted(item.dossier_digest for item in validated_dossiers))
    expected = len(dossiers) * (len(dossiers) - 1) // 2 * len(ordered_slots)
    return ProblemTournamentSpec(
        tournament_id=tournament_id,
        rubric_digest=rubric.rubric_digest,
        entry_class=validated_dossiers[0].entry_class,
        dossier_digests=dossier_digests,
        evaluator_slots=ordered_slots,
        max_evaluations=expected if max_evaluations is None else max_evaluations,
    ).with_digest()


def build_round_robin_pairings(
    spec: ProblemTournamentSpec,
    dossiers: tuple[ProblemCandidateDossier, ...],
) -> tuple[TournamentPairing, ...]:
    """Return a deterministic circle-method schedule with each pair once."""

    spec.require_valid_digest()
    ordered = _validate_dossiers_for_spec(spec, dossiers)
    participants: list[str | None] = [item.dossier_digest for item in ordered]
    if len(participants) % 2:
        participants.append(None)
    rounds = len(participants) - 1
    candidate_order = {
        item.dossier_digest: (item.candidate_id, item.dossier_digest)
        for item in ordered
    }
    result: list[TournamentPairing] = []
    for round_index in range(rounds):
        raw_pairs: list[tuple[str, str]] = []
        for index in range(len(participants) // 2):
            first = participants[index]
            second = participants[-1 - index]
            if first is None or second is None:
                continue
            left, right = sorted((first, second), key=candidate_order.__getitem__)
            raw_pairs.append((left, right))
        raw_pairs.sort(key=lambda pair: (candidate_order[pair[0]], candidate_order[pair[1]]))
        for pairing_index, (left, right) in enumerate(raw_pairs):
            result.append(
                TournamentPairing(
                    tournament_digest=spec.tournament_digest,
                    round_index=round_index,
                    pairing_index=pairing_index,
                    left_dossier_digest=left,
                    right_dossier_digest=right,
                ).with_digest()
            )
        participants = [participants[0], participants[-1], *participants[1:-1]]
    expected_pairs = len(ordered) * (len(ordered) - 1) // 2
    observed_pairs = {
        frozenset((item.left_dossier_digest, item.right_dossier_digest))
        for item in result
    }
    if len(result) != expected_pairs or len(observed_pairs) != expected_pairs:
        raise ProblemTournamentError("round-robin scheduler did not cover each pair once")
    return tuple(result)


def build_tournament_tasks(
    spec: ProblemTournamentSpec,
    rubric: ProblemTournamentRubric,
    pairings: tuple[TournamentPairing, ...],
) -> tuple[TournamentEvaluationTask, ...]:
    """Expand pairings by the fixed evaluator roster, alternating presentation."""

    spec.require_valid_digest()
    rubric.require_valid_digest()
    if spec.rubric_digest != rubric.rubric_digest:
        raise ProblemTournamentError("spec and rubric differ")
    result: list[TournamentEvaluationTask] = []
    for pairing in pairings:
        pairing.require_valid_digest()
        if pairing.tournament_digest != spec.tournament_digest:
            raise ProblemTournamentError("pairing names another tournament")
        for slot_index, slot in enumerate(spec.evaluator_slots):
            parity = pairing.round_index + pairing.pairing_index + slot_index
            presentation = (
                TournamentPresentationOrder.LEFT_FIRST
                if parity % 2 == 0
                else TournamentPresentationOrder.RIGHT_FIRST
            )
            result.append(
                TournamentEvaluationTask(
                    tournament_digest=spec.tournament_digest,
                    pairing_digest=pairing.pairing_digest,
                    rubric_digest=rubric.rubric_digest,
                    left_dossier_digest=pairing.left_dossier_digest,
                    right_dossier_digest=pairing.right_dossier_digest,
                    evaluator_slot_digest=slot.slot_digest,
                    presentation_order=presentation,
                ).with_digest()
            )
    if len(result) != spec.expected_evaluations or len(result) > spec.max_evaluations:
        raise ProblemTournamentError("tournament task expansion exceeds its declared bound")
    return tuple(result)


def validate_problem_feasibility_ballot(
    ballot: ProblemFeasibilityBallot,
    *,
    task: TournamentEvaluationTask,
    pairing: TournamentPairing,
    rubric: ProblemTournamentRubric,
    left: ProblemCandidateDossier,
    right: ProblemCandidateDossier,
    slot: TournamentEvaluatorSlot,
) -> None:
    """Require exact task bindings and dossier-owned evidence references."""

    ballot.require_valid_digest()
    task.require_valid_digest()
    pairing.require_valid_digest()
    rubric.require_valid_digest()
    left.require_valid_digest()
    right.require_valid_digest()
    slot.require_valid_digest()
    bindings = (
        ballot.tournament_digest == task.tournament_digest == pairing.tournament_digest,
        ballot.task_digest == task.task_digest,
        ballot.pairing_digest == task.pairing_digest == pairing.pairing_digest,
        ballot.rubric_digest == task.rubric_digest == rubric.rubric_digest,
        ballot.left_dossier_digest == task.left_dossier_digest == pairing.left_dossier_digest == left.dossier_digest,
        ballot.right_dossier_digest == task.right_dossier_digest == pairing.right_dossier_digest == right.dossier_digest,
        ballot.evaluator_slot_digest == task.evaluator_slot_digest == slot.slot_digest,
        ballot.evaluator_identity_digest == slot.evaluator_identity_digest,
        ballot.evaluator_kind is slot.evaluator_kind,
    )
    if not all(bindings):
        raise ProblemTournamentError("ballot differs from its declared evaluation task")
    expected_criteria = tuple(item.criterion_id for item in rubric.criteria)
    if tuple(item.criterion_id for item in ballot.assessments) != expected_criteria:
        raise ProblemTournamentError("ballot does not assess the exact rubric criteria")
    left_evidence = set(left.evidence_digests)
    right_evidence = set(right.evidence_digests)
    for assessment in ballot.assessments:
        if not set(assessment.left_evidence_digests) <= left_evidence:
            raise ProblemTournamentError("ballot cites evidence outside the left dossier")
        if not set(assessment.right_evidence_digests) <= right_evidence:
            raise ProblemTournamentError("ballot cites evidence outside the right dossier")


def run_problem_tournament(
    spec: ProblemTournamentSpec,
    rubric: ProblemTournamentRubric,
    dossiers: tuple[ProblemCandidateDossier, ...],
    evaluator: ProblemTournamentEvaluator,
) -> ProblemTournamentRun:
    """Run the finite task schedule once, without retries, then score it."""

    if not isinstance(evaluator, ProblemTournamentEvaluator):
        raise ProblemTournamentError("tournament evaluator does not implement the protocol")
    ordered_dossiers = _validate_dossiers_for_spec(spec, dossiers)
    _require_dossier_eligibility(rubric, ordered_dossiers)
    dossier_by_digest = {item.dossier_digest: item for item in ordered_dossiers}
    slot_by_digest = {item.slot_digest: item for item in spec.evaluator_slots}
    pairings = build_round_robin_pairings(spec, ordered_dossiers)
    pairing_by_digest = {item.pairing_digest: item for item in pairings}
    tasks = build_tournament_tasks(spec, rubric, pairings)
    ballots: list[ProblemFeasibilityBallot] = []
    for task in tasks:
        pairing = pairing_by_digest[task.pairing_digest]
        slot = slot_by_digest[task.evaluator_slot_digest]
        left = dossier_by_digest[task.left_dossier_digest]
        right = dossier_by_digest[task.right_dossier_digest]
        ballot = evaluator.evaluate(task, pairing, left, right, rubric, slot)
        if type(ballot) is not ProblemFeasibilityBallot:
            raise ProblemTournamentError("tournament evaluator returned a wrong ballot type")
        validate_problem_feasibility_ballot(
            ballot,
            task=task,
            pairing=pairing,
            rubric=rubric,
            left=left,
            right=right,
            slot=slot,
        )
        ballots.append(ballot)
    return score_problem_tournament(spec, rubric, ordered_dossiers, tuple(ballots))


def score_problem_tournament(
    spec: ProblemTournamentSpec,
    rubric: ProblemTournamentRubric,
    dossiers: tuple[ProblemCandidateDossier, ...],
    ballots: tuple[ProblemFeasibilityBallot, ...],
) -> ProblemTournamentRun:
    """Validate a complete set of ballots and derive deterministic standings."""

    spec.require_valid_digest()
    rubric.require_valid_digest()
    if spec.rubric_digest != rubric.rubric_digest:
        raise ProblemTournamentError("spec and rubric differ")
    ordered_dossiers = _validate_dossiers_for_spec(spec, dossiers)
    _require_dossier_eligibility(rubric, ordered_dossiers)
    if len(spec.evaluator_slots) != rubric.required_ballots_per_match:
        raise ProblemTournamentError("spec evaluator roster differs from rubric")
    pairings = build_round_robin_pairings(spec, ordered_dossiers)
    tasks = build_tournament_tasks(spec, rubric, pairings)
    if len(ballots) != len(tasks):
        raise ProblemTournamentError("tournament needs exactly one ballot per task")
    task_by_digest = {item.task_digest: item for item in tasks}
    pairing_by_digest = {item.pairing_digest: item for item in pairings}
    dossier_by_digest = {item.dossier_digest: item for item in ordered_dossiers}
    slot_by_digest = {item.slot_digest: item for item in spec.evaluator_slots}
    ballot_by_task: dict[str, ProblemFeasibilityBallot] = {}
    ballot_ids: set[str] = set()
    for ballot in ballots:
        if type(ballot) is not ProblemFeasibilityBallot:
            raise ProblemTournamentError("ballot collection has a wrong item type")
        task = task_by_digest.get(ballot.task_digest)
        if task is None or ballot.task_digest in ballot_by_task:
            raise ProblemTournamentError("ballots contain an unknown or duplicate task")
        if ballot.ballot_digest in ballot_ids:
            raise ProblemTournamentError("ballot identities must be unique")
        pairing = pairing_by_digest[task.pairing_digest]
        validate_problem_feasibility_ballot(
            ballot,
            task=task,
            pairing=pairing,
            rubric=rubric,
            left=dossier_by_digest[pairing.left_dossier_digest],
            right=dossier_by_digest[pairing.right_dossier_digest],
            slot=slot_by_digest[task.evaluator_slot_digest],
        )
        ballot_by_task[task.task_digest] = ballot
        ballot_ids.add(ballot.ballot_digest)
    match_results: list[TournamentMatchResult] = []
    for pairing in pairings:
        pairing_tasks = tuple(item for item in tasks if item.pairing_digest == pairing.pairing_digest)
        pairing_ballots = tuple(ballot_by_task[item.task_digest] for item in pairing_tasks)
        match_results.append(_score_match(pairing, pairing_ballots, rubric))
    standings = _build_standings(ordered_dossiers, tuple(match_results), rubric)
    report = _build_report(
        spec=spec,
        rubric=rubric,
        pairings=pairings,
        tasks=tasks,
        ballots=tuple(ballots),
        match_results=tuple(match_results),
        standings=standings,
    )
    run = ProblemTournamentRun(
        spec=spec,
        rubric=rubric,
        dossiers=ordered_dossiers,
        pairings=pairings,
        tasks=tasks,
        ballots=tuple(ballots),
        match_results=tuple(match_results),
        report=report,
    )
    verify_problem_tournament_run(run)
    return run


def verify_problem_tournament_run(run: ProblemTournamentRun) -> None:
    """Recompute a run and require every derived record to match exactly."""

    if type(run) is not ProblemTournamentRun:
        raise ProblemTournamentError("tournament run has wrong type")
    run.spec.require_valid_digest()
    run.rubric.require_valid_digest()
    run.report.require_valid_digest()
    if run.spec.rubric_digest != run.rubric.rubric_digest:
        raise ProblemTournamentError("run spec and rubric differ")
    ordered_dossiers = _validate_dossiers_for_spec(run.spec, run.dossiers)
    _require_dossier_eligibility(run.rubric, ordered_dossiers)
    if run.dossiers != ordered_dossiers:
        raise ProblemTournamentError("run dossiers are not in canonical candidate order")
    if len(run.spec.evaluator_slots) != run.rubric.required_ballots_per_match:
        raise ProblemTournamentError("run evaluator roster differs from rubric")
    expected_pairings = build_round_robin_pairings(run.spec, ordered_dossiers)
    expected_tasks = build_tournament_tasks(run.spec, run.rubric, expected_pairings)
    if run.pairings != expected_pairings or run.tasks != expected_tasks:
        raise ProblemTournamentError("tournament schedule differs from deterministic replay")
    expected_results: list[TournamentMatchResult] = []
    ballots_by_pairing: dict[str, list[ProblemFeasibilityBallot]] = {
        item.pairing_digest: [] for item in expected_pairings
    }
    task_by_digest = {item.task_digest: item for item in expected_tasks}
    pairing_by_digest = {
        item.pairing_digest: item for item in expected_pairings
    }
    dossier_by_digest = {
        item.dossier_digest: item for item in ordered_dossiers
    }
    slot_by_digest = {
        item.slot_digest: item for item in run.spec.evaluator_slots
    }
    seen_tasks: set[str] = set()
    seen_ballots: set[str] = set()
    for ballot in run.ballots:
        try:
            task = task_by_digest[ballot.task_digest]
        except KeyError as exc:
            raise ProblemTournamentError("run contains a ballot for an unknown task") from exc
        if task.task_digest in seen_tasks or ballot.ballot_digest in seen_ballots:
            raise ProblemTournamentError("run contains a duplicate task or ballot")
        pairing = pairing_by_digest[task.pairing_digest]
        validate_problem_feasibility_ballot(
            ballot,
            task=task,
            pairing=pairing,
            rubric=run.rubric,
            left=dossier_by_digest[task.left_dossier_digest],
            right=dossier_by_digest[task.right_dossier_digest],
            slot=slot_by_digest[task.evaluator_slot_digest],
        )
        ballots_by_pairing[task.pairing_digest].append(ballot)
        seen_tasks.add(task.task_digest)
        seen_ballots.add(ballot.ballot_digest)
    if seen_tasks != set(task_by_digest):
        raise ProblemTournamentError("run does not contain exactly one ballot per task")
    for pairing in expected_pairings:
        expected_results.append(
            _score_match(pairing, tuple(ballots_by_pairing[pairing.pairing_digest]), run.rubric)
        )
    if run.match_results != tuple(expected_results):
        raise ProblemTournamentError("match results differ from deterministic replay")
    standings = _build_standings(run.dossiers, run.match_results, run.rubric)
    if run.report.standings != standings:
        raise ProblemTournamentError("standings differ from deterministic replay")
    expected_report = _build_report(
        spec=run.spec,
        rubric=run.rubric,
        pairings=expected_pairings,
        tasks=expected_tasks,
        ballots=run.ballots,
        match_results=tuple(expected_results),
        standings=standings,
    )
    if expected_report != run.report:
        raise ProblemTournamentError("tournament report digest or counters are invalid")


def tournament_report_observation_blob(
    report: ProblemTournamentReport,
) -> ResearchOutputBlob:
    """Wrap a report for an existing campaign's opaque observation/UI path."""

    if type(report) is not ProblemTournamentReport:
        raise ProblemTournamentError("tournament report has wrong type")
    return ResearchOutputBlob.capture(TOURNAMENT_REPORT_MEDIA_TYPE, report.to_bytes())


_RECORD_KIND_BY_TYPE: dict[type[StrictModel], str] = {
    ProblemCandidateDossier: "ProblemCandidateDossier",
    ProblemTournamentRubric: "ProblemTournamentRubric",
    TournamentEvaluatorSlot: "TournamentEvaluatorSlot",
    ProblemTournamentSpec: "ProblemTournamentSpec",
    TournamentPairing: "TournamentPairing",
    TournamentEvaluationTask: "TournamentEvaluationTask",
    ProblemFeasibilityBallot: "ProblemFeasibilityBallot",
    TournamentMatchResult: "TournamentMatchResult",
    ProblemTournamentReport: "ProblemTournamentReport",
}


def persist_problem_tournament_run(
    ledger: SQLiteLedger,
    run: ProblemTournamentRun,
) -> tuple[str, ...]:
    """Append every top-level run record to the generic immutable ledger."""

    if type(ledger) is not SQLiteLedger:
        raise ProblemTournamentError("tournament persistence requires an exact SQLiteLedger")
    verify_problem_tournament_run(run)
    records: tuple[StrictModel, ...] = (
        run.rubric,
        *run.dossiers,
        *run.spec.evaluator_slots,
        run.spec,
        *run.pairings,
        *run.tasks,
        *run.ballots,
        *run.match_results,
        run.report,
    )
    result: list[str] = []
    for record in records:
        kind = _RECORD_KIND_BY_TYPE[type(record)]
        identity_field = type(record).IDENTITY_FIELD
        if type(identity_field) is not str:
            raise ProblemTournamentError(
                "tournament record identity field has wrong type"
            )
        record.require_valid_digest()
        persisted = ledger.append_record(
            kind,
            canonical_json_bytes(record.to_dict()),
            identity_field=identity_field,
            expected_id=getattr(record, identity_field),
        )
        result.append(persisted.content_id)
    return tuple(result)


def _validate_dossiers(
    dossiers: tuple[ProblemCandidateDossier, ...],
) -> tuple[ProblemCandidateDossier, ...]:
    if type(dossiers) is not tuple or not 2 <= len(dossiers) <= MAX_TOURNAMENT_CANDIDATES:
        raise ProblemTournamentError("tournament dossier population is outside its bound")
    for dossier in dossiers:
        if type(dossier) is not ProblemCandidateDossier:
            raise ProblemTournamentError("dossier population has a wrong item type")
        dossier.require_valid_digest()
    candidate_ids = tuple(item.candidate_id for item in dossiers)
    dossier_ids = tuple(item.dossier_digest for item in dossiers)
    if len(candidate_ids) != len(set(candidate_ids)) or len(dossier_ids) != len(set(dossier_ids)):
        raise ProblemTournamentError("candidate and dossier identities must be unique")
    return tuple(sorted(dossiers, key=lambda item: (item.candidate_id, item.dossier_digest)))


def _validate_dossiers_for_spec(
    spec: ProblemTournamentSpec,
    dossiers: tuple[ProblemCandidateDossier, ...],
) -> tuple[ProblemCandidateDossier, ...]:
    ordered = _validate_dossiers(dossiers)
    if tuple(sorted(item.dossier_digest for item in ordered)) != spec.dossier_digests:
        raise ProblemTournamentError("dossier population differs from tournament spec")
    if any(item.entry_class is not spec.entry_class for item in ordered):
        raise ProblemTournamentError(
            "dossier entry class differs from tournament bracket"
        )
    return ordered


def _require_dossier_eligibility(
    rubric: ProblemTournamentRubric,
    dossiers: tuple[ProblemCandidateDossier, ...],
) -> None:
    classes = {item.entry_class for item in dossiers}
    if len(classes) != 1:
        raise ProblemTournamentError(
            "prospective and control dossiers require separate tournament brackets"
        )
    for dossier in dossiers:
        expected_gate_ids = tuple(
            item.gate_id
            for item in rubric.eligibility_gates
            if dossier.entry_class in item.entry_classes
        )
        assessments = dossier.eligibility_assessments
        if tuple(item.gate_id for item in assessments) != expected_gate_ids:
            raise ProblemTournamentError(
                f"candidate {dossier.candidate_id} has an inexact eligibility screen"
            )
        blocked = tuple(
            item.gate_id
            for item in assessments
            if item.outcome is not EligibilityGateOutcome.SATISFIED
        )
        if blocked:
            raise ProblemTournamentError(
                f"candidate {dossier.candidate_id} is quarantined by eligibility "
                "gate(s): " + ", ".join(blocked)
            )


def _build_report(
    *,
    spec: ProblemTournamentSpec,
    rubric: ProblemTournamentRubric,
    pairings: tuple[TournamentPairing, ...],
    tasks: tuple[TournamentEvaluationTask, ...],
    ballots: tuple[ProblemFeasibilityBallot, ...],
    match_results: tuple[TournamentMatchResult, ...],
    standings: tuple[TournamentStanding, ...],
) -> ProblemTournamentReport:
    return ProblemTournamentReport(
        tournament_digest=spec.tournament_digest,
        rubric_digest=rubric.rubric_digest,
        entry_class=spec.entry_class,
        dossier_digests=tuple(sorted(spec.dossier_digests)),
        pairing_digests=tuple(sorted(item.pairing_digest for item in pairings)),
        task_digests=tuple(sorted(item.task_digest for item in tasks)),
        ballot_digests=tuple(sorted(item.ballot_digest for item in ballots)),
        match_result_digests=tuple(
            sorted(item.result_digest for item in match_results)
        ),
        standings=standings,
        evaluation_count=len(ballots),
        abstained_assessment_count=sum(
            item.preference is CriterionPreference.ABSTAIN
            for ballot in ballots
            for item in ballot.assessments
        ),
        dissenting_match_count=sum(item.dissent_present for item in match_results),
        unresolved_match_count=sum(
            item.status is TournamentMatchStatus.INSUFFICIENT_EVIDENCE
            for item in match_results
        ),
    ).with_digest()


def _score_match(
    pairing: TournamentPairing,
    ballots: tuple[ProblemFeasibilityBallot, ...],
    rubric: ProblemTournamentRubric,
) -> TournamentMatchResult:
    if len(ballots) != rubric.required_ballots_per_match:
        raise ProblemTournamentError("match has an inexact ballot count")
    criterion_by_id = {item.criterion_id: item for item in rubric.criteria}
    summaries: list[CriterionMatchSummary] = []
    aggregate_left = 0
    aggregate_right = 0
    aggregate_weight = 0
    evidence_insufficient = False
    for criterion_id in sorted(criterion_by_id):
        criterion = criterion_by_id[criterion_id]
        assessments = tuple(
            next(item for item in ballot.assessments if item.criterion_id == criterion_id)
            for ballot in ballots
        )
        resolved = tuple(
            item for item in assessments if item.preference is not CriterionPreference.ABSTAIN
        )
        abstentions = len(assessments) - len(resolved)
        if len(resolved) < rubric.minimum_resolved_ballots_per_criterion:
            evidence_insufficient = True
        left_score = 0 if not resolved else _round_div(sum(item.left_score for item in resolved) * 100, len(resolved))
        right_score = 0 if not resolved else _round_div(sum(item.right_score for item in resolved) * 100, len(resolved))
        confidence = 0 if not resolved else _round_div(sum(item.confidence_basis_points for item in resolved), len(resolved))
        preferences = Counter(item.preference for item in resolved)
        present_preferences = {item.preference for item in resolved}
        dissent = len(present_preferences) > 1
        summaries.append(
            CriterionMatchSummary(
                criterion_id=criterion_id,
                resolved_ballots=len(resolved),
                abstentions=abstentions,
                left_preference_count=preferences[CriterionPreference.LEFT],
                right_preference_count=preferences[CriterionPreference.RIGHT],
                tie_preference_count=preferences[CriterionPreference.TIE],
                left_score_basis_points=left_score,
                right_score_basis_points=right_score,
                mean_confidence_basis_points=confidence,
                dissent_present=dissent,
                left_evidence_digests=tuple(sorted({digest for item in assessments for digest in item.left_evidence_digests})),
                right_evidence_digests=tuple(sorted({digest for item in assessments for digest in item.right_evidence_digests})),
                uncertainty_codes=tuple(sorted({code for item in assessments for code in item.uncertainty_codes})),
            )
        )
        if resolved:
            aggregate_left += criterion.weight_basis_points * left_score
            aggregate_right += criterion.weight_basis_points * right_score
            aggregate_weight += criterion.weight_basis_points
    left_total = 0 if aggregate_weight == 0 else _round_div(aggregate_left, aggregate_weight)
    right_total = 0 if aggregate_weight == 0 else _round_div(aggregate_right, aggregate_weight)
    if evidence_insufficient:
        status = TournamentMatchStatus.INSUFFICIENT_EVIDENCE
        winner = None
        left_points = right_points = 0
        reasons = ("criterion-evidence-insufficient",)
    elif abs(left_total - right_total) <= rubric.tie_margin_basis_points:
        status = TournamentMatchStatus.COMPLETE
        winner = None
        left_points = right_points = 1
        reasons = ("within-tie-margin",)
    elif left_total > right_total:
        status = TournamentMatchStatus.COMPLETE
        winner = pairing.left_dossier_digest
        left_points, right_points = 3, 0
        reasons = ("comparative-score",)
    else:
        status = TournamentMatchStatus.COMPLETE
        winner = pairing.right_dossier_digest
        left_points, right_points = 0, 3
        reasons = ("comparative-score",)
    return TournamentMatchResult(
        tournament_digest=pairing.tournament_digest,
        pairing_digest=pairing.pairing_digest,
        left_dossier_digest=pairing.left_dossier_digest,
        right_dossier_digest=pairing.right_dossier_digest,
        ballot_digests=tuple(sorted(item.ballot_digest for item in ballots)),
        status=status,
        winner_dossier_digest=winner,
        left_score_basis_points=left_total,
        right_score_basis_points=right_total,
        left_match_points=left_points,
        right_match_points=right_points,
        criterion_summaries=tuple(summaries),
        dissent_present=any(item.dissent_present for item in summaries),
        reason_codes=reasons,
    ).with_digest()


def _build_standings(
    dossiers: tuple[ProblemCandidateDossier, ...],
    results: tuple[TournamentMatchResult, ...],
    rubric: ProblemTournamentRubric,
) -> tuple[TournamentStanding, ...]:
    dossier_by_digest = {item.dossier_digest: item for item in dossiers}
    stats: dict[str, dict[str, object]] = {
        digest: {
            "completed": 0,
            "wins": 0,
            "draws": 0,
            "losses": 0,
            "unresolved": 0,
            "points": 0,
            "score_for": 0,
            "score_against": 0,
            "opponents": [],
            "criteria": {item.criterion_id: [] for item in rubric.criteria},
        }
        for digest in dossier_by_digest
    }
    for result in results:
        left = stats[result.left_dossier_digest]
        right = stats[result.right_dossier_digest]
        left["opponents"].append(result.right_dossier_digest)  # type: ignore[union-attr]
        right["opponents"].append(result.left_dossier_digest)  # type: ignore[union-attr]
        if result.status is TournamentMatchStatus.INSUFFICIENT_EVIDENCE:
            left["unresolved"] = int(left["unresolved"]) + 1
            right["unresolved"] = int(right["unresolved"]) + 1
            continue
        for side in (left, right):
            side["completed"] = int(side["completed"]) + 1
        left["points"] = int(left["points"]) + result.left_match_points
        right["points"] = int(right["points"]) + result.right_match_points
        left["score_for"] = int(left["score_for"]) + result.left_score_basis_points
        left["score_against"] = int(left["score_against"]) + result.right_score_basis_points
        right["score_for"] = int(right["score_for"]) + result.right_score_basis_points
        right["score_against"] = int(right["score_against"]) + result.left_score_basis_points
        if result.winner_dossier_digest is None:
            left["draws"] = int(left["draws"]) + 1
            right["draws"] = int(right["draws"]) + 1
        elif result.winner_dossier_digest == result.left_dossier_digest:
            left["wins"] = int(left["wins"]) + 1
            right["losses"] = int(right["losses"]) + 1
        else:
            right["wins"] = int(right["wins"]) + 1
            left["losses"] = int(left["losses"]) + 1
        for summary in result.criterion_summaries:
            left["criteria"][summary.criterion_id].append(summary.left_score_basis_points)  # type: ignore[index,union-attr]
            right["criteria"][summary.criterion_id].append(summary.right_score_basis_points)  # type: ignore[index,union-attr]

    opponent_points: dict[str, int] = {}
    for digest, values in stats.items():
        opponent_points[digest] = sum(
            int(stats[opponent]["points"])
            for opponent in values["opponents"]  # type: ignore[union-attr]
        )
    criterion_scores: dict[str, dict[str, int]] = {}
    substantive_keys: dict[str, tuple[int, ...]] = {}
    for digest, values in stats.items():
        scores: dict[str, int] = {}
        for criterion in rubric.criteria:
            observed = values["criteria"][criterion.criterion_id]  # type: ignore[index]
            scores[criterion.criterion_id] = 0 if not observed else _round_div(sum(observed), len(observed))
        criterion_scores[digest] = scores
        substantive_keys[digest] = (
            int(values["points"]),
            int(values["score_for"]) - int(values["score_against"]),
            int(values["wins"]),
            opponent_points[digest],
            *(scores[item] for item in rubric.tie_break_criterion_ids),
        )
    key_counts = Counter(substantive_keys.values())
    ordered_digests = sorted(
        stats,
        key=lambda digest: (
            *(-value for value in substantive_keys[digest]),
            dossier_by_digest[digest].candidate_id,
            digest,
        ),
    )
    scheduled = len(dossiers) - 1
    standings: list[TournamentStanding] = []
    for rank, digest in enumerate(ordered_digests, 1):
        values = stats[digest]
        standings.append(
            TournamentStanding(
                rank=rank,
                candidate_id=dossier_by_digest[digest].candidate_id,
                dossier_digest=digest,
                matches_scheduled=scheduled,
                matches_completed=int(values["completed"]),
                wins=int(values["wins"]),
                draws=int(values["draws"]),
                losses=int(values["losses"]),
                unresolved=int(values["unresolved"]),
                tournament_points=int(values["points"]),
                score_for_basis_points=int(values["score_for"]),
                score_against_basis_points=int(values["score_against"]),
                score_difference_basis_points=int(values["score_for"]) - int(values["score_against"]),
                opponent_points=opponent_points[digest],
                criterion_scores=tuple(
                    StandingCriterionScore(
                        criterion_id=criterion_id,
                        score_basis_points=criterion_scores[digest][criterion_id],
                    )
                    for criterion_id in sorted(criterion_scores[digest])
                ),
                substantive_tie=key_counts[substantive_keys[digest]] > 1,
            )
        )
    return tuple(standings)


__all__ = [
    "CriterionAssessment",
    "CriterionMatchSummary",
    "CriterionPreference",
    "EligibilityGateAssessment",
    "EligibilityGateOutcome",
    "FeasibilityCriterion",
    "FeasibilityEligibilityGate",
    "ProblemCandidateDossier",
    "ProblemFeasibilityBallot",
    "ProblemTournamentError",
    "ProblemTournamentEvaluator",
    "ProblemTournamentReport",
    "ProblemTournamentRubric",
    "ProblemTournamentRun",
    "ProblemTournamentSpec",
    "StandingCriterionScore",
    "TournamentEvaluatorKind",
    "TournamentEvaluatorSlot",
    "TournamentEntryClass",
    "TournamentEvidenceItem",
    "TournamentEvaluationTask",
    "TournamentMatchResult",
    "TournamentMatchStatus",
    "TournamentPairing",
    "TournamentPresentationOrder",
    "TournamentStanding",
    "build_round_robin_pairings",
    "build_tournament_tasks",
    "make_problem_tournament_spec",
    "persist_problem_tournament_run",
    "run_problem_tournament",
    "score_problem_tournament",
    "tournament_report_observation_blob",
    "validate_problem_feasibility_ballot",
    "verify_problem_tournament_run",
]
