"""Coordinator-owned child-campaign sharding for a bounded distributed POC.

The portfolio layer is deliberately *not* a second campaign journal and is
not a mathematical closure mechanism.  Child campaigns retain independent,
single-writer :class:`ResearchJournal` chains.  A coordinator can observe
their exact terminal states, check an explicit scope-coverage certificate,
and prepare immutable bytes for one ordinary action in the parent campaign.

No record in this module grants authority.  In particular:

* a child campaign terminal does not close its parent question;
* finding child bytes in a shared content-addressed store proves nothing;
* a complete portfolio observation is still operational metadata; and
* a join receipt exists only after a pinned parent action has emitted checked
  join evidence and the parent adapter has referenced those bytes in its
  journaled delta.

An authoritative theorem join remains a domain-adapter/core-closure concern:
the adapter must turn the checked handoff into ordinary ProofGraph artifacts,
claims, coverage validation, dependency closure, and (eventually) an eligible
``ClosureRecord``.  This module intentionally stops before that boundary.

The public POC sequence is intentionally short::

    dossier = load_terminal_child_campaign_dossier(plan, shard_digest, journal)
    preparation = prepare_coordinator_join(
        plan, dossiers, child_journals, certificate, coverage_bytes, validator
    )
    # Submit preparation.handoff and its explicit contexts as one normal
    # parent ResearchJournal action, returning parent_join_evidence(...).
    receipt = issue_coordinator_join_receipt(
        preparation.handoff,
        dossiers,
        child_journals,
        coverage_bytes,
        validator,
        parent_journal,
    )

Both ``preparation`` and ``receipt`` remain authority-inert.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import json
import re
from typing import ClassVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.coverage import (
    CoverageRelation,
    CoverageValidator,
    obligation_digest,
    validate_coverage_binding,
)
from proofgraph.models import (
    CoverageCertificate,
    CoverageObligation,
    ScopeRef,
    StrictModel,
)
from proofgraph.research import NO_AUTHORITY

from ._schema_cache import resolve_strict_model_annotations
from .journal import (
    ResearchCampaignSpec,
    ResearchJournal,
    ResearchJournalIntegrityError,
    ResearchJournalState,
    ResearchStepOutcome,
    ResearchStopReason,
)
from .models import ProposedResearchAction, ResearchCheckVerdict


CHILD_CAMPAIGN_SHARD_PROFILE = "proofgraph.research.child-campaign-shard/1"
PORTFOLIO_SHARD_PLAN_PROFILE = "proofgraph.research.portfolio-shard-plan/1"
TERMINAL_CHILD_DOSSIER_PROFILE = "proofgraph.research.terminal-child-dossier/1"
PORTFOLIO_OBSERVATION_PROFILE = "proofgraph.research.portfolio-observation/1"
COORDINATOR_JOIN_HANDOFF_PROFILE = "proofgraph.research.coordinator-join-handoff/1"
PARENT_JOIN_EVIDENCE_PROFILE = "proofgraph.research.parent-join-evidence/1"
COORDINATOR_JOIN_RECEIPT_PROFILE = "proofgraph.research.coordinator-join-receipt/1"

MAX_PORTFOLIO_SHARDS = 256
MAX_PORTFOLIO_RECORD_BYTES = 4 * 1024 * 1024

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")


class DistributedPortfolioError(ValueError):
    """A child portfolio or coordinator join is malformed or ineligible."""


class PortfolioShardDisposition(str, Enum):
    READY = "ready"
    MISSING = "missing"
    FAILED = "failed"
    CONFLICT = "conflict"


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
        _fail(f"{label} must be a lowercase portfolio token")
    return value


def _sorted_unique_digests(
    values: tuple[str, ...],
    label: str,
    *,
    maximum: int = MAX_PORTFOLIO_SHARDS,
) -> None:
    if type(values) is not tuple or len(values) > maximum:
        _fail(f"{label} is malformed or exceeds its count cap")
    for index, value in enumerate(values):
        _digest(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _ordered_unique_digests(
    values: tuple[str, ...],
    label: str,
    *,
    maximum: int = 100_000,
) -> None:
    if type(values) is not tuple or len(values) > maximum:
        _fail(f"{label} is malformed or exceeds its count cap")
    for index, value in enumerate(values):
        _digest(value, f"{label}[{index}]")
    if len(values) != len(set(values)):
        _fail(f"{label} must be duplicate-free")


def _sorted_unique_tokens(values: tuple[str, ...], label: str) -> None:
    if type(values) is not tuple or len(values) > 32:
        _fail(f"{label} is malformed or exceeds its count cap")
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
        _fail("distributed portfolio authority/profile constants changed")
    if type(closure_created) is not bool or closure_created:
        _fail("distributed portfolio records cannot create closure")
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        _fail("distributed portfolio records cannot create authoritative status")


def _record_bytes(record: StrictModel) -> bytes:
    record.require_valid_digest()
    payload = canonical_json_bytes(record.to_dict())
    if len(payload) > MAX_PORTFOLIO_RECORD_BYTES:
        raise DistributedPortfolioError("portfolio record exceeds its byte cap")
    return payload


def _decode_record_bytes(
    payload: bytes,
    *,
    model: type[StrictModel],
    label: str,
) -> StrictModel:
    if type(payload) is not bytes or len(payload) > MAX_PORTFOLIO_RECORD_BYTES:
        raise DistributedPortfolioError(f"{label} bytes are malformed or oversized")
    try:
        raw = json.loads(payload.decode("utf-8"))
        if type(raw) is not dict or canonical_json_bytes(raw) != payload:
            raise ValueError("non-canonical JSON")
        result = model.from_dict(raw)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise DistributedPortfolioError(f"{label} bytes are not canonical") from exc
    if type(result) is not model:
        raise DistributedPortfolioError(f"{label} parsed to an inexact record type")
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ChildCampaignShardSpec(StrictModel):
    """One explicit child campaign assigned one normalized lemma scope."""

    IDENTITY_FIELD: ClassVar[str] = "shard_digest"

    schema_version: int = SCHEMA_VERSION
    shard_digest: str = ""
    shard_id: str
    parent_campaign_digest: str
    parent_root_question_digest: str
    child_campaign_spec: ResearchCampaignSpec
    child_scope: ScopeRef
    required_stop_reason: ResearchStopReason = ResearchStopReason.COMPLETED
    required_failed_steps: int = 0
    profile: str = CHILD_CAMPAIGN_SHARD_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.shard_digest, "ChildCampaignShardSpec.shard_digest", draft=True)
        _token(self.shard_id, "ChildCampaignShardSpec.shard_id")
        _digest(
            self.parent_campaign_digest,
            "ChildCampaignShardSpec.parent_campaign_digest",
        )
        _digest(
            self.parent_root_question_digest,
            "ChildCampaignShardSpec.parent_root_question_digest",
        )
        if type(self.child_campaign_spec) is not ResearchCampaignSpec:
            _fail("ChildCampaignShardSpec.child_campaign_spec has wrong type")
        self.child_campaign_spec.require_valid_digest()
        if type(self.child_scope) is not ScopeRef:
            _fail("ChildCampaignShardSpec.child_scope has wrong type")
        self.child_scope.__post_init__()
        if self.child_campaign_spec.campaign_digest == self.parent_campaign_digest:
            _fail("a portfolio child campaign cannot be its parent campaign")
        if type(self.required_stop_reason) is not ResearchStopReason:
            _fail("ChildCampaignShardSpec.required_stop_reason has wrong type")
        # The bounded POC does not normalize partially failed child campaigns
        # into successful lemma dossiers.  A future policy can version this.
        if type(self.required_failed_steps) is not int or self.required_failed_steps != 0:
            _fail("portfolio child campaigns currently require zero failed steps")
        _authority_constants(
            profile=self.profile,
            expected_profile=CHILD_CAMPAIGN_SHARD_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class PortfolioShardPlan(StrictModel):
    """Canonical parent/child plan and its required exact-union join."""

    IDENTITY_FIELD: ClassVar[str] = "plan_digest"

    schema_version: int = SCHEMA_VERSION
    plan_digest: str = ""
    parent_campaign_spec: ResearchCampaignSpec
    parent_scope: ScopeRef
    coordinator_identity_digest: str
    child_shards: tuple[ChildCampaignShardSpec, ...]
    coverage_obligation: CoverageObligation
    coverage_validator_digest: str
    join_action_kind: str
    join_strategy_id: str
    join_worker_identity_digest: str
    join_checker_capability: str
    join_checker_identity_digest: str
    profile: str = PORTFOLIO_SHARD_PLAN_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.plan_digest, "PortfolioShardPlan.plan_digest", draft=True)
        if type(self.parent_campaign_spec) is not ResearchCampaignSpec:
            _fail("PortfolioShardPlan.parent_campaign_spec has wrong type")
        self.parent_campaign_spec.require_valid_digest()
        if type(self.parent_scope) is not ScopeRef:
            _fail("PortfolioShardPlan.parent_scope has wrong type")
        self.parent_scope.__post_init__()
        _digest(
            self.coordinator_identity_digest,
            "PortfolioShardPlan.coordinator_identity_digest",
        )
        _digest(
            self.coverage_validator_digest,
            "PortfolioShardPlan.coverage_validator_digest",
        )
        for name in (
            "join_worker_identity_digest",
            "join_checker_identity_digest",
        ):
            _digest(getattr(self, name), f"PortfolioShardPlan.{name}")
        for name in (
            "join_action_kind",
            "join_strategy_id",
            "join_checker_capability",
        ):
            _token(getattr(self, name), f"PortfolioShardPlan.{name}")
        if (
            type(self.child_shards) is not tuple
            or not 1 <= len(self.child_shards) <= MAX_PORTFOLIO_SHARDS
            or any(type(item) is not ChildCampaignShardSpec for item in self.child_shards)
        ):
            _fail("PortfolioShardPlan.child_shards are empty, malformed, or unbounded")
        for shard in self.child_shards:
            shard.require_valid_digest()
        if self.child_shards != tuple(
            sorted(self.child_shards, key=lambda item: (item.shard_id, item.shard_digest))
        ):
            _fail("PortfolioShardPlan.child_shards must be shard-id sorted")
        shard_ids = tuple(item.shard_id for item in self.child_shards)
        shard_digests = tuple(item.shard_digest for item in self.child_shards)
        child_campaigns = tuple(
            item.child_campaign_spec.campaign_digest for item in self.child_shards
        )
        if (
            len(shard_ids) != len(set(shard_ids))
            or len(shard_digests) != len(set(shard_digests))
            or len(child_campaigns) != len(set(child_campaigns))
        ):
            _fail("portfolio shard IDs, identities, and child campaigns must be unique")
        parent_campaign = self.parent_campaign_spec.campaign_digest
        parent_question = self.parent_campaign_spec.root_question_digest
        for shard in self.child_shards:
            if (
                shard.parent_campaign_digest != parent_campaign
                or shard.parent_root_question_digest != parent_question
            ):
                _fail("portfolio child shard is bound to another parent campaign/question")
        if type(self.coverage_obligation) is not CoverageObligation:
            _fail("PortfolioShardPlan.coverage_obligation has wrong type")
        self.coverage_obligation.__post_init__()
        if self.coverage_obligation.relation != CoverageRelation.EXACT_UNION_COVERAGE.value:
            _fail("portfolio joins require explicit exact-union coverage")
        if self.coverage_obligation.parent_scope != self.parent_scope:
            _fail("portfolio coverage obligation has another parent scope")
        if self.coverage_obligation.child_scopes != tuple(
            item.child_scope for item in self.child_shards
        ):
            _fail("portfolio coverage obligation does not exactly name shard scopes")
        domains = {
            self.parent_scope.domain_pack_and_version,
            *(item.child_scope.domain_pack_and_version for item in self.child_shards),
        }
        if len(domains) != 1:
            _fail("portfolio parent and child scopes mix domain pack versions")
        _authority_constants(
            profile=self.profile,
            expected_profile=PORTFOLIO_SHARD_PLAN_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def shard(self, shard_digest: str) -> ChildCampaignShardSpec:
        canonical = _digest(shard_digest, "shard_digest")
        matches = tuple(
            item for item in self.child_shards if item.shard_digest == canonical
        )
        if len(matches) != 1:
            raise DistributedPortfolioError("unknown portfolio shard identity")
        return matches[0]


@dataclass(frozen=True, slots=True, kw_only=True)
class TerminalChildCampaignDossier(StrictModel):
    """Canonical transcript identity for one exact terminal child journal."""

    IDENTITY_FIELD: ClassVar[str] = "dossier_digest"

    schema_version: int = SCHEMA_VERSION
    dossier_digest: str = ""
    plan_digest: str
    shard_digest: str
    child_campaign_digest: str
    child_root_question_digest: str
    child_scope: ScopeRef
    initial_state_digest: str
    decision_digests: tuple[str, ...]
    step_terminal_digests: tuple[str, ...]
    campaign_terminal_digest: str
    head_step_terminal_digest: str | None = None
    final_frontier_digest: str
    completed_steps: int
    failed_steps: int
    total_output_bytes: int
    total_wall_time_ms: int
    stop_reason: ResearchStopReason
    profile: str = TERMINAL_CHILD_DOSSIER_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(
            self.dossier_digest,
            "TerminalChildCampaignDossier.dossier_digest",
            draft=True,
        )
        for name in (
            "plan_digest",
            "shard_digest",
            "child_campaign_digest",
            "child_root_question_digest",
            "initial_state_digest",
            "campaign_terminal_digest",
            "final_frontier_digest",
        ):
            _digest(getattr(self, name), f"TerminalChildCampaignDossier.{name}")
        _optional_digest(
            self.head_step_terminal_digest,
            "TerminalChildCampaignDossier.head_step_terminal_digest",
        )
        if type(self.child_scope) is not ScopeRef:
            _fail("TerminalChildCampaignDossier.child_scope has wrong type")
        self.child_scope.__post_init__()
        _ordered_unique_digests(
            self.decision_digests,
            "TerminalChildCampaignDossier.decision_digests",
        )
        _ordered_unique_digests(
            self.step_terminal_digests,
            "TerminalChildCampaignDossier.step_terminal_digests",
        )
        for value, label in (
            (self.completed_steps, "completed_steps"),
            (self.failed_steps, "failed_steps"),
            (self.total_output_bytes, "total_output_bytes"),
            (self.total_wall_time_ms, "total_wall_time_ms"),
        ):
            if type(value) is not int or value < 0:
                _fail(f"TerminalChildCampaignDossier.{label} must be nonnegative")
        if (
            len(self.decision_digests) != self.completed_steps
            or len(self.step_terminal_digests) != self.completed_steps
        ):
            _fail("terminal child dossier transcript lengths differ from completed steps")
        if self.failed_steps > self.completed_steps:
            _fail("terminal child dossier failed steps exceed completed steps")
        if (self.completed_steps == 0) != (self.head_step_terminal_digest is None):
            _fail("terminal child dossier head differs from completed steps")
        if type(self.stop_reason) is not ResearchStopReason:
            _fail("TerminalChildCampaignDossier.stop_reason has wrong type")
        _authority_constants(
            profile=self.profile,
            expected_profile=TERMINAL_CHILD_DOSSIER_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_bytes(self) -> bytes:
        return _record_bytes(self)

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TerminalChildCampaignDossier":
        result = _decode_record_bytes(
            payload,
            model=cls,
            label="terminal child dossier",
        )
        if type(result) is not cls:  # pragma: no cover - decoder is model-bound
            _fail("terminal child dossier decoded to another record type")
        return result

    def require_for(
        self,
        plan: PortfolioShardPlan,
        shard: ChildCampaignShardSpec,
        state: ResearchJournalState,
    ) -> None:
        if type(plan) is not PortfolioShardPlan:
            raise DistributedPortfolioError("dossier plan has wrong type")
        if type(shard) is not ChildCampaignShardSpec:
            raise DistributedPortfolioError("dossier shard has wrong type")
        if type(state) is not ResearchJournalState:
            raise DistributedPortfolioError("dossier journal state has wrong type")
        plan.require_valid_digest()
        shard.require_valid_digest()
        self.require_valid_digest()
        if shard not in plan.child_shards:
            raise DistributedPortfolioError("dossier shard is absent from its plan")
        if state.campaign_terminal is None or state.open_decision is not None:
            raise DistributedPortfolioError("child campaign is not exactly terminal")
        expected = (
            plan.plan_digest,
            shard.shard_digest,
            state.spec.campaign_digest,
            state.spec.root_question_digest,
            shard.child_scope,
            state.spec.initial_state_digest,
            tuple(item.decision_digest for item in state.decisions),
            tuple(item.terminal_digest for item in state.step_terminals),
            state.campaign_terminal.campaign_terminal_digest,
            state.head_step_terminal_digest,
            state.frontier_digest,
            state.completed_steps,
            state.failed_steps,
            state.total_output_bytes,
            state.total_wall_time_ms,
            state.campaign_terminal.stop_reason,
        )
        actual = (
            self.plan_digest,
            self.shard_digest,
            self.child_campaign_digest,
            self.child_root_question_digest,
            self.child_scope,
            self.initial_state_digest,
            self.decision_digests,
            self.step_terminal_digests,
            self.campaign_terminal_digest,
            self.head_step_terminal_digest,
            self.final_frontier_digest,
            self.completed_steps,
            self.failed_steps,
            self.total_output_bytes,
            self.total_wall_time_ms,
            self.stop_reason,
        )
        if actual != expected or state.spec != shard.child_campaign_spec:
            raise DistributedPortfolioError(
                "terminal child dossier differs from its exact shard journal"
            )


def terminal_child_campaign_dossier(
    plan: PortfolioShardPlan,
    shard: ChildCampaignShardSpec,
    state: ResearchJournalState,
) -> TerminalChildCampaignDossier:
    """Build and recheck one canonical dossier from a terminal journal state."""

    if type(plan) is not PortfolioShardPlan or type(shard) is not ChildCampaignShardSpec:
        raise TypeError("plan and shard must have exact portfolio types")
    plan.require_valid_digest()
    shard.require_valid_digest()
    if type(state) is not ResearchJournalState:
        raise TypeError("state must be an exact ResearchJournalState")
    if state.campaign_terminal is None or state.open_decision is not None:
        raise DistributedPortfolioError("cannot dossier a non-terminal child campaign")
    dossier = TerminalChildCampaignDossier(
        plan_digest=plan.plan_digest,
        shard_digest=shard.shard_digest,
        child_campaign_digest=state.spec.campaign_digest,
        child_root_question_digest=state.spec.root_question_digest,
        child_scope=shard.child_scope,
        initial_state_digest=state.spec.initial_state_digest,
        decision_digests=tuple(item.decision_digest for item in state.decisions),
        step_terminal_digests=tuple(
            item.terminal_digest for item in state.step_terminals
        ),
        campaign_terminal_digest=state.campaign_terminal.campaign_terminal_digest,
        head_step_terminal_digest=state.head_step_terminal_digest,
        final_frontier_digest=state.frontier_digest,
        completed_steps=state.completed_steps,
        failed_steps=state.failed_steps,
        total_output_bytes=state.total_output_bytes,
        total_wall_time_ms=state.total_wall_time_ms,
        stop_reason=state.campaign_terminal.stop_reason,
    ).with_digest()
    dossier.require_for(plan, shard, state)
    return dossier


def load_terminal_child_campaign_dossier(
    plan: PortfolioShardPlan,
    shard_digest: str,
    journal: ResearchJournal,
) -> TerminalChildCampaignDossier:
    """Replay one child journal and bind its exact terminal dossier."""

    if type(journal) is not ResearchJournal:
        raise TypeError("journal must be an exact ResearchJournal")
    shard = plan.shard(shard_digest)
    state = journal.resume(shard.child_campaign_spec.campaign_digest)
    return terminal_child_campaign_dossier(plan, shard, state)


@dataclass(frozen=True, slots=True, kw_only=True)
class PortfolioShardObservation(StrictModel):
    """Operational disposition for one expected shard."""

    schema_version: int = SCHEMA_VERSION
    shard_digest: str
    disposition: PortfolioShardDisposition
    dossier_digests: tuple[str, ...]
    reason_codes: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.shard_digest, "PortfolioShardObservation.shard_digest")
        if type(self.disposition) is not PortfolioShardDisposition:
            _fail("PortfolioShardObservation.disposition has wrong type")
        _sorted_unique_digests(
            self.dossier_digests,
            "PortfolioShardObservation.dossier_digests",
        )
        _sorted_unique_tokens(
            self.reason_codes,
            "PortfolioShardObservation.reason_codes",
        )
        if not self.reason_codes:
            _fail("PortfolioShardObservation.reason_codes cannot be empty")
        if self.disposition is PortfolioShardDisposition.MISSING:
            if self.dossier_digests:
                _fail("a missing shard cannot name a dossier")
        elif self.disposition in {
            PortfolioShardDisposition.READY,
            PortfolioShardDisposition.FAILED,
        }:
            if len(self.dossier_digests) != 1:
                _fail("a ready or failed shard requires exactly one dossier")
        elif not self.dossier_digests:
            _fail("a conflicting shard must name submitted dossier identities")


@dataclass(frozen=True, slots=True, kw_only=True)
class PortfolioObservation(StrictModel):
    """Authority-inert coordinator view of all expected child campaigns."""

    IDENTITY_FIELD: ClassVar[str] = "observation_digest"

    schema_version: int = SCHEMA_VERSION
    observation_digest: str = ""
    plan_digest: str
    shards: tuple[PortfolioShardObservation, ...]
    unexpected_dossier_digests: tuple[str, ...]
    join_eligible: bool
    profile: str = PORTFOLIO_OBSERVATION_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(
            self.observation_digest,
            "PortfolioObservation.observation_digest",
            draft=True,
        )
        _digest(self.plan_digest, "PortfolioObservation.plan_digest")
        if (
            type(self.shards) is not tuple
            or not self.shards
            or len(self.shards) > MAX_PORTFOLIO_SHARDS
            or any(type(item) is not PortfolioShardObservation for item in self.shards)
        ):
            _fail("PortfolioObservation.shards are empty, malformed, or unbounded")
        for item in self.shards:
            item.__post_init__()
        if self.shards != tuple(sorted(self.shards, key=lambda item: item.shard_digest)):
            _fail("PortfolioObservation.shards must be identity-sorted")
        if len({item.shard_digest for item in self.shards}) != len(self.shards):
            _fail("PortfolioObservation.shards repeat an identity")
        _sorted_unique_digests(
            self.unexpected_dossier_digests,
            "PortfolioObservation.unexpected_dossier_digests",
        )
        if type(self.join_eligible) is not bool:
            _fail("PortfolioObservation.join_eligible must be boolean")
        expected_eligible = not self.unexpected_dossier_digests and all(
            item.disposition is PortfolioShardDisposition.READY for item in self.shards
        )
        if self.join_eligible is not expected_eligible:
            _fail("PortfolioObservation.join_eligible differs from shard dispositions")
        _authority_constants(
            profile=self.profile,
            expected_profile=PORTFOLIO_OBSERVATION_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def require_for(self, plan: PortfolioShardPlan) -> None:
        if type(plan) is not PortfolioShardPlan:
            raise DistributedPortfolioError("observation plan has wrong type")
        plan.require_valid_digest()
        self.require_valid_digest()
        if self.plan_digest != plan.plan_digest:
            raise DistributedPortfolioError("portfolio observation targets another plan")
        expected_shards = tuple(sorted(item.shard_digest for item in plan.child_shards))
        if tuple(item.shard_digest for item in self.shards) != expected_shards:
            raise DistributedPortfolioError(
                "portfolio observation does not exactly cover planned shards"
            )


def _require_child_journals(
    plan: PortfolioShardPlan,
    journals: Mapping[str, ResearchJournal],
) -> None:
    if not isinstance(journals, Mapping):
        raise TypeError("child_journals must be a mapping")
    expected = {
        item.child_campaign_spec.campaign_digest for item in plan.child_shards
    }
    if set(journals) != expected or any(
        type(item) is not ResearchJournal for item in journals.values()
    ):
        raise DistributedPortfolioError(
            "child journal snapshot must exactly match planned child campaigns"
        )


def observe_distributed_portfolio(
    plan: PortfolioShardPlan,
    dossiers: tuple[TerminalChildCampaignDossier, ...],
    child_journals: Mapping[str, ResearchJournal],
) -> PortfolioObservation:
    """Replay submitted dossiers and deterministically classify every shard."""

    if type(plan) is not PortfolioShardPlan:
        raise TypeError("plan must be an exact PortfolioShardPlan")
    plan.require_valid_digest()
    if type(dossiers) is not tuple or len(dossiers) > MAX_PORTFOLIO_SHARDS * 2:
        raise TypeError("dossiers must be a bounded exact tuple")
    for dossier in dossiers:
        if type(dossier) is not TerminalChildCampaignDossier:
            raise TypeError("dossiers must contain exact terminal dossier records")
        dossier.require_valid_digest()
    _require_child_journals(plan, child_journals)

    planned = {item.shard_digest: item for item in plan.child_shards}
    grouped: dict[str, dict[str, TerminalChildCampaignDossier]] = {
        key: {} for key in planned
    }
    unexpected: set[str] = set()
    for dossier in dossiers:
        target = grouped.get(dossier.shard_digest)
        if target is None:
            unexpected.add(dossier.dossier_digest)
            continue
        previous = target.get(dossier.dossier_digest)
        if previous is not None and previous != dossier:
            # Equal canonical identities cannot legally carry unequal bytes.
            raise DistributedPortfolioError("conflicting terminal dossier identity")
        target[dossier.dossier_digest] = dossier

    observations: list[PortfolioShardObservation] = []
    for shard_digest in sorted(planned):
        shard = planned[shard_digest]
        submitted = tuple(grouped[shard_digest][key] for key in sorted(grouped[shard_digest]))
        identities = tuple(item.dossier_digest for item in submitted)
        if not submitted:
            observations.append(
                PortfolioShardObservation(
                    shard_digest=shard_digest,
                    disposition=PortfolioShardDisposition.MISSING,
                    dossier_digests=(),
                    reason_codes=("terminal-dossier-missing",),
                )
            )
            continue
        if len(submitted) != 1:
            observations.append(
                PortfolioShardObservation(
                    shard_digest=shard_digest,
                    disposition=PortfolioShardDisposition.CONFLICT,
                    dossier_digests=identities,
                    reason_codes=("terminal-dossier-conflict",),
                )
            )
            continue
        dossier = submitted[0]
        journal = child_journals[shard.child_campaign_spec.campaign_digest]
        try:
            state = journal.resume(shard.child_campaign_spec.campaign_digest)
            dossier.require_for(plan, shard, state)
        except (ResearchJournalIntegrityError, DistributedPortfolioError, ValueError):
            observations.append(
                PortfolioShardObservation(
                    shard_digest=shard_digest,
                    disposition=PortfolioShardDisposition.CONFLICT,
                    dossier_digests=identities,
                    reason_codes=("terminal-dossier-replay-mismatch",),
                )
            )
            continue
        if (
            dossier.failed_steps != shard.required_failed_steps
            or dossier.stop_reason is not shard.required_stop_reason
        ):
            observations.append(
                PortfolioShardObservation(
                    shard_digest=shard_digest,
                    disposition=PortfolioShardDisposition.FAILED,
                    dossier_digests=identities,
                    reason_codes=("terminal-child-requirement-failed",),
                )
            )
            continue
        observations.append(
            PortfolioShardObservation(
                shard_digest=shard_digest,
                disposition=PortfolioShardDisposition.READY,
                dossier_digests=identities,
                reason_codes=("terminal-child-ready",),
            )
        )

    observation = PortfolioObservation(
        plan_digest=plan.plan_digest,
        shards=tuple(observations),
        unexpected_dossier_digests=tuple(sorted(unexpected)),
        join_eligible=not unexpected
        and all(
            item.disposition is PortfolioShardDisposition.READY
            for item in observations
        ),
    ).with_digest()
    observation.require_for(plan)
    return observation


@dataclass(frozen=True, slots=True, kw_only=True)
class ChildDossierInputBinding(StrictModel):
    """Exact canonical child-dossier bytes supplied to the parent action."""

    schema_version: int = SCHEMA_VERSION
    shard_digest: str
    dossier_digest: str
    dossier_payload_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in ("shard_digest", "dossier_digest", "dossier_payload_digest"):
            _digest(getattr(self, name), f"ChildDossierInputBinding.{name}")


@dataclass(frozen=True, slots=True, kw_only=True)
class CoordinatorJoinHandoff(StrictModel):
    """Coverage-checked, authority-inert input for one parent adapter action."""

    IDENTITY_FIELD: ClassVar[str] = "handoff_digest"

    schema_version: int = SCHEMA_VERSION
    handoff_digest: str = ""
    plan: PortfolioShardPlan
    observation: PortfolioObservation
    child_inputs: tuple[ChildDossierInputBinding, ...]
    coverage_certificate: CoverageCertificate
    coverage_payload_digest: str
    coverage_validator_digest: str
    coverage_relation: CoverageRelation
    coverage_accepted: bool = True
    profile: str = COORDINATOR_JOIN_HANDOFF_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(
            self.handoff_digest,
            "CoordinatorJoinHandoff.handoff_digest",
            draft=True,
        )
        if type(self.plan) is not PortfolioShardPlan:
            _fail("CoordinatorJoinHandoff.plan has wrong type")
        self.plan.require_valid_digest()
        if type(self.observation) is not PortfolioObservation:
            _fail("CoordinatorJoinHandoff.observation has wrong type")
        self.observation.require_for(self.plan)
        if not self.observation.join_eligible:
            _fail("coordinator join handoff requires an eligible observation")
        if (
            type(self.child_inputs) is not tuple
            or len(self.child_inputs) != len(self.plan.child_shards)
            or any(type(item) is not ChildDossierInputBinding for item in self.child_inputs)
        ):
            _fail("CoordinatorJoinHandoff.child_inputs have wrong shape")
        for item in self.child_inputs:
            item.__post_init__()
        if self.child_inputs != tuple(
            sorted(self.child_inputs, key=lambda item: item.shard_digest)
        ):
            _fail("CoordinatorJoinHandoff.child_inputs must be shard-sorted")
        if len({item.shard_digest for item in self.child_inputs}) != len(
            self.child_inputs
        ):
            _fail("CoordinatorJoinHandoff.child_inputs repeat a shard")
        expected_dossiers = {
            item.shard_digest: item.dossier_digests[0]
            for item in self.observation.shards
        }
        if {
            item.shard_digest: item.dossier_digest for item in self.child_inputs
        } != expected_dossiers:
            _fail("coordinator handoff child inputs differ from ready dossiers")
        if type(self.coverage_certificate) is not CoverageCertificate:
            _fail("CoordinatorJoinHandoff.coverage_certificate has wrong type")
        self.coverage_certificate.__post_init__()
        _digest(
            self.coverage_payload_digest,
            "CoordinatorJoinHandoff.coverage_payload_digest",
        )
        _digest(
            self.coverage_validator_digest,
            "CoordinatorJoinHandoff.coverage_validator_digest",
        )
        if (
            self.coverage_certificate.obligation_digest
            != obligation_digest(self.plan.coverage_obligation)
            or self.coverage_certificate.payload_digest
            != self.coverage_payload_digest
            or self.coverage_validator_digest
            != self.plan.coverage_validator_digest
        ):
            _fail("coordinator handoff coverage bindings differ from its plan")
        if (
            type(self.coverage_relation) is not CoverageRelation
            or self.coverage_relation.value != self.plan.coverage_obligation.relation
            or type(self.coverage_accepted) is not bool
            or not self.coverage_accepted
        ):
            _fail("coordinator handoff lacks accepted exact join coverage")
        _authority_constants(
            profile=self.profile,
            expected_profile=COORDINATOR_JOIN_HANDOFF_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_bytes(self) -> bytes:
        return _record_bytes(self)

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @property
    def context_payload_digests(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    self.coverage_payload_digest,
                    *(item.dossier_payload_digest for item in self.child_inputs),
                }
            )
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CoordinatorJoinHandoff":
        result = _decode_record_bytes(
            payload,
            model=cls,
            label="coordinator join handoff",
        )
        if type(result) is not cls:  # pragma: no cover - decoder is model-bound
            _fail("coordinator join handoff decoded to another record type")
        return result


@dataclass(frozen=True, slots=True)
class CoordinatorJoinPreparation:
    """In-memory result of exact child replay and coverage checking."""

    observation: PortfolioObservation
    handoff: CoordinatorJoinHandoff

    def __post_init__(self) -> None:
        if type(self.observation) is not PortfolioObservation:
            raise TypeError("join preparation observation has wrong type")
        if type(self.handoff) is not CoordinatorJoinHandoff:
            raise TypeError("join preparation handoff has wrong type")
        self.observation.require_valid_digest()
        self.handoff.require_valid_digest()
        if self.handoff.observation != self.observation:
            raise DistributedPortfolioError(
                "join preparation handoff differs from its observation"
            )


def prepare_coordinator_join(
    plan: PortfolioShardPlan,
    dossiers: tuple[TerminalChildCampaignDossier, ...],
    child_journals: Mapping[str, ResearchJournal],
    coverage_certificate: CoverageCertificate,
    coverage_payload: bytes,
    coverage_validator: CoverageValidator,
) -> CoordinatorJoinPreparation:
    """Replay all children and build the sole generic parent-action handoff."""

    observation = observe_distributed_portfolio(plan, dossiers, child_journals)
    if not observation.join_eligible:
        raise DistributedPortfolioError(
            "portfolio is not eligible for a coordinator-owned join"
        )
    if type(coverage_certificate) is not CoverageCertificate:
        raise TypeError("coverage_certificate must have exact CoverageCertificate type")
    coverage_certificate.__post_init__()
    if type(coverage_payload) is not bytes:
        raise TypeError("coverage_payload must be exact bytes")
    if not isinstance(coverage_validator, CoverageValidator):
        raise TypeError("coverage_validator does not implement CoverageValidator")
    try:
        validator_digest = validate_digest(coverage_validator.validator_digest)
    except (AttributeError, TypeError, ValueError) as exc:
        raise DistributedPortfolioError(
            "coverage validator lacks a canonical pinned identity"
        ) from exc
    if validator_digest != plan.coverage_validator_digest:
        raise DistributedPortfolioError(
            "coverage validator identity differs from the shard plan"
        )
    try:
        coverage = validate_coverage_binding(
            plan.coverage_obligation,
            coverage_certificate,
            coverage_payload,
            coverage_validator,
        )
    except Exception as exc:
        raise DistributedPortfolioError("portfolio coverage validation failed") from exc
    if not coverage.accepted:
        raise DistributedPortfolioError("portfolio child scopes lack accepted coverage")

    by_shard = {item.shard_digest: item for item in dossiers}
    child_inputs = tuple(
        ChildDossierInputBinding(
            shard_digest=shard.shard_digest,
            dossier_digest=by_shard[shard.shard_digest].dossier_digest,
            dossier_payload_digest=by_shard[shard.shard_digest].payload_digest,
        )
        for shard in sorted(plan.child_shards, key=lambda item: item.shard_digest)
    )
    handoff = CoordinatorJoinHandoff(
        plan=plan,
        observation=observation,
        child_inputs=child_inputs,
        coverage_certificate=coverage_certificate,
        coverage_payload_digest=sha256_digest(coverage_payload),
        coverage_validator_digest=validator_digest,
        coverage_relation=coverage.relation,
    ).with_digest()
    return CoordinatorJoinPreparation(observation, handoff)


def require_parent_join_action(
    plan: PortfolioShardPlan,
    handoff: CoordinatorJoinHandoff,
    action: ProposedResearchAction,
) -> None:
    """Require the exact action/checker identities and explicit join inputs."""

    if type(plan) is not PortfolioShardPlan:
        raise TypeError("plan must be an exact PortfolioShardPlan")
    if type(handoff) is not CoordinatorJoinHandoff:
        raise TypeError("handoff must be an exact CoordinatorJoinHandoff")
    if type(action) is not ProposedResearchAction:
        raise TypeError("action must be an exact ProposedResearchAction")
    plan.require_valid_digest()
    handoff.require_valid_digest()
    action.__post_init__()
    if handoff.plan != plan:
        raise DistributedPortfolioError("parent join handoff contains another plan")
    binding = action.binding
    envelope = action.envelope
    if (
        binding.adapter_id != plan.parent_campaign_spec.adapter_id
        or binding.action_kind != plan.join_action_kind
        or binding.strategy_id != plan.join_strategy_id
        or binding.worker_identity_digest != plan.join_worker_identity_digest
        or binding.checker_capability != plan.join_checker_capability
        or binding.checker_identity_digest != plan.join_checker_identity_digest
    ):
        raise DistributedPortfolioError(
            "parent join action differs from the plan's pinned adapter/checker route"
        )
    if (
        envelope.target_digest != handoff.payload_digest
        or envelope.context_digests != handoff.context_payload_digests
    ):
        raise DistributedPortfolioError(
            "parent join action does not explicitly consume exact handoff/child inputs"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CoordinatorParentJoinEvidence(StrictModel):
    """Exact output expected from the pinned parent worker/checker route."""

    IDENTITY_FIELD: ClassVar[str] = "join_evidence_digest"

    schema_version: int = SCHEMA_VERSION
    join_evidence_digest: str = ""
    handoff_digest: str
    handoff_payload_digest: str
    plan_digest: str
    observation_digest: str
    parent_campaign_digest: str
    parent_root_question_digest: str
    parent_input_frontier_digest: str
    action_digest: str
    node_envelope_digest: str
    child_dossier_digests: tuple[str, ...]
    coverage_obligation_digest: str
    coverage_payload_digest: str
    adapter_id: str
    action_kind: str
    checker_capability: str
    checker_identity_digest: str
    profile: str = PARENT_JOIN_EVIDENCE_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(
            self.join_evidence_digest,
            "CoordinatorParentJoinEvidence.join_evidence_digest",
            draft=True,
        )
        for name in (
            "handoff_digest",
            "handoff_payload_digest",
            "plan_digest",
            "observation_digest",
            "parent_campaign_digest",
            "parent_root_question_digest",
            "parent_input_frontier_digest",
            "action_digest",
            "node_envelope_digest",
            "coverage_obligation_digest",
            "coverage_payload_digest",
            "checker_identity_digest",
        ):
            _digest(getattr(self, name), f"CoordinatorParentJoinEvidence.{name}")
        _sorted_unique_digests(
            self.child_dossier_digests,
            "CoordinatorParentJoinEvidence.child_dossier_digests",
        )
        if not self.child_dossier_digests:
            _fail("parent join evidence requires child dossiers")
        for name in ("adapter_id", "action_kind", "checker_capability"):
            _token(getattr(self, name), f"CoordinatorParentJoinEvidence.{name}")
        _authority_constants(
            profile=self.profile,
            expected_profile=PARENT_JOIN_EVIDENCE_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_bytes(self) -> bytes:
        return _record_bytes(self)

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CoordinatorParentJoinEvidence":
        result = _decode_record_bytes(
            payload,
            model=cls,
            label="parent join evidence",
        )
        if type(result) is not cls:  # pragma: no cover - decoder is model-bound
            _fail("parent join evidence decoded to another record type")
        return result

    def require_for(
        self,
        plan: PortfolioShardPlan,
        handoff: CoordinatorJoinHandoff,
        action: ProposedResearchAction,
    ) -> None:
        self.require_valid_digest()
        require_parent_join_action(plan, handoff, action)
        expected = (
            handoff.handoff_digest,
            handoff.payload_digest,
            plan.plan_digest,
            handoff.observation.observation_digest,
            plan.parent_campaign_spec.campaign_digest,
            plan.parent_campaign_spec.root_question_digest,
            action.envelope.frontier_digest,
            action.binding.action_digest,
            action.envelope.payload_digest,
            tuple(sorted(item.dossier_digest for item in handoff.child_inputs)),
            obligation_digest(plan.coverage_obligation),
            handoff.coverage_payload_digest,
            action.binding.adapter_id,
            action.binding.action_kind,
            action.binding.checker_capability,
            action.binding.checker_identity_digest,
        )
        actual = (
            self.handoff_digest,
            self.handoff_payload_digest,
            self.plan_digest,
            self.observation_digest,
            self.parent_campaign_digest,
            self.parent_root_question_digest,
            self.parent_input_frontier_digest,
            self.action_digest,
            self.node_envelope_digest,
            self.child_dossier_digests,
            self.coverage_obligation_digest,
            self.coverage_payload_digest,
            self.adapter_id,
            self.action_kind,
            self.checker_capability,
            self.checker_identity_digest,
        )
        if actual != expected:
            raise DistributedPortfolioError(
                "parent join evidence differs from its exact handoff/action"
            )


def parent_join_evidence(
    plan: PortfolioShardPlan,
    handoff: CoordinatorJoinHandoff,
    action: ProposedResearchAction,
) -> CoordinatorParentJoinEvidence:
    """Construct the bytes a domain worker must return and its checker accept."""

    require_parent_join_action(plan, handoff, action)
    evidence = CoordinatorParentJoinEvidence(
        handoff_digest=handoff.handoff_digest,
        handoff_payload_digest=handoff.payload_digest,
        plan_digest=plan.plan_digest,
        observation_digest=handoff.observation.observation_digest,
        parent_campaign_digest=plan.parent_campaign_spec.campaign_digest,
        parent_root_question_digest=plan.parent_campaign_spec.root_question_digest,
        parent_input_frontier_digest=action.envelope.frontier_digest,
        action_digest=action.binding.action_digest,
        node_envelope_digest=action.envelope.payload_digest,
        child_dossier_digests=tuple(
            sorted(item.dossier_digest for item in handoff.child_inputs)
        ),
        coverage_obligation_digest=obligation_digest(plan.coverage_obligation),
        coverage_payload_digest=handoff.coverage_payload_digest,
        adapter_id=action.binding.adapter_id,
        action_kind=action.binding.action_kind,
        checker_capability=action.binding.checker_capability,
        checker_identity_digest=action.binding.checker_identity_digest,
    ).with_digest()
    evidence.require_for(plan, handoff, action)
    return evidence


@dataclass(frozen=True, slots=True, kw_only=True)
class CoordinatorJoinReceipt(StrictModel):
    """Replayable receipt for one checked, adapter-consumed parent join output."""

    IDENTITY_FIELD: ClassVar[str] = "receipt_digest"

    schema_version: int = SCHEMA_VERSION
    receipt_digest: str = ""
    plan_digest: str
    observation_digest: str
    handoff_digest: str
    handoff_payload_digest: str
    parent_campaign_digest: str
    parent_root_question_digest: str
    parent_decision_digest: str
    parent_action_digest: str
    parent_envelope_digest: str
    parent_terminal_digest: str
    parent_check_result_digest: str
    parent_delta_digest: str
    join_evidence_digest: str
    join_evidence_payload_digest: str
    child_dossier_digests: tuple[str, ...]
    coverage_obligation_digest: str
    coverage_payload_digest: str
    coverage_validator_digest: str
    profile: str = COORDINATOR_JOIN_RECEIPT_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "receipt_digest",
            "plan_digest",
            "observation_digest",
            "handoff_digest",
            "handoff_payload_digest",
            "parent_campaign_digest",
            "parent_root_question_digest",
            "parent_decision_digest",
            "parent_action_digest",
            "parent_envelope_digest",
            "parent_terminal_digest",
            "parent_check_result_digest",
            "parent_delta_digest",
            "join_evidence_digest",
            "join_evidence_payload_digest",
            "coverage_obligation_digest",
            "coverage_payload_digest",
            "coverage_validator_digest",
        ):
            _digest(
                getattr(self, name),
                f"CoordinatorJoinReceipt.{name}",
                draft=name == "receipt_digest",
            )
        _sorted_unique_digests(
            self.child_dossier_digests,
            "CoordinatorJoinReceipt.child_dossier_digests",
        )
        if not self.child_dossier_digests:
            _fail("coordinator join receipt requires child dossiers")
        _authority_constants(
            profile=self.profile,
            expected_profile=COORDINATOR_JOIN_RECEIPT_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


def _reprepare_exact_handoff(
    handoff: CoordinatorJoinHandoff,
    dossiers: tuple[TerminalChildCampaignDossier, ...],
    child_journals: Mapping[str, ResearchJournal],
    coverage_payload: bytes,
    coverage_validator: CoverageValidator,
) -> CoordinatorJoinPreparation:
    replayed = prepare_coordinator_join(
        handoff.plan,
        dossiers,
        child_journals,
        handoff.coverage_certificate,
        coverage_payload,
        coverage_validator,
    )
    if replayed.handoff != handoff:
        raise DistributedPortfolioError(
            "coordinator join handoff changed under exact replay"
        )
    return replayed


def issue_coordinator_join_receipt(
    handoff: CoordinatorJoinHandoff,
    dossiers: tuple[TerminalChildCampaignDossier, ...],
    child_journals: Mapping[str, ResearchJournal],
    coverage_payload: bytes,
    coverage_validator: CoverageValidator,
    parent_journal: ResearchJournal,
) -> CoordinatorJoinReceipt:
    """Require exact children and one validated parent journal action.

    The returned receipt remains authority-inert.  It proves only that the
    coordinator replayed the child portfolio and that the pinned parent
    worker/checker/adapter route consumed the exact handoff successfully.
    """

    if type(handoff) is not CoordinatorJoinHandoff:
        raise TypeError("handoff must be an exact CoordinatorJoinHandoff")
    handoff.require_valid_digest()
    preparation = _reprepare_exact_handoff(
        handoff,
        dossiers,
        child_journals,
        coverage_payload,
        coverage_validator,
    )
    plan = handoff.plan
    if type(parent_journal) is not ResearchJournal:
        raise TypeError("parent_journal must be an exact ResearchJournal")
    state = parent_journal.resume(plan.parent_campaign_spec.campaign_digest)
    if state.spec != plan.parent_campaign_spec:
        raise DistributedPortfolioError("parent journal differs from shard plan")

    candidates: list[tuple[object, ProposedResearchAction]] = []
    for terminal in state.step_terminals:
        action = parent_journal.load_proposed_action(terminal.action_digest)
        if (
            action.binding.action_kind == plan.join_action_kind
            and action.envelope.target_digest == handoff.payload_digest
        ):
            candidates.append((terminal, action))
    if not candidates:
        raise DistributedPortfolioError(
            "no validated parent join journal action exists"
        )
    if len(candidates) != 1:
        raise DistributedPortfolioError("parent join journal action is ambiguous")
    terminal_object, action = candidates[0]
    # The tuple is populated from the exact state type, but retaining this
    # local check keeps the authority boundary explicit for type checkers and
    # hostile callers alike.
    from .journal import ResearchStepTerminal

    if type(terminal_object) is not ResearchStepTerminal:
        raise DistributedPortfolioError("parent join terminal has wrong type")
    terminal = terminal_object
    decision = state.decisions[terminal.ordinal]
    if decision.coordinator_derivation_identity_digest != plan.coordinator_identity_digest:
        raise DistributedPortfolioError(
            "parent join decision was not derived by the pinned coordinator"
        )
    require_parent_join_action(plan, handoff, action)
    attempt = parent_journal.load_checked_attempt(
        action_digest=terminal.action_digest,
        submission_digest=terminal.submission_digest,
        telemetry_digest=terminal.telemetry_digest,
        check_result_digest=terminal.check_result_digest,
    )
    check = attempt.check_result
    if (
        terminal.outcome is not ResearchStepOutcome.COMPLETED
        or check is None
        or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
        or len(check.checked_output_digests) != 1
    ):
        raise DistributedPortfolioError(
            "parent join action lacks one valid checked evidence output"
        )
    evidence_payload_digest = check.checked_output_digests[0]
    if terminal.promoted_blob_digests != (evidence_payload_digest,):
        raise DistributedPortfolioError(
            "parent join evidence was not the exact promoted checker output"
        )
    delta = parent_journal.load_delta(terminal.delta_digest)
    if evidence_payload_digest not in delta.opaque_observation_digests:
        raise DistributedPortfolioError(
            "parent adapter delta did not consume checked join evidence"
        )

    handoff_bytes = handoff.to_bytes()
    if parent_journal.store.get(handoff.payload_digest) != handoff_bytes:
        raise DistributedPortfolioError("parent action handoff bytes changed in storage")
    dossier_by_digest = {item.dossier_digest: item for item in dossiers}
    for binding in handoff.child_inputs:
        dossier = dossier_by_digest.get(binding.dossier_digest)
        if dossier is None:
            raise DistributedPortfolioError("parent action lacks an exact child dossier")
        if parent_journal.store.get(binding.dossier_payload_digest) != dossier.to_bytes():
            raise DistributedPortfolioError("parent child-dossier input bytes changed")
    if (
        sha256_digest(coverage_payload) != handoff.coverage_payload_digest
        or parent_journal.store.get(handoff.coverage_payload_digest) != coverage_payload
    ):
        raise DistributedPortfolioError("parent coverage input bytes changed")

    ordinary_evidence = parent_journal.store.get(evidence_payload_digest)
    quarantined_evidence = parent_journal.store.get_quarantined(
        evidence_payload_digest
    )
    if ordinary_evidence != quarantined_evidence:
        raise DistributedPortfolioError(
            "promoted parent join evidence differs from quarantined output"
        )
    evidence = CoordinatorParentJoinEvidence.from_bytes(ordinary_evidence)
    evidence.require_for(plan, handoff, action)
    if evidence.payload_digest != evidence_payload_digest:
        raise DistributedPortfolioError("parent join evidence payload identity changed")

    receipt = CoordinatorJoinReceipt(
        plan_digest=plan.plan_digest,
        observation_digest=preparation.observation.observation_digest,
        handoff_digest=handoff.handoff_digest,
        handoff_payload_digest=handoff.payload_digest,
        parent_campaign_digest=plan.parent_campaign_spec.campaign_digest,
        parent_root_question_digest=plan.parent_campaign_spec.root_question_digest,
        parent_decision_digest=decision.decision_digest,
        parent_action_digest=action.binding.action_digest,
        parent_envelope_digest=action.envelope.payload_digest,
        parent_terminal_digest=terminal.terminal_digest,
        parent_check_result_digest=check.check_digest,
        parent_delta_digest=delta.delta_digest,
        join_evidence_digest=evidence.join_evidence_digest,
        join_evidence_payload_digest=evidence_payload_digest,
        child_dossier_digests=tuple(
            sorted(item.dossier_digest for item in handoff.child_inputs)
        ),
        coverage_obligation_digest=obligation_digest(plan.coverage_obligation),
        coverage_payload_digest=handoff.coverage_payload_digest,
        coverage_validator_digest=handoff.coverage_validator_digest,
    ).with_digest()
    return receipt


resolve_strict_model_annotations(
    ChildCampaignShardSpec,
    PortfolioShardPlan,
    TerminalChildCampaignDossier,
    PortfolioShardObservation,
    PortfolioObservation,
    ChildDossierInputBinding,
    CoordinatorJoinHandoff,
    CoordinatorParentJoinEvidence,
    CoordinatorJoinReceipt,
)


__all__ = [
    "CHILD_CAMPAIGN_SHARD_PROFILE",
    "COORDINATOR_JOIN_HANDOFF_PROFILE",
    "COORDINATOR_JOIN_RECEIPT_PROFILE",
    "ChildCampaignShardSpec",
    "ChildDossierInputBinding",
    "CoordinatorJoinHandoff",
    "CoordinatorJoinPreparation",
    "CoordinatorJoinReceipt",
    "CoordinatorParentJoinEvidence",
    "DistributedPortfolioError",
    "PARENT_JOIN_EVIDENCE_PROFILE",
    "PORTFOLIO_OBSERVATION_PROFILE",
    "PORTFOLIO_SHARD_PLAN_PROFILE",
    "PortfolioObservation",
    "PortfolioShardDisposition",
    "PortfolioShardObservation",
    "PortfolioShardPlan",
    "TERMINAL_CHILD_DOSSIER_PROFILE",
    "TerminalChildCampaignDossier",
    "issue_coordinator_join_receipt",
    "load_terminal_child_campaign_dossier",
    "observe_distributed_portfolio",
    "parent_join_evidence",
    "prepare_coordinator_join",
    "require_parent_join_action",
    "terminal_child_campaign_dossier",
]
