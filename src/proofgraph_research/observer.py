"""Deterministic, authority-inert observation of research campaigns.

The research journal and its content-addressed stores remain the only sources
of campaign facts.  This module builds a disposable read model over one exact
captured ledger prefix.  It never runs a worker, checker, adapter, closure
algorithm, or certification workflow.

The append-only ledger does not expose an insertion cursor, so the observer
reuses :class:`proofgraph.observation.ObservationIndex`.  That sidecar assigns
stable cursors to immutable ledger rows without changing canonical records or
research state.  Snapshot semantics are still derived exclusively from the
captured journal records and CAS bytes.
"""

from __future__ import annotations

import base64
from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import re
import threading
from types import MappingProxyType
from typing import ClassVar, TypeVar

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.errors import IntegrityError, ProofGraphError
from proofgraph.ledger import CanonicalRecord
from proofgraph.models import Artifact, Claim, EvidenceEdge, StrictModel
from proofgraph.observation import (
    ObservationAppendEntry,
    ObservationIndex,
    ObservationRecordRef,
)
from proofgraph.research import (
    NO_AUTHORITY,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchSubmission,
)
from proofgraph.storage import BlobNotFound

from ._schema_cache import resolve_strict_model_annotations
from .journal import (
    ACTION_RECORD_KIND,
    CAMPAIGN_SPEC_RECORD_KIND,
    CAMPAIGN_TERMINAL_RECORD_KIND,
    CHECK_RECORD_KIND,
    DELTA_RECORD_KIND,
    ENVELOPE_RECORD_KIND,
    INITIAL_GRAPH_RECORD_KIND,
    STEP_DECISION_RECORD_KIND,
    STEP_TERMINAL_RECORD_KIND,
    SUBMISSION_RECORD_KIND,
    TELEMETRY_RECORD_KIND,
    ResearchCampaignSpec,
    ResearchCampaignTerminal,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchJournalIntegrityError,
    ResearchJournalState,
    ResearchStepDecision,
    ResearchStepOutcome,
    ResearchStepTerminal,
    reduce_research_journal,
)
from .models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchCheckResult,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)


RESEARCH_OBSERVATION_AUTHORITY = "observational_non_authoritative"
RESEARCH_SNAPSHOT_TYPE = "ResearchObservationSnapshot@1"
RESEARCH_EVENT_TYPE = "ResearchObservationEvent@1"
RESEARCH_DOSSIER_PROFILE = "proofgraph.research.terminal-dossier/1"
RESEARCH_PAYLOAD_PREVIEW_TYPE = "ResearchPayloadPreview@1"
MAX_RESEARCH_PAYLOAD_PREVIEW_BYTES = 64 * 1024

_EVENT_TYPES = frozenset(
    {
        "campaign_seeded",
        "campaign_started",
        "action_envelope_recorded",
        "action_recorded",
        "step_selected",
        "attempt_submission_recorded",
        "attempt_telemetry_recorded",
        "attempt_check_recorded",
        "step_delta_recorded",
        "step_committed",
        "campaign_terminal",
    }
)
_ATTEMPT_STATUSES = frozenset(
    {"selected_not_started", "executing_uncommitted", *(
        item.value for item in ResearchStepOutcome
    )}
)
_FAILURE_CODE_RE = re.compile(r"\A[a-z][a-z0-9-]{0,63}\Z")
_MAX_FAILURE_FACTS = 64
_FAILURE_STAGES = frozenset(
    {
        "checker",
        "resource",
        "retention",
        "runtime",
        "submission",
        "telemetry",
        "unclassified",
        "worker",
    }
)
_FAILURE_STAGE_BY_CODE = {
    "checker-failed": "checker",
    "lean-checker-failed": "checker",
    "resource-budget": "resource",
    "observation-exceeds-node-output-budget": "resource",
    "declared-outputs-omitted": "resource",
    "channel-limit-exceeded": "resource",
    "hard-wall-timeout": "resource",
    "telemetry-outside-node-budget": "resource",
    "retention-failed": "retention",
    "submission-wrap-failed": "submission",
    "observation-build-failed": "telemetry",
    "partial-telemetry": "telemetry",
    "peak-memory-measurement-failed": "telemetry",
    "telemetry-unavailable": "telemetry",
    "worker-failed": "worker",
    "worker-boundary-failed": "worker",
    "worker-status": "worker",
    "lean-worker-failed": "worker",
    "scratch-materialization-failed": "worker",
}


class ResearchObservationError(ProofGraphError):
    """Base class for research observation failures."""


class ResearchObservationIntegrityError(ResearchObservationError, IntegrityError):
    """Captured journal records cannot form a strict research read model."""


def _nonnegative(value: object, label: str) -> None:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{label} must be a nonnegative integer")


def _nonempty(value: object, label: str) -> None:
    if type(value) is not str or not value:
        raise SchemaValidationError(f"{label} must be nonempty text")


def _digest_tuple(values: tuple[str, ...], label: str, *, ordered: bool = False) -> None:
    if type(values) is not tuple:
        raise SchemaValidationError(f"{label} must be a tuple")
    for value in values:
        validate_digest(value)
    if len(values) != len(set(values)):
        raise SchemaValidationError(f"{label} must be duplicate-free")
    if not ordered and values != tuple(sorted(values)):
        raise SchemaValidationError(f"{label} must be sorted")


def _authority(
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if authority != RESEARCH_OBSERVATION_AUTHORITY or authority_effect != NO_AUTHORITY:
        raise SchemaValidationError("research observation authority constants changed")
    if closure_created is not False or authoritative_status_created is not False:
        raise SchemaValidationError("research observation cannot create authority")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchFailureObservation(StrictModel):
    """One structured, non-authoritative view of a telemetry diagnostic."""

    schema_version: int = SCHEMA_VERSION
    source: str = "telemetry_diagnostic"
    stage: str
    code: str
    detail: str | None = None
    authority_effect: str = NO_AUTHORITY
    retry_policy_effect: str = "none"

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.source != "telemetry_diagnostic":
            raise SchemaValidationError("research failure observation source changed")
        if self.stage not in _FAILURE_STAGES:
            raise SchemaValidationError("research failure observation stage is unsupported")
        if _FAILURE_CODE_RE.fullmatch(self.code) is None:
            raise SchemaValidationError("research failure observation code is invalid")
        if self.detail is not None:
            _nonempty(self.detail, "ResearchFailureObservation.detail")
        if self.authority_effect != NO_AUTHORITY or self.retry_policy_effect != "none":
            raise SchemaValidationError(
                "research failure observation cannot affect authority or retries"
            )


def project_research_failure_facts(
    diagnostic: str,
) -> tuple[ResearchFailureObservation, ...]:
    """Parse display facts from an existing diagnostic without changing it."""

    if type(diagnostic) is not str:
        raise TypeError("research diagnostic must be exact text")
    if not diagnostic:
        return ()
    facts: list[ResearchFailureObservation] = []
    # Keep an adversarial 64 KiB diagnostic from expanding into thousands of
    # observer objects. The final fact retains the unsplit diagnostic suffix.
    for segment in diagnostic.split(";", _MAX_FAILURE_FACTS - 1):
        candidate, separator, remainder = segment.partition(":")
        if _FAILURE_CODE_RE.fullmatch(candidate) is None:
            code = "unclassified-diagnostic"
            detail = segment or None
        else:
            code = candidate
            detail = remainder if separator and remainder else None
        facts.append(
            ResearchFailureObservation(
                stage=_FAILURE_STAGE_BY_CODE.get(code, "unclassified"),
                code=code,
                detail=detail,
            )
        )
    return tuple(facts)


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchResourceTotals(StrictModel):
    """Aggregate journal charges and remaining campaign reserves."""

    schema_version: int = SCHEMA_VERSION
    completed_steps: int
    failed_steps: int
    total_output_bytes: int
    total_wall_time_ms: int
    max_steps: int
    max_failures: int
    max_total_output_bytes: int
    max_wall_time_ms: int
    remaining_steps: int
    remaining_failures: int
    remaining_output_bytes: int
    remaining_wall_time_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "completed_steps",
            "failed_steps",
            "total_output_bytes",
            "total_wall_time_ms",
            "max_steps",
            "max_failures",
            "max_total_output_bytes",
            "max_wall_time_ms",
            "remaining_steps",
            "remaining_failures",
            "remaining_output_bytes",
            "remaining_wall_time_ms",
        ):
            _nonnegative(getattr(self, name), f"ResearchResourceTotals.{name}")
        if self.failed_steps > self.completed_steps:
            raise SchemaValidationError("failed research steps exceed completed steps")
        if self.completed_steps + self.remaining_steps != self.max_steps:
            raise SchemaValidationError("research step reserve does not balance")
        if self.total_output_bytes + self.remaining_output_bytes != self.max_total_output_bytes:
            raise SchemaValidationError("research output reserve does not balance")
        if self.total_wall_time_ms + self.remaining_wall_time_ms != self.max_wall_time_ms:
            raise SchemaValidationError("research wall-time reserve does not balance")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchActionObservation(StrictModel):
    """One proposed action in a decision's deterministic candidate ordering."""

    schema_version: int = SCHEMA_VERSION
    decision_ordinal: int
    candidate_rank: int
    selected: bool
    action_digest: str
    node_envelope_digest: str
    node_id: str
    frontier_digest: str
    target_digest: str
    context_digests: tuple[str, ...]
    adapter_id: str
    action_kind: str
    strategy_id: str
    worker_identity_digest: str
    checker_capability: str
    checker_identity_digest: str
    max_output_bytes: int
    max_wall_time_ms: int
    max_peak_memory_bytes: int
    max_tool_calls: int
    max_network_requests: int
    allowed_tool_ids: tuple[str, ...]
    network_mode: str
    allowed_hosts: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonnegative(self.decision_ordinal, "ResearchActionObservation.decision_ordinal")
        _nonnegative(self.candidate_rank, "ResearchActionObservation.candidate_rank")
        if type(self.selected) is not bool:
            raise SchemaValidationError("ResearchActionObservation.selected must be boolean")
        for value in (
            self.action_digest,
            self.node_envelope_digest,
            self.frontier_digest,
            self.target_digest,
            self.worker_identity_digest,
            self.checker_identity_digest,
            *self.context_digests,
        ):
            validate_digest(value)
        for value, label in (
            (self.node_id, "node_id"),
            (self.adapter_id, "adapter_id"),
            (self.action_kind, "action_kind"),
            (self.strategy_id, "strategy_id"),
            (self.checker_capability, "checker_capability"),
            (self.network_mode, "network_mode"),
        ):
            _nonempty(value, f"ResearchActionObservation.{label}")
        for name in (
            "max_output_bytes",
            "max_wall_time_ms",
            "max_peak_memory_bytes",
            "max_tool_calls",
            "max_network_requests",
        ):
            _nonnegative(getattr(self, name), f"ResearchActionObservation.{name}")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchAttemptObservation(StrictModel):
    """Selected action plus either its committed attempt or honest open state."""

    schema_version: int = SCHEMA_VERSION
    ordinal: int
    decision_digest: str
    action_digest: str
    status: str
    journal_committed: bool
    component_record_ids: tuple[str, ...]
    submission_digest: str | None = None
    output_blob_digests: tuple[str, ...] = ()
    telemetry_digest: str | None = None
    telemetry_outcome: str | None = None
    diagnostic: str | None = None
    failure_facts: tuple[ResearchFailureObservation, ...] | None = None
    measurement_state: str | None = None
    measured_wall_time_ms: int | None = None
    peak_memory_bytes: int | None = None
    tool_calls: int | None = None
    network_requests: int | None = None
    check_result_digest: str | None = None
    delta_digest: str | None = None
    step_terminal_digest: str | None = None
    resulting_frontier_digest: str | None = None
    charged_output_bytes: int | None = None
    charged_wall_time_ms: int | None = None
    incomplete_reason: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonnegative(self.ordinal, "ResearchAttemptObservation.ordinal")
        validate_digest(self.decision_digest)
        validate_digest(self.action_digest)
        if self.status not in _ATTEMPT_STATUSES:
            raise SchemaValidationError("ResearchAttemptObservation.status is unsupported")
        if type(self.journal_committed) is not bool:
            raise SchemaValidationError("journal_committed must be boolean")
        _digest_tuple(self.component_record_ids, "component_record_ids")
        _digest_tuple(self.output_blob_digests, "output_blob_digests")
        for value in (
            self.submission_digest,
            self.telemetry_digest,
            self.check_result_digest,
            self.delta_digest,
            self.step_terminal_digest,
            self.resulting_frontier_digest,
        ):
            if value is not None:
                validate_digest(value)
        for name in (
            "measured_wall_time_ms",
            "peak_memory_bytes",
            "tool_calls",
            "network_requests",
            "charged_output_bytes",
            "charged_wall_time_ms",
        ):
            value = getattr(self, name)
            if value is not None:
                _nonnegative(value, f"ResearchAttemptObservation.{name}")
        if self.diagnostic is None:
            if self.failure_facts is not None:
                raise SchemaValidationError(
                    "research failure facts require a telemetry diagnostic"
                )
        else:
            _nonempty(self.diagnostic, "ResearchAttemptObservation.diagnostic")
            expected_facts = project_research_failure_facts(self.diagnostic)
            if self.failure_facts != expected_facts:
                raise SchemaValidationError(
                    "research failure facts differ from the telemetry diagnostic"
                )
        if self.journal_committed:
            if self.step_terminal_digest is None or self.delta_digest is None:
                raise SchemaValidationError("committed research attempt lacks terminal/delta")
            if self.incomplete_reason is not None:
                raise SchemaValidationError("committed research attempt cannot be incomplete")
        elif self.incomplete_reason != "selected_action_has_no_step_terminal":
            raise SchemaValidationError(
                "open research attempt requires its exact incomplete reason"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchCheckObservation(StrictModel):
    """Parsed checker record, explicitly marked committed or uncommitted."""

    schema_version: int = SCHEMA_VERSION
    ordinal: int
    check_digest: str
    action_digest: str
    submission_digest: str
    verdict: str
    reason_codes: tuple[str, ...]
    checked_output_digests: tuple[str, ...]
    journal_committed: bool

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonnegative(self.ordinal, "ResearchCheckObservation.ordinal")
        for value in (
            self.check_digest,
            self.action_digest,
            self.submission_digest,
            *self.checked_output_digests,
        ):
            validate_digest(value)
        if self.verdict not in {item.value for item in ResearchCheckVerdict}:
            raise SchemaValidationError("ResearchCheckObservation.verdict is unsupported")
        if type(self.journal_committed) is not bool:
            raise SchemaValidationError("journal_committed must be boolean")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchDeltaObservation(StrictModel):
    """Graph material named by one durable research delta."""

    schema_version: int = SCHEMA_VERSION
    ordinal: int
    delta_digest: str
    action_digest: str
    check_result_digest: str | None = None
    artifact_digests: tuple[str, ...] = ()
    claim_digests: tuple[str, ...] = ()
    edge_digests: tuple[str, ...] = ()
    assessment_digests: tuple[str, ...] = ()
    observation_payload_digests: tuple[str, ...] = ()
    journal_committed: bool

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonnegative(self.ordinal, "ResearchDeltaObservation.ordinal")
        validate_digest(self.delta_digest)
        validate_digest(self.action_digest)
        if self.check_result_digest is not None:
            validate_digest(self.check_result_digest)
        for name in (
            "artifact_digests",
            "claim_digests",
            "edge_digests",
            "assessment_digests",
            "observation_payload_digests",
        ):
            _digest_tuple(getattr(self, name), f"ResearchDeltaObservation.{name}")
        if type(self.journal_committed) is not bool:
            raise SchemaValidationError("journal_committed must be boolean")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchTerminalDossier(StrictModel):
    """Deterministic final research summary; never a certification dossier."""

    IDENTITY_FIELD: ClassVar[str] = "dossier_digest"

    schema_version: int = SCHEMA_VERSION
    dossier_digest: str = ""
    campaign_digest: str
    campaign_terminal_digest: str
    root_question_digest: str
    final_frontier_digest: str
    stop_reason: str
    completed_steps: int
    failed_steps: int
    completed_outcomes: int
    inconclusive_outcomes: int
    failed_outcomes: int
    valid_candidate_checks: int
    invalid_candidate_checks: int
    inconclusive_checks: int
    unchecked_attempts: int
    total_output_bytes: int
    total_wall_time_ms: int
    artifact_count: int
    claim_count: int
    edge_count: int
    assessment_count: int
    observation_payload_count: int
    certification_status: str = "not_certified"
    mathematical_status: str = "not_determined"
    profile: str = RESEARCH_DOSSIER_PROFILE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.dossier_digest:
            validate_digest(self.dossier_digest)
        for value in (
            self.campaign_digest,
            self.campaign_terminal_digest,
            self.root_question_digest,
            self.final_frontier_digest,
        ):
            validate_digest(value)
        _nonempty(self.stop_reason, "ResearchTerminalDossier.stop_reason")
        for name in (
            "completed_steps",
            "failed_steps",
            "completed_outcomes",
            "inconclusive_outcomes",
            "failed_outcomes",
            "valid_candidate_checks",
            "invalid_candidate_checks",
            "inconclusive_checks",
            "unchecked_attempts",
            "total_output_bytes",
            "total_wall_time_ms",
            "artifact_count",
            "claim_count",
            "edge_count",
            "assessment_count",
            "observation_payload_count",
        ):
            _nonnegative(getattr(self, name), f"ResearchTerminalDossier.{name}")
        if (
            self.completed_outcomes
            + self.inconclusive_outcomes
            + self.failed_outcomes
            != self.completed_steps
        ):
            raise SchemaValidationError("terminal dossier outcome counts do not balance")
        if (
            self.valid_candidate_checks
            + self.invalid_candidate_checks
            + self.inconclusive_checks
            + self.unchecked_attempts
            != self.completed_steps
        ):
            raise SchemaValidationError("terminal dossier check counts do not balance")
        if (
            self.certification_status != "not_certified"
            or self.mathematical_status != "not_determined"
        ):
            raise SchemaValidationError("research dossier cannot infer certification or truth")
        if self.profile != RESEARCH_DOSSIER_PROFILE:
            raise SchemaValidationError("research dossier profile changed")
        _authority(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchPayloadPreview(StrictModel):
    """Bounded display bytes for one campaign-referenced CAS payload.

    A preview is an observation convenience only.  Its roles and media types
    are derived from the captured campaign projection, and its content is
    fetched from the immutable store with digest validation.  In particular,
    this type is not an artifact, evidence, validation, or certification
    record.
    """

    schema_version: int = SCHEMA_VERSION
    type: str = RESEARCH_PAYLOAD_PREVIEW_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    campaign_digest: str
    payload_digest: str
    roles: tuple[str, ...]
    media_types: tuple[str, ...]
    storage_namespace: str
    byte_length: int
    preview_byte_length: int
    truncated: bool
    encoding: str
    content: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != RESEARCH_PAYLOAD_PREVIEW_TYPE:
            raise SchemaValidationError("research payload preview type changed")
        _authority(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        validate_digest(self.campaign_digest)
        validate_digest(self.payload_digest)
        if self.roles != tuple(sorted(set(self.roles))) or not self.roles:
            raise SchemaValidationError(
                "research payload preview roles must be sorted and nonempty"
            )
        if not set(self.roles).issubset(
            {"artifact_payload", "committed_attempt_output", "observation_payload"}
        ):
            raise SchemaValidationError("research payload preview role is unsupported")
        if self.media_types != tuple(sorted(set(self.media_types))):
            raise SchemaValidationError(
                "research payload preview media types must be sorted and unique"
            )
        for media_type in self.media_types:
            _nonempty(media_type, "ResearchPayloadPreview.media_types item")
        if self.storage_namespace not in {"ordinary", "quarantine"}:
            raise SchemaValidationError(
                "research payload preview storage namespace is unsupported"
            )
        _nonnegative(self.byte_length, "ResearchPayloadPreview.byte_length")
        _nonnegative(
            self.preview_byte_length,
            "ResearchPayloadPreview.preview_byte_length",
        )
        if self.preview_byte_length > self.byte_length:
            raise SchemaValidationError("research payload preview length exceeds payload")
        if type(self.truncated) is not bool or self.truncated != (
            self.preview_byte_length < self.byte_length
        ):
            raise SchemaValidationError("research payload preview truncation is inconsistent")
        if self.encoding not in {"base64", "utf-8"}:
            raise SchemaValidationError("research payload preview encoding is unsupported")
        if self.encoding == "base64":
            try:
                decoded = base64.b64decode(self.content, validate=True)
            except (ValueError, TypeError) as exc:
                raise SchemaValidationError(
                    "research payload preview is not canonical base64"
                ) from exc
            if len(decoded) != self.preview_byte_length:
                raise SchemaValidationError(
                    "research payload preview base64 length is inconsistent"
                )
        else:
            try:
                encoded = self.content.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise SchemaValidationError(
                    "research payload preview text is not UTF-8"
                ) from exc
            if len(encoded) != self.preview_byte_length:
                raise SchemaValidationError(
                    "research payload preview text length is inconsistent"
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchObservationSnapshot(StrictModel):
    """One deterministic projection of a captured research-ledger prefix."""

    schema_version: int = SCHEMA_VERSION
    type: str = RESEARCH_SNAPSHOT_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    campaign_digest: str
    root_question_digest: str
    adapter_id: str
    cursor: int
    lifecycle_status: str
    incomplete_reason: str | None = None
    open_decision_digest: str | None = None
    frontier_digest: str
    records: tuple[ObservationRecordRef, ...]
    actions: tuple[ResearchActionObservation, ...]
    attempts: tuple[ResearchAttemptObservation, ...]
    checks: tuple[ResearchCheckObservation, ...]
    deltas: tuple[ResearchDeltaObservation, ...]
    artifacts: tuple[Artifact, ...]
    claims: tuple[Claim, ...]
    edges: tuple[EvidenceEdge, ...]
    assessments: tuple[ResearchAssessment, ...]
    observation_payload_digests: tuple[str, ...]
    uncommitted_components: tuple[ObservationRecordRef, ...]
    resources: ResearchResourceTotals
    terminal_dossier: ResearchTerminalDossier | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != RESEARCH_SNAPSHOT_TYPE:
            raise SchemaValidationError("research snapshot type changed")
        _authority(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        validate_digest(self.campaign_digest)
        validate_digest(self.root_question_digest)
        validate_digest(self.frontier_digest)
        _nonempty(self.adapter_id, "ResearchObservationSnapshot.adapter_id")
        _nonnegative(self.cursor, "ResearchObservationSnapshot.cursor")
        if self.lifecycle_status not in {"in_progress", "terminal"}:
            raise SchemaValidationError("research lifecycle status is unsupported")
        if self.lifecycle_status == "terminal":
            if (
                self.incomplete_reason is not None
                or self.open_decision_digest is not None
                or self.terminal_dossier is None
            ):
                raise SchemaValidationError("terminal research snapshot has incomplete state")
        else:
            if (
                self.incomplete_reason not in {"campaign_not_sealed", "open_decision"}
                or self.terminal_dossier is not None
            ):
                raise SchemaValidationError("in-progress research snapshot is not explicit")
        if self.open_decision_digest is not None:
            validate_digest(self.open_decision_digest)
        record_ids = tuple(item.record_id for item in self.records)
        if record_ids != tuple(sorted(set(record_ids))):
            raise SchemaValidationError("research snapshot records must be ID-sorted and unique")
        if tuple(item.ordinal for item in self.attempts) != tuple(range(len(self.attempts))):
            raise SchemaValidationError("research attempts must be ordinal ordered")
        _digest_tuple(self.observation_payload_digests, "observation_payload_digests")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchObservationEvent(StrictModel):
    """One cursor-stable, non-authoritative journal change notification."""

    schema_version: int = SCHEMA_VERSION
    type: str = RESEARCH_EVENT_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    campaign_digest: str
    cursor: int
    event_type: str
    record: ObservationRecordRef
    ordinals: tuple[int, ...] = ()
    action_digests: tuple[str, ...] = ()
    candidate_action_digests: tuple[str, ...] = ()
    frontier_digest: str | None = None
    resulting_frontier_digest: str | None = None
    status: str | None = None
    total_output_bytes: int | None = None
    total_wall_time_ms: int | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != RESEARCH_EVENT_TYPE or self.event_type not in _EVENT_TYPES:
            raise SchemaValidationError("research observation event type is unsupported")
        _authority(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        validate_digest(self.campaign_digest)
        if type(self.cursor) is not int or self.cursor <= 0:
            raise SchemaValidationError("research event cursor must be positive")
        if self.ordinals != tuple(sorted(set(self.ordinals))) or any(
            type(value) is not int or value < 0 for value in self.ordinals
        ):
            raise SchemaValidationError("research event ordinals must be sorted and unique")
        _digest_tuple(self.action_digests, "ResearchObservationEvent.action_digests")
        _digest_tuple(
            self.candidate_action_digests,
            "ResearchObservationEvent.candidate_action_digests",
            ordered=True,
        )
        for value in (self.frontier_digest, self.resulting_frontier_digest):
            if value is not None:
                validate_digest(value)
        for name in ("total_output_bytes", "total_wall_time_ms"):
            value = getattr(self, name)
            if value is not None:
                _nonnegative(value, f"ResearchObservationEvent.{name}")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchEventPage(StrictModel):
    """A cursor page that can advance across unrelated ledger records."""

    schema_version: int = SCHEMA_VERSION
    campaign_digest: str
    after_cursor: int
    next_cursor: int
    tail_cursor: int
    has_more: bool
    events: tuple[ResearchObservationEvent, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_digest(self.campaign_digest)
        for name in ("after_cursor", "next_cursor", "tail_cursor"):
            _nonnegative(getattr(self, name), f"ResearchEventPage.{name}")
        if not self.after_cursor <= self.next_cursor <= self.tail_cursor:
            raise SchemaValidationError("research event page cursors are inconsistent")
        if type(self.has_more) is not bool:
            raise SchemaValidationError("ResearchEventPage.has_more must be boolean")
        cursors = tuple(event.cursor for event in self.events)
        if cursors != tuple(sorted(set(cursors))):
            raise SchemaValidationError("research event page must be cursor ordered")
        if self.events and self.events[-1].cursor > self.next_cursor:
            raise SchemaValidationError("research event page next cursor skips backward")


ModelT = TypeVar("ModelT", bound=StrictModel)


def _fresh_model_from_template(
    template: ModelT,
    model_type: type[ModelT],
) -> ModelT:
    """Reconstruct one public model without exposing cache-owned objects."""

    if type(template) is not model_type:
        raise ResearchObservationIntegrityError(
            "cached observation model changed concrete type"
        )
    try:
        model = model_type.from_dict(template.to_dict())
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ResearchObservationIntegrityError(
            "cached observation model could not be reconstructed"
        ) from exc
    if type(model) is not model_type:
        raise ResearchObservationIntegrityError(
            "cached observation model changed concrete type"
        )
    return model


@dataclass(frozen=True, slots=True)
class _Projection:
    entries: tuple[ObservationAppendEntry, ...]
    records: Mapping[str, CanonicalRecord]
    journal_state: ResearchJournalState
    state: ResearchStateView
    actions: Mapping[str, ProposedResearchAction]
    envelopes: Mapping[str, ResearchNodeEnvelope]
    submissions: Mapping[str, ResearchSubmission]
    telemetries: Mapping[str, ResearchNodeTelemetry]
    checks: Mapping[str, ResearchCheckResult]
    deltas: Mapping[str, ResearchGraphDelta]
    relevant_record_ids: frozenset[str]
    record_ordinals: Mapping[str, tuple[int, ...]]
    record_action_digests: Mapping[str, tuple[str, ...]]
    committed_component_ids: frozenset[str]
    ordinary_blob_digests: tuple[str, ...]
    quarantined_blob_payloads: Mapping[str, bytes]
    snapshot: ResearchObservationSnapshot


class ResearchObserver:
    """Project one research campaign from its append-only journal and CAS.

    An explicit campaign digest permits multiple campaigns to share a ledger;
    otherwise version 1 requires exactly one persisted research campaign.
    """

    interface_version: ClassVar[str] = "proofgraph.research.observer/1"

    def __init__(
        self,
        journal: ResearchJournal,
        *,
        campaign_digest: str | None = None,
        observation_index_path: str | Path | None = None,
    ) -> None:
        if type(journal) is not ResearchJournal:
            raise TypeError("ResearchObserver requires an exact ResearchJournal")
        self.journal = journal
        requested = None if campaign_digest is None else validate_digest(campaign_digest)
        default_index = journal.ledger.path.parent / "runs" / "research-observation.sqlite3"
        self._index = ObservationIndex(
            journal.ledger,
            default_index if observation_index_path is None else observation_index_path,
        )
        entries = self._index.entries()
        campaigns = self._campaign_specs(entries)
        if requested is None:
            if len(campaigns) != 1:
                raise ResearchObservationIntegrityError(
                    "ResearchObserver@1 requires one campaign or an explicit digest"
                )
            requested = next(iter(campaigns))
        if requested not in campaigns:
            raise ResearchObservationIntegrityError(
                "requested research campaign is absent from the captured ledger"
            )
        self._campaign_digest = requested
        self._cache_lock = threading.RLock()
        self._cached_projection: _Projection | None = None
        self._cached_events: tuple[
            _Projection, tuple[ResearchObservationEvent, ...]
        ] | None = None

    @property
    def campaign_digest(self) -> str:
        return self._campaign_digest

    @property
    def observation_index_path(self) -> Path:
        return self._index.path

    @property
    def latest_cursor(self) -> int:
        return self._index.latest_cursor

    def snapshot(self) -> ResearchObservationSnapshot:
        """Return a deterministic view of one exact captured ledger prefix."""

        return _fresh_model_from_template(
            self._projection_for(self._index.entries()).snapshot,
            ResearchObservationSnapshot,
        )

    def terminal_dossier(self) -> ResearchTerminalDossier | None:
        """Return the final research-only dossier, or ``None`` while incomplete."""

        return self.snapshot().terminal_dossier

    def preview_payload(
        self,
        payload_digest: str,
        *,
        max_bytes: int = MAX_RESEARCH_PAYLOAD_PREVIEW_BYTES,
    ) -> ResearchPayloadPreview:
        """Return a bounded preview of a payload named by this campaign.

        The lookup is deliberately not a general CAS oracle.  Only artifact
        payloads, opaque observations, and outputs of committed attempts in
        the selected campaign are eligible.  Quarantine is consulted only for
        a referenced committed output that is absent from ordinary storage.
        """

        requested = validate_digest(payload_digest)
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or not 1 <= max_bytes <= MAX_RESEARCH_PAYLOAD_PREVIEW_BYTES
        ):
            raise ValueError(
                "max_bytes must be an integer between 1 and "
                f"{MAX_RESEARCH_PAYLOAD_PREVIEW_BYTES}"
            )

        projection = self._projection_for(self._index.entries())
        snapshot = projection.snapshot
        roles: set[str] = set()
        media_types: set[str] = set()

        for artifact in snapshot.artifacts:
            if artifact.payload_digest == requested:
                roles.add("artifact_payload")
                media_types.add(artifact.media_type)
        if requested in snapshot.observation_payload_digests:
            roles.add("observation_payload")

        committed_submission_digests: set[str] = set()
        for attempt in snapshot.attempts:
            if not attempt.journal_committed or requested not in attempt.output_blob_digests:
                continue
            roles.add("committed_attempt_output")
            if attempt.submission_digest is not None:
                committed_submission_digests.add(attempt.submission_digest)
        for submission_digest in committed_submission_digests:
            submission = projection.submissions[submission_digest]
            for output in submission.outputs:
                if output.payload_digest == requested:
                    media_types.add(output.media_type)

        if not roles:
            raise KeyError(requested)

        storage_namespace = "ordinary"
        try:
            payload = self.journal.store.get(requested)
        except BlobNotFound:
            if "committed_attempt_output" not in roles:
                raise
            payload = self.journal.store.get_quarantined(requested)
            storage_namespace = "quarantine"

        preview_bytes = payload[:max_bytes]
        try:
            content = preview_bytes.decode("utf-8")
            encoding = "utf-8"
        except UnicodeDecodeError:
            content = base64.b64encode(preview_bytes).decode("ascii")
            encoding = "base64"
        return ResearchPayloadPreview(
            campaign_digest=self.campaign_digest,
            payload_digest=requested,
            roles=tuple(sorted(roles)),
            media_types=tuple(sorted(media_types)),
            storage_namespace=storage_namespace,
            byte_length=len(payload),
            preview_byte_length=len(preview_bytes),
            truncated=len(preview_bytes) < len(payload),
            encoding=encoding,
            content=content,
        )

    def cursor_for(self, record_id: str) -> int:
        """Return a stable cursor only when the record belongs to this campaign."""

        requested = validate_digest(record_id)
        projection = self._projection_for(self._index.entries())
        if requested not in projection.relevant_record_ids:
            raise KeyError(requested)
        return self._index.cursor_for(requested)

    def events(
        self,
        *,
        after_cursor: int = 0,
        limit: int | None = None,
    ) -> tuple[ResearchObservationEvent, ...]:
        """Convenience event tuple; use :meth:`event_page` for polling."""

        return self.event_page(after_cursor=after_cursor, limit=limit).events

    def event_page(
        self,
        *,
        after_cursor: int = 0,
        limit: int | None = None,
    ) -> ResearchEventPage:
        """Return events and an unambiguous cursor for the captured prefix.

        When the page is exhausted, ``next_cursor`` advances to ``tail_cursor``
        even if intervening ledger rows belong to another campaign.  When a
        limit truncates relevant events, it advances only to the last returned
        event and ``has_more`` remains true.
        """

        if isinstance(after_cursor, bool) or not isinstance(after_cursor, int):
            raise TypeError("after_cursor must be an integer")
        if after_cursor < 0:
            raise ValueError("after_cursor must be nonnegative")
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0
        ):
            raise ValueError("limit must be a positive integer when supplied")
        entries = self._index.entries()
        tail = 0 if not entries else entries[-1].cursor
        if after_cursor > tail:
            raise ValueError(f"after_cursor {after_cursor} is beyond observation tail {tail}")
        if after_cursor == tail:
            # Project a new prefix once even when the requested page is empty.
            # Later empty-tail polls reuse the immutable semantic projection
            # while still revalidating every referenced CAS payload.
            self._projection_for(entries)
            return ResearchEventPage(
                campaign_digest=self.campaign_digest,
                after_cursor=after_cursor,
                next_cursor=tail,
                tail_cursor=tail,
                has_more=False,
                events=(),
            )
        projection = self._projection_for(entries)
        events = self._events_for(projection)
        first = bisect_right(events, after_cursor, key=lambda event: event.cursor)
        end = len(events) if limit is None else first + limit
        has_more = end < len(events)
        selected = events[first:end]
        next_cursor = selected[-1].cursor if has_more else tail
        return ResearchEventPage(
            campaign_digest=self.campaign_digest,
            after_cursor=after_cursor,
            next_cursor=next_cursor,
            tail_cursor=tail,
            has_more=has_more,
            events=tuple(
                _fresh_model_from_template(
                    event,
                    ResearchObservationEvent,
                )
                for event in selected
            ),
        )

    def _projection_for(
        self,
        entries: tuple[ObservationAppendEntry, ...],
    ) -> _Projection:
        """Return the immutable projection for one already-validated prefix."""

        with self._cache_lock:
            cached = self._cached_projection
            if cached is not None and cached.entries == entries:
                self._revalidate_cached_payloads(cached)
                return cached
            projected = self._project(entries)
            self._cached_projection = projected
            self._cached_events = None
            return projected

    def _revalidate_cached_payloads(self, projection: _Projection) -> None:
        """Recheck every CAS fact omitted by immutable projection reuse."""

        for digest_value in projection.ordinary_blob_digests:
            _ordinary_blob(self.journal, digest_value)
        for digest_value, expected in projection.quarantined_blob_payloads.items():
            try:
                payload = self.journal.store.get_quarantined(digest_value)
            except (KeyError, OSError, ValueError) as exc:
                raise ResearchObservationIntegrityError(
                    f"missing quarantined research blob {digest_value}"
                ) from exc
            if payload != expected:
                raise ResearchObservationIntegrityError(
                    "quarantined research bytes differ from the submission"
                )

    def _events_for(
        self,
        projection: _Projection,
    ) -> tuple[ResearchObservationEvent, ...]:
        """Return private event templates for one cached projection."""

        with self._cache_lock:
            cached = self._cached_events
            if cached is not None and cached[0] is projection:
                return cached[1]
            events = self._events(projection)
            self._cached_events = (projection, events)
            return events

    @staticmethod
    def _campaign_specs(
        entries: tuple[ObservationAppendEntry, ...],
    ) -> dict[str, ResearchCampaignSpec]:
        campaigns: dict[str, ResearchCampaignSpec] = {}
        for entry in entries:
            if entry.record.kind != CAMPAIGN_SPEC_RECORD_KIND:
                continue
            spec = _parse_model(entry.record, CAMPAIGN_SPEC_RECORD_KIND, ResearchCampaignSpec)
            campaigns[spec.campaign_digest] = spec
        return campaigns

    def _project(self, entries: tuple[ObservationAppendEntry, ...]) -> _Projection:
        records = {entry.record.content_id: entry.record for entry in entries}
        spec_record = records.get(self.campaign_digest)
        if spec_record is None:
            raise ResearchObservationIntegrityError("captured prefix lost the campaign spec")
        spec = _parse_model(spec_record, CAMPAIGN_SPEC_RECORD_KIND, ResearchCampaignSpec)
        initial_record = records.get(spec.initial_state_digest)
        if initial_record is None:
            raise ResearchObservationIntegrityError("captured campaign lacks its initial graph")
        initial = _parse_model(initial_record, INITIAL_GRAPH_RECORD_KIND, ResearchInitialGraph)

        decisions = tuple(
            value
            for value in (
                _parse_model(entry.record, STEP_DECISION_RECORD_KIND, ResearchStepDecision)
                for entry in entries
                if entry.record.kind == STEP_DECISION_RECORD_KIND
            )
            if value.campaign_digest == self.campaign_digest
        )
        step_terminals = tuple(
            value
            for value in (
                _parse_model(entry.record, STEP_TERMINAL_RECORD_KIND, ResearchStepTerminal)
                for entry in entries
                if entry.record.kind == STEP_TERMINAL_RECORD_KIND
            )
            if value.campaign_digest == self.campaign_digest
        )
        campaign_terminals = tuple(
            value
            for value in (
                _parse_model(
                    entry.record,
                    CAMPAIGN_TERMINAL_RECORD_KIND,
                    ResearchCampaignTerminal,
                )
                for entry in entries
                if entry.record.kind == CAMPAIGN_TERMINAL_RECORD_KIND
            )
            if value.campaign_digest == self.campaign_digest
        )
        try:
            journal_state = reduce_research_journal(
                spec,
                initial,
                decisions,
                step_terminals,
                campaign_terminals,
            )
        except (TypeError, ValueError, ResearchJournalIntegrityError) as exc:
            raise ResearchObservationIntegrityError(
                "captured research journal does not form one chain"
            ) from exc

        action_ids = {
            action_digest
            for decision in journal_state.decisions
            for action_digest in decision.candidate_action_digests
        }
        actions: dict[str, ProposedResearchAction] = {}
        envelopes: dict[str, ResearchNodeEnvelope] = {}
        for action_id in sorted(action_ids):
            record = _required_record(records, action_id, ACTION_RECORD_KIND)
            binding = _parse_model(record, ACTION_RECORD_KIND, ResearchActionBinding)
            envelope_record = _required_record(
                records,
                binding.node_envelope_digest,
                ENVELOPE_RECORD_KIND,
            )
            envelope = _parse_envelope(envelope_record)
            try:
                action = ProposedResearchAction(binding, envelope)
            except (TypeError, ValueError) as exc:
                raise ResearchObservationIntegrityError(
                    "captured research action is not cross-bound"
                ) from exc
            actions[action_id] = action
            envelopes[envelope.payload_digest] = envelope

        selected_action_ids = {
            decision.selected_action_digest for decision in journal_state.decisions
        }
        selected_envelope_ids = {
            actions[action_id].envelope.payload_digest for action_id in selected_action_ids
        }
        submissions = {
            entry.record.content_id: value
            for entry in entries
            if entry.record.kind == SUBMISSION_RECORD_KIND
            for value in (_parse_submission(entry.record),)
            if value.node_envelope_digest in selected_envelope_ids
        }
        telemetries = {
            entry.record.content_id: value
            for entry in entries
            if entry.record.kind == TELEMETRY_RECORD_KIND
            for value in (_parse_telemetry(entry.record),)
            if value.node_envelope_digest in selected_envelope_ids
        }
        checks = {
            entry.record.content_id: value
            for entry in entries
            if entry.record.kind == CHECK_RECORD_KIND
            for value in (
                _parse_model(entry.record, CHECK_RECORD_KIND, ResearchCheckResult),
            )
            if value.action_digest in selected_action_ids
        }
        deltas = {
            entry.record.content_id: value
            for entry in entries
            if entry.record.kind == DELTA_RECORD_KIND
            for value in (
                _parse_model(entry.record, DELTA_RECORD_KIND, ResearchGraphDelta),
            )
            if value.action_digest in selected_action_ids
        }

        # Validate the exact prefix using the journal's existing component and
        # CAS invariants.  These helpers do not discover state; every named
        # immutable component is first required to be present in this prefix.
        state = journal_state.initial_state
        _require_state_payloads(self.journal, state)
        prior_output = 0
        prior_wall = 0
        committed_component_ids: set[str] = set()
        for index, decision in enumerate(journal_state.decisions):
            for action_id in decision.candidate_action_digests:
                action = actions[action_id]
                if action.envelope.frontier_digest != decision.frontier_digest:
                    raise ResearchObservationIntegrityError(
                        "captured candidate action belongs to another frontier"
                    )
            try:
                self.journal._require_decision_components(  # noqa: SLF001
                    spec,
                    decision,
                    prior_output_bytes=prior_output,
                    prior_wall_time_ms=prior_wall,
                )
            except (TypeError, ValueError, ResearchJournalIntegrityError) as exc:
                raise ResearchObservationIntegrityError(
                    "captured research decision components are invalid"
                ) from exc
            selected = actions[decision.selected_action_digest]
            resolved_inputs = {
                digest_value: _ordinary_blob(self.journal, digest_value)
                for digest_value in {
                    selected.envelope.target_digest,
                    *selected.envelope.context_digests,
                }
            }
            try:
                selected.require_for_state(
                    state,
                    adapter_id=spec.adapter_id,
                    resolved_inputs=resolved_inputs,
                )
            except (TypeError, ValueError) as exc:
                raise ResearchObservationIntegrityError(
                    "captured selected action is invalid for its replayed state"
                ) from exc
            if index >= len(journal_state.step_terminals):
                continue
            terminal = journal_state.step_terminals[index]
            component_ids = {
                terminal.telemetry_digest,
                terminal.delta_digest,
                *((terminal.submission_digest,) if terminal.submission_digest else ()),
                *((terminal.check_result_digest,) if terminal.check_result_digest else ()),
            }
            for component_id in component_ids:
                if component_id not in records:
                    raise ResearchObservationIntegrityError(
                        "captured terminal references a component outside its prefix"
                    )
            try:
                self.journal._require_terminal_components(decision, terminal)  # noqa: SLF001
                attempt = self.journal.load_checked_attempt(
                    action_digest=decision.selected_action_digest,
                    submission_digest=terminal.submission_digest,
                    telemetry_digest=terminal.telemetry_digest,
                    check_result_digest=terminal.check_result_digest,
                )
                delta = self.journal.load_delta(terminal.delta_digest)
                _require_replay_payloads(self.journal, state, terminal, attempt, delta)
                state = _project_delta(state, attempt, delta, terminal)
            except (TypeError, ValueError, ResearchJournalIntegrityError) as exc:
                raise ResearchObservationIntegrityError(
                    "captured committed research attempt is invalid"
                ) from exc
            committed_component_ids.update(component_ids)
            prior_output += terminal.charged_output_bytes
            prior_wall += terminal.charged_wall_time_ms
        if (
            state.frontier_digest != journal_state.frontier_digest
            or state.completed_steps != journal_state.completed_steps
            or state.failed_steps != journal_state.failed_steps
        ):
            raise ResearchObservationIntegrityError(
                "captured semantic state differs from the folded journal"
            )

        record_ordinals: dict[str, set[int]] = {}
        record_actions: dict[str, set[str]] = {}
        for decision in journal_state.decisions:
            record_ordinals.setdefault(decision.decision_digest, set()).add(decision.ordinal)
            for action_id in decision.candidate_action_digests:
                action = actions[action_id]
                for record_id in (action_id, action.envelope.payload_digest):
                    record_ordinals.setdefault(record_id, set()).add(decision.ordinal)
                    record_actions.setdefault(record_id, set()).add(action_id)
        selected_by_envelope = {
            actions[decision.selected_action_digest].envelope.payload_digest: decision
            for decision in journal_state.decisions
        }
        selected_by_action = {
            decision.selected_action_digest: decision for decision in journal_state.decisions
        }
        for record_id, submission in submissions.items():
            decision = selected_by_envelope[submission.node_envelope_digest]
            record_ordinals.setdefault(record_id, set()).add(decision.ordinal)
            record_actions.setdefault(record_id, set()).add(decision.selected_action_digest)
        for record_id, telemetry in telemetries.items():
            decision = selected_by_envelope[telemetry.node_envelope_digest]
            record_ordinals.setdefault(record_id, set()).add(decision.ordinal)
            record_actions.setdefault(record_id, set()).add(decision.selected_action_digest)
        for components in (checks, deltas):
            for record_id, component in components.items():
                decision = selected_by_action[component.action_digest]
                record_ordinals.setdefault(record_id, set()).add(decision.ordinal)
                record_actions.setdefault(record_id, set()).add(component.action_digest)
        for terminal in journal_state.step_terminals:
            record_ordinals.setdefault(terminal.terminal_digest, set()).add(terminal.ordinal)
            record_actions.setdefault(terminal.terminal_digest, set()).add(
                terminal.action_digest
            )

        relevant = {
            spec.campaign_digest,
            initial.initial_state_digest,
            *(decision.decision_digest for decision in journal_state.decisions),
            *(terminal.terminal_digest for terminal in journal_state.step_terminals),
            *action_ids,
            *envelopes,
            *submissions,
            *telemetries,
            *checks,
            *deltas,
            *(
                ()
                if journal_state.campaign_terminal is None
                else (journal_state.campaign_terminal.campaign_terminal_digest,)
            ),
        }
        snapshot = self._snapshot(
            entries=entries,
            records=records,
            journal_state=journal_state,
            state=state,
            actions=actions,
            submissions=submissions,
            telemetries=telemetries,
            checks=checks,
            deltas=deltas,
            relevant=frozenset(relevant),
            committed_component_ids=frozenset(committed_component_ids),
        )
        ordinary_blob_digests = tuple(
            sorted(
                {
                    *(artifact.payload_digest for artifact in state.artifacts),
                    *state.opaque_observation_digests,
                    *(
                        digest_value
                        for decision in journal_state.decisions
                        for digest_value in decision.input_blob_digests
                    ),
                    *(
                        digest_value
                        for terminal in journal_state.step_terminals
                        for digest_value in terminal.ordinary_blob_digests
                    ),
                }
            )
        )
        quarantined_blob_payloads: dict[str, bytes] = {}
        for terminal in journal_state.step_terminals:
            if terminal.submission_digest is None:
                continue
            submission = submissions[terminal.submission_digest]
            for output in submission.outputs:
                prior = quarantined_blob_payloads.get(output.payload_digest)
                if prior is not None and prior != output.payload:
                    raise ResearchObservationIntegrityError(
                        "captured submissions conflict at one output digest"
                    )
                quarantined_blob_payloads[output.payload_digest] = output.payload
        return _Projection(
            entries=entries,
            records=MappingProxyType(records),
            journal_state=journal_state,
            state=state,
            actions=MappingProxyType(actions),
            envelopes=MappingProxyType(envelopes),
            submissions=MappingProxyType(submissions),
            telemetries=MappingProxyType(telemetries),
            checks=MappingProxyType(checks),
            deltas=MappingProxyType(deltas),
            relevant_record_ids=frozenset(relevant),
            record_ordinals=MappingProxyType(
                {
                    key: tuple(sorted(value))
                    for key, value in record_ordinals.items()
                }
            ),
            record_action_digests=MappingProxyType(
                {
                    key: tuple(sorted(value))
                    for key, value in record_actions.items()
                }
            ),
            committed_component_ids=frozenset(committed_component_ids),
            ordinary_blob_digests=ordinary_blob_digests,
            quarantined_blob_payloads=MappingProxyType(
                quarantined_blob_payloads
            ),
            snapshot=snapshot,
        )

    def _snapshot(
        self,
        *,
        entries: tuple[ObservationAppendEntry, ...],
        records: dict[str, CanonicalRecord],
        journal_state: ResearchJournalState,
        state: ResearchStateView,
        actions: dict[str, ProposedResearchAction],
        submissions: dict[str, ResearchSubmission],
        telemetries: dict[str, ResearchNodeTelemetry],
        checks: dict[str, ResearchCheckResult],
        deltas: dict[str, ResearchGraphDelta],
        relevant: frozenset[str],
        committed_component_ids: frozenset[str],
    ) -> ResearchObservationSnapshot:
        action_views: list[ResearchActionObservation] = []
        for decision in journal_state.decisions:
            for rank, action_id in enumerate(decision.candidate_action_digests):
                action = actions[action_id]
                envelope = action.envelope
                budget = envelope.budget
                action_views.append(
                    ResearchActionObservation(
                        decision_ordinal=decision.ordinal,
                        candidate_rank=rank,
                        selected=action_id == decision.selected_action_digest,
                        action_digest=action_id,
                        node_envelope_digest=envelope.payload_digest,
                        node_id=envelope.node_id,
                        frontier_digest=envelope.frontier_digest,
                        target_digest=envelope.target_digest,
                        context_digests=envelope.context_digests,
                        adapter_id=action.binding.adapter_id,
                        action_kind=action.binding.action_kind,
                        strategy_id=action.binding.strategy_id,
                        worker_identity_digest=action.binding.worker_identity_digest,
                        checker_capability=action.binding.checker_capability,
                        checker_identity_digest=action.binding.checker_identity_digest,
                        max_output_bytes=budget.max_total_output_bytes,
                        max_wall_time_ms=budget.max_wall_time_ms,
                        max_peak_memory_bytes=budget.max_peak_memory_bytes,
                        max_tool_calls=budget.max_tool_calls,
                        max_network_requests=budget.max_network_requests,
                        allowed_tool_ids=envelope.tool_policy.allowed_tool_ids,
                        network_mode=envelope.network_policy.mode,
                        allowed_hosts=envelope.network_policy.allowed_hosts,
                    )
                )

        selected_by_envelope = {
            actions[decision.selected_action_digest].envelope.payload_digest: decision
            for decision in journal_state.decisions
        }
        selected_by_action = {
            decision.selected_action_digest: decision for decision in journal_state.decisions
        }
        relevant_components_by_ordinal: dict[int, set[str]] = {
            decision.ordinal: set() for decision in journal_state.decisions
        }
        for record_id, value in submissions.items():
            relevant_components_by_ordinal[
                selected_by_envelope[value.node_envelope_digest].ordinal
            ].add(record_id)
        for record_id, value in telemetries.items():
            relevant_components_by_ordinal[
                selected_by_envelope[value.node_envelope_digest].ordinal
            ].add(record_id)
        for collection in (checks, deltas):
            for record_id, value in collection.items():
                relevant_components_by_ordinal[
                    selected_by_action[value.action_digest].ordinal
                ].add(record_id)

        attempts: list[ResearchAttemptObservation] = []
        for decision in journal_state.decisions:
            if decision.ordinal >= len(journal_state.step_terminals):
                component_ids = tuple(
                    sorted(relevant_components_by_ordinal[decision.ordinal])
                )
                attempts.append(
                    ResearchAttemptObservation(
                        ordinal=decision.ordinal,
                        decision_digest=decision.decision_digest,
                        action_digest=decision.selected_action_digest,
                        status=(
                            "executing_uncommitted"
                            if component_ids
                            else "selected_not_started"
                        ),
                        journal_committed=False,
                        component_record_ids=component_ids,
                        incomplete_reason="selected_action_has_no_step_terminal",
                    )
                )
                continue
            terminal = journal_state.step_terminals[decision.ordinal]
            submission = (
                None
                if terminal.submission_digest is None
                else submissions[terminal.submission_digest]
            )
            telemetry = telemetries[terminal.telemetry_digest]
            diagnostic = telemetry.diagnostic or None
            components = tuple(
                sorted(
                    {
                        terminal.telemetry_digest,
                        terminal.delta_digest,
                        *((terminal.submission_digest,) if terminal.submission_digest else ()),
                        *((terminal.check_result_digest,) if terminal.check_result_digest else ()),
                    }
                )
            )
            attempts.append(
                ResearchAttemptObservation(
                    ordinal=decision.ordinal,
                    decision_digest=decision.decision_digest,
                    action_digest=decision.selected_action_digest,
                    status=terminal.outcome.value,
                    journal_committed=True,
                    component_record_ids=components,
                    submission_digest=terminal.submission_digest,
                    output_blob_digests=(
                        ()
                        if submission is None
                        else tuple(
                            sorted(
                                {
                                    item.payload_digest
                                    for item in submission.outputs
                                }
                            )
                        )
                    ),
                    telemetry_digest=terminal.telemetry_digest,
                    telemetry_outcome=telemetry.outcome,
                    diagnostic=diagnostic,
                    failure_facts=(
                        None
                        if diagnostic is None
                        else project_research_failure_facts(diagnostic)
                    ),
                    measurement_state=telemetry.measurement_state,
                    measured_wall_time_ms=telemetry.wall_time_ms,
                    peak_memory_bytes=telemetry.peak_memory_bytes,
                    tool_calls=telemetry.tool_calls,
                    network_requests=telemetry.network_requests,
                    check_result_digest=terminal.check_result_digest,
                    delta_digest=terminal.delta_digest,
                    step_terminal_digest=terminal.terminal_digest,
                    resulting_frontier_digest=terminal.resulting_frontier_digest,
                    charged_output_bytes=terminal.charged_output_bytes,
                    charged_wall_time_ms=terminal.charged_wall_time_ms,
                )
            )

        check_views = tuple(
            ResearchCheckObservation(
                ordinal=selected_by_action[value.action_digest].ordinal,
                check_digest=value.check_digest,
                action_digest=value.action_digest,
                submission_digest=value.submission_digest,
                verdict=value.verdict.value,
                reason_codes=value.reason_codes,
                checked_output_digests=value.checked_output_digests,
                journal_committed=record_id in committed_component_ids,
            )
            for record_id, value in sorted(checks.items())
        )
        delta_views = tuple(
            ResearchDeltaObservation(
                ordinal=selected_by_action[value.action_digest].ordinal,
                delta_digest=value.delta_digest,
                action_digest=value.action_digest,
                check_result_digest=value.check_result_digest,
                artifact_digests=tuple(item.artifact_digest for item in value.artifacts),
                claim_digests=tuple(item.claim_digest for item in value.claims),
                edge_digests=tuple(item.edge_digest for item in value.edges),
                assessment_digests=tuple(
                    item.assessment_digest for item in value.assessments
                ),
                observation_payload_digests=value.opaque_observation_digests,
                journal_committed=record_id in committed_component_ids,
            )
            for record_id, value in sorted(deltas.items())
        )
        resources = _resource_totals(journal_state)
        dossier = (
            None
            if journal_state.campaign_terminal is None
            else _terminal_dossier(journal_state, state, checks)
        )
        uncommitted = tuple(
            _record_ref(records[record_id])
            for record_id in sorted(
                ({*submissions, *telemetries, *checks, *deltas}
                 - set(committed_component_ids))
            )
        )
        terminal = journal_state.campaign_terminal
        open_decision = journal_state.open_decision
        return ResearchObservationSnapshot(
            campaign_digest=journal_state.spec.campaign_digest,
            root_question_digest=journal_state.spec.root_question_digest,
            adapter_id=journal_state.spec.adapter_id,
            cursor=0 if not entries else entries[-1].cursor,
            lifecycle_status="terminal" if terminal is not None else "in_progress",
            incomplete_reason=(
                None
                if terminal is not None
                else "open_decision" if open_decision is not None else "campaign_not_sealed"
            ),
            open_decision_digest=(
                None if open_decision is None else open_decision.decision_digest
            ),
            frontier_digest=state.frontier_digest,
            records=tuple(_record_ref(records[key]) for key in sorted(relevant)),
            actions=tuple(action_views),
            attempts=tuple(attempts),
            checks=check_views,
            deltas=delta_views,
            artifacts=state.artifacts,
            claims=state.claims,
            edges=state.edges,
            assessments=state.assessments,
            observation_payload_digests=state.opaque_observation_digests,
            uncommitted_components=uncommitted,
            resources=resources,
            terminal_dossier=dossier,
        )

    def _events(self, projection: _Projection) -> tuple[ResearchObservationEvent, ...]:
        state = projection.journal_state
        decisions = {item.decision_digest: item for item in state.decisions}
        terminals = {item.terminal_digest: item for item in state.step_terminals}
        accumulated: dict[int, tuple[int, int]] = {}
        output_total = 0
        wall_total = 0
        for terminal in state.step_terminals:
            output_total += terminal.charged_output_bytes
            wall_total += terminal.charged_wall_time_ms
            accumulated[terminal.ordinal] = (output_total, wall_total)

        event_by_kind = {
            INITIAL_GRAPH_RECORD_KIND: "campaign_seeded",
            CAMPAIGN_SPEC_RECORD_KIND: "campaign_started",
            ENVELOPE_RECORD_KIND: "action_envelope_recorded",
            ACTION_RECORD_KIND: "action_recorded",
            STEP_DECISION_RECORD_KIND: "step_selected",
            SUBMISSION_RECORD_KIND: "attempt_submission_recorded",
            TELEMETRY_RECORD_KIND: "attempt_telemetry_recorded",
            CHECK_RECORD_KIND: "attempt_check_recorded",
            DELTA_RECORD_KIND: "step_delta_recorded",
            STEP_TERMINAL_RECORD_KIND: "step_committed",
            CAMPAIGN_TERMINAL_RECORD_KIND: "campaign_terminal",
        }
        result: list[ResearchObservationEvent] = []
        for entry in projection.entries:
            record = entry.record
            if record.content_id not in projection.relevant_record_ids:
                continue
            event_type = event_by_kind.get(record.kind)
            if event_type is None:
                continue
            decision = decisions.get(record.content_id)
            terminal = terminals.get(record.content_id)
            ordinals = projection.record_ordinals.get(record.content_id, ())
            actions = projection.record_action_digests.get(record.content_id, ())
            frontier = None
            resulting_frontier = None
            status = None
            candidate_actions: tuple[str, ...] = ()
            total_output = None
            total_wall = None
            if decision is not None:
                frontier = decision.frontier_digest
                status = "selected"
                candidate_actions = decision.candidate_action_digests
                actions = (decision.selected_action_digest,)
            elif terminal is not None:
                linked_decision = state.decisions[terminal.ordinal]
                frontier = linked_decision.frontier_digest
                resulting_frontier = terminal.resulting_frontier_digest
                status = terminal.outcome.value
                total_output, total_wall = accumulated[terminal.ordinal]
            elif record.kind == CHECK_RECORD_KIND:
                status = projection.checks[record.content_id].verdict.value
            elif record.kind == TELEMETRY_RECORD_KIND:
                status = projection.telemetries[record.content_id].outcome
            elif record.kind in {ACTION_RECORD_KIND, ENVELOPE_RECORD_KIND} and ordinals:
                frontier = state.decisions[ordinals[0]].frontier_digest
                status = "candidate"
            elif record.kind == CAMPAIGN_TERMINAL_RECORD_KIND:
                assert state.campaign_terminal is not None
                status = state.campaign_terminal.stop_reason.value
                resulting_frontier = state.frontier_digest
                total_output = state.total_output_bytes
                total_wall = state.total_wall_time_ms
            elif record.kind in {SUBMISSION_RECORD_KIND, DELTA_RECORD_KIND} and ordinals:
                frontier = state.decisions[ordinals[0]].frontier_digest
            result.append(
                ResearchObservationEvent(
                    campaign_digest=self.campaign_digest,
                    cursor=entry.cursor,
                    event_type=event_type,
                    record=_record_ref(record),
                    ordinals=ordinals,
                    action_digests=actions,
                    candidate_action_digests=candidate_actions,
                    frontier_digest=frontier,
                    resulting_frontier_digest=resulting_frontier,
                    status=status,
                    total_output_bytes=total_output,
                    total_wall_time_ms=total_wall,
                )
            )
        return tuple(result)


def _parse_model(record: CanonicalRecord, kind: str, model_type: type[ModelT]) -> ModelT:
    if record.kind != kind:
        raise ResearchObservationIntegrityError(
            f"record {record.content_id} has kind {record.kind!r}, expected {kind!r}"
        )
    try:
        decoded = json.loads(record.canonical_bytes.decode("utf-8"))
        if not isinstance(decoded, dict) or canonical_json_bytes(decoded) != record.canonical_bytes:
            raise ValueError("record bytes are not canonical JSON")
        model = model_type.from_dict(decoded)
        identity_field = model_type.IDENTITY_FIELD
        if identity_field is None or getattr(model, identity_field) != record.content_id:
            raise ValueError("record identity differs from its payload")
    except (TypeError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise ResearchObservationIntegrityError(f"invalid captured {kind}") from exc
    return model


def _parse_envelope(record: CanonicalRecord) -> ResearchNodeEnvelope:
    if record.kind != ENVELOPE_RECORD_KIND:
        raise ResearchObservationIntegrityError("research envelope record kind changed")
    try:
        value = ResearchNodeEnvelope.from_bytes(record.canonical_bytes)
        if value.payload_digest != record.content_id:
            raise ValueError("envelope identity differs")
        return value
    except (TypeError, ValueError) as exc:
        raise ResearchObservationIntegrityError("invalid captured research envelope") from exc


def _parse_submission(record: CanonicalRecord) -> ResearchSubmission:
    if record.kind != SUBMISSION_RECORD_KIND:
        raise ResearchObservationIntegrityError("research submission record kind changed")
    try:
        value = ResearchSubmission.from_bytes(record.canonical_bytes)
        if value.payload_digest != record.content_id:
            raise ValueError("submission identity differs")
        return value
    except (TypeError, ValueError) as exc:
        raise ResearchObservationIntegrityError("invalid captured research submission") from exc


def _parse_telemetry(record: CanonicalRecord) -> ResearchNodeTelemetry:
    if record.kind != TELEMETRY_RECORD_KIND:
        raise ResearchObservationIntegrityError("research telemetry record kind changed")
    try:
        value = ResearchNodeTelemetry.from_bytes(record.canonical_bytes)
        if value.payload_digest != record.content_id:
            raise ValueError("telemetry identity differs")
        return value
    except (TypeError, ValueError) as exc:
        raise ResearchObservationIntegrityError("invalid captured research telemetry") from exc


def _required_record(
    records: dict[str, CanonicalRecord],
    record_id: str,
    kind: str,
) -> CanonicalRecord:
    record = records.get(record_id)
    if record is None:
        raise ResearchObservationIntegrityError(
            f"captured campaign lacks {kind} record {record_id}"
        )
    if record.kind != kind:
        raise ResearchObservationIntegrityError(
            f"record {record_id} has kind {record.kind!r}, expected {kind!r}"
        )
    return record


def _ordinary_blob(journal: ResearchJournal, digest_value: str) -> bytes:
    try:
        payload = journal.store.get(digest_value)
    except (KeyError, OSError, ValueError) as exc:
        raise ResearchObservationIntegrityError(
            f"missing ordinary research blob {digest_value}"
        ) from exc
    if sha256_digest(payload) != digest_value:
        raise ResearchObservationIntegrityError(
            f"ordinary research blob differs from {digest_value}"
        )
    return payload


def _require_state_payloads(journal: ResearchJournal, state: ResearchStateView) -> None:
    for digest_value in {
        *(artifact.payload_digest for artifact in state.artifacts),
        *state.opaque_observation_digests,
    }:
        _ordinary_blob(journal, digest_value)


def _require_replay_payloads(
    journal: ResearchJournal,
    state: ResearchStateView,
    terminal: ResearchStepTerminal,
    attempt: CheckedResearchAttempt,
    delta: ResearchGraphDelta,
) -> None:
    ordinary = {
        *(artifact.payload_digest for artifact in state.artifacts),
        *state.opaque_observation_digests,
        *terminal.ordinary_blob_digests,
    }
    referenced = {
        *(artifact.payload_digest for artifact in delta.artifacts),
        *delta.opaque_observation_digests,
    }
    if not referenced.issubset(ordinary):
        raise ResearchObservationIntegrityError(
            "captured delta references unavailable ordinary bytes"
        )
    if not set(terminal.derived_blob_digests).issubset(referenced):
        raise ResearchObservationIntegrityError(
            "captured terminal names unreferenced derived bytes"
        )
    for digest_value in ordinary:
        _ordinary_blob(journal, digest_value)
    if attempt.submission is not None:
        for output in attempt.submission.outputs:
            try:
                payload = journal.store.get_quarantined(output.payload_digest)
            except (KeyError, OSError, ValueError) as exc:
                raise ResearchObservationIntegrityError(
                    f"missing quarantined research blob {output.payload_digest}"
                ) from exc
            if payload != output.payload:
                raise ResearchObservationIntegrityError(
                    "quarantined research bytes differ from the submission"
                )


def _merge(
    existing: tuple[ModelT, ...],
    additions: tuple[ModelT, ...],
    identity_field: str,
) -> tuple[ModelT, ...]:
    values: dict[str, ModelT] = {}
    for item in (*existing, *additions):
        identity = getattr(item, identity_field)
        prior = values.get(identity)
        if prior is not None and prior != item:
            raise ResearchObservationIntegrityError(
                f"conflicting projected research record {identity}"
            )
        values[identity] = item
    return tuple(values[key] for key in sorted(values))


def _project_delta(
    state: ResearchStateView,
    attempt: CheckedResearchAttempt,
    delta: ResearchGraphDelta,
    terminal: ResearchStepTerminal,
) -> ResearchStateView:
    try:
        delta.require_for(state, attempt)
        return ResearchStateView(
            campaign_digest=state.campaign_digest,
            root_question_digest=state.root_question_digest,
            frontier_digest=terminal.resulting_frontier_digest,
            completed_steps=state.completed_steps + 1,
            failed_steps=state.failed_steps
            + (0 if terminal.outcome is ResearchStepOutcome.COMPLETED else 1),
            completed_actions=_merge(
                state.completed_actions,
                (attempt.action.binding,),
                "action_digest",
            ),
            artifacts=_merge(state.artifacts, delta.artifacts, "artifact_digest"),
            claims=_merge(state.claims, delta.claims, "claim_digest"),
            edges=_merge(state.edges, delta.edges, "edge_digest"),
            assessments=_merge(
                state.assessments,
                delta.assessments,
                "assessment_digest",
            ),
            opaque_observation_digests=tuple(
                sorted(
                    {
                        *state.opaque_observation_digests,
                        *delta.opaque_observation_digests,
                    }
                )
            ),
        )
    except (TypeError, ValueError) as exc:
        raise ResearchObservationIntegrityError(
            "research delta cannot be projected"
        ) from exc


def _resource_totals(state: ResearchJournalState) -> ResearchResourceTotals:
    limits = state.spec.limits
    return ResearchResourceTotals(
        completed_steps=state.completed_steps,
        failed_steps=state.failed_steps,
        total_output_bytes=state.total_output_bytes,
        total_wall_time_ms=state.total_wall_time_ms,
        max_steps=limits.max_steps,
        max_failures=limits.max_failures,
        max_total_output_bytes=limits.max_total_output_bytes,
        max_wall_time_ms=limits.max_wall_time_ms,
        remaining_steps=limits.max_steps - state.completed_steps,
        remaining_failures=max(0, limits.max_failures - state.failed_steps),
        remaining_output_bytes=limits.max_total_output_bytes - state.total_output_bytes,
        remaining_wall_time_ms=limits.max_wall_time_ms - state.total_wall_time_ms,
    )


def _terminal_dossier(
    journal_state: ResearchJournalState,
    state: ResearchStateView,
    checks: dict[str, ResearchCheckResult],
) -> ResearchTerminalDossier:
    terminal = journal_state.campaign_terminal
    assert terminal is not None
    outcomes = {item: 0 for item in ResearchStepOutcome}
    verdicts = {item: 0 for item in ResearchCheckVerdict}
    unchecked = 0
    for step in journal_state.step_terminals:
        outcomes[step.outcome] += 1
        if step.check_result_digest is None:
            unchecked += 1
        else:
            verdicts[checks[step.check_result_digest].verdict] += 1
    return ResearchTerminalDossier(
        campaign_digest=journal_state.spec.campaign_digest,
        campaign_terminal_digest=terminal.campaign_terminal_digest,
        root_question_digest=journal_state.spec.root_question_digest,
        final_frontier_digest=state.frontier_digest,
        stop_reason=terminal.stop_reason.value,
        completed_steps=journal_state.completed_steps,
        failed_steps=journal_state.failed_steps,
        completed_outcomes=outcomes[ResearchStepOutcome.COMPLETED],
        inconclusive_outcomes=outcomes[ResearchStepOutcome.INCONCLUSIVE],
        failed_outcomes=outcomes[ResearchStepOutcome.FAILED],
        valid_candidate_checks=verdicts[ResearchCheckVerdict.VALID_CANDIDATE],
        invalid_candidate_checks=verdicts[ResearchCheckVerdict.INVALID_CANDIDATE],
        inconclusive_checks=verdicts[ResearchCheckVerdict.INCONCLUSIVE],
        unchecked_attempts=unchecked,
        total_output_bytes=journal_state.total_output_bytes,
        total_wall_time_ms=journal_state.total_wall_time_ms,
        artifact_count=len(state.artifacts),
        claim_count=len(state.claims),
        edge_count=len(state.edges),
        assessment_count=len(state.assessments),
        observation_payload_count=len(state.opaque_observation_digests),
    ).with_digest()


def _record_ref(record: CanonicalRecord) -> ObservationRecordRef:
    return ObservationRecordRef(
        record_id=record.content_id,
        kind=record.kind,
        envelope_digest=record.envelope_digest,
        identity_field=record.identity_field,
    )


resolve_strict_model_annotations(
    ResearchResourceTotals,
    ResearchFailureObservation,
    ResearchActionObservation,
    ResearchAttemptObservation,
    ResearchCheckObservation,
    ResearchDeltaObservation,
    ResearchTerminalDossier,
    ResearchPayloadPreview,
    ResearchObservationSnapshot,
    ResearchObservationEvent,
    ResearchEventPage,
)


__all__ = [
    "MAX_RESEARCH_PAYLOAD_PREVIEW_BYTES",
    "RESEARCH_OBSERVATION_AUTHORITY",
    "RESEARCH_PAYLOAD_PREVIEW_TYPE",
    "ResearchActionObservation",
    "ResearchAttemptObservation",
    "ResearchCheckObservation",
    "ResearchDeltaObservation",
    "ResearchEventPage",
    "ResearchFailureObservation",
    "ResearchObservationError",
    "ResearchObservationEvent",
    "ResearchObservationIntegrityError",
    "ResearchObservationSnapshot",
    "ResearchObserver",
    "ResearchPayloadPreview",
    "ResearchResourceTotals",
    "ResearchTerminalDossier",
    "project_research_failure_facts",
]
