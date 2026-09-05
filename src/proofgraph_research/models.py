"""Small, authority-inert records shared by experimental research campaigns.

The existing ProofGraph APIs remain the source of truth for worker envelopes,
opaque submissions, telemetry, graph objects, canonical JSON, and record
identity.  This module adds only the cross-bindings that those deliberately
narrow APIs do not provide.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from typing import ClassVar, Mapping

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    sha256_digest,
    validate_digest,
)
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.models import Artifact, Claim, EvidenceEdge, StrictModel
from proofgraph.research import (
    MAX_OUTPUT_BLOBS,
    MAX_TOTAL_OUTPUT_BYTES,
    NO_AUTHORITY,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchSubmission,
)

from ._schema_cache import resolve_strict_model_annotations


RESEARCH_ACTION_PROFILE = "proofgraph.research.action-binding/1"
RESEARCH_CHECK_PROFILE = "proofgraph.research.check-result/1"
RESEARCH_ASSESSMENT_PROFILE = "proofgraph.research.assessment/1"
RESEARCH_GRAPH_DELTA_PROFILE = "proofgraph.research.graph-delta/1"

MAX_CAMPAIGN_STEPS = 100_000
MAX_CAMPAIGN_FAILURES = 100_000
MAX_CAMPAIGN_WALL_TIME_MS = 365 * 24 * 60 * 60 * 1000
MAX_CAMPAIGN_OUTPUT_BYTES = 1 << 40
MAX_REASON_CODES = 256
MAX_DIAGNOSTIC_BYTES = 64 * 1024

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")

_RESEARCH_EDGE_KINDS = frozenset(
    {
        EvidenceEdgeKind.ALTERNATIVE_ROUTE.value,
        EvidenceEdgeKind.COVERS.value,
        EvidenceEdgeKind.DECOMPOSES_INTO.value,
        EvidenceEdgeKind.DEPENDS_ON.value,
        EvidenceEdgeKind.DERIVED_FROM.value,
        EvidenceEdgeKind.EQUIVALENT_TO.value,
        EvidenceEdgeKind.FORKS.value,
        EvidenceEdgeKind.GENERALIZES.value,
        EvidenceEdgeKind.TESTS.value,
    }
)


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
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a lowercase research token")
    return value


def _constant_authority(
    *,
    profile: object,
    expected_profile: str,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if profile != expected_profile or authority_effect != NO_AUTHORITY:
        _fail("research record authority/profile constants changed")
    if type(closure_created) is not bool or closure_created:
        _fail("research records cannot create closure")
    if type(authoritative_status_created) is not bool or authoritative_status_created:
        _fail("research records cannot create authoritative claim status")


def _sorted_unique_digests(values: tuple[str, ...], label: str) -> None:
    for index, value in enumerate(values):
        _digest(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _sorted_unique_tokens(values: tuple[str, ...], label: str) -> None:
    if len(values) > MAX_REASON_CODES:
        _fail(f"{label} exceeds its count cap")
    for index, value in enumerate(values):
        _token(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _sorted_unique_records(
    records: tuple[StrictModel, ...],
    *,
    identity_field: str,
    label: str,
) -> None:
    identities: list[str] = []
    for index, record in enumerate(records):
        record.__post_init__()
        record.require_valid_digest()
        identity = getattr(record, identity_field)
        _digest(identity, f"{label}[{index}].{identity_field}")
        identities.append(identity)
    if identities != sorted(set(identities)):
        _fail(f"{label} must be identity-sorted and duplicate-free")


def _merge_records(
    existing: tuple[StrictModel, ...],
    additions: tuple[StrictModel, ...],
    *,
    identity_field: str,
    label: str,
) -> tuple[StrictModel, ...]:
    merged: dict[str, StrictModel] = {}
    for record in (*existing, *additions):
        identity = getattr(record, identity_field)
        previous = merged.get(identity)
        if previous is not None and previous != record:
            _fail(f"{label} contains conflicting identity {identity}")
        merged[identity] = record
    return tuple(merged[key] for key in sorted(merged))


def _validate_graph_material(
    artifacts: tuple[Artifact, ...],
    claims: tuple[Claim, ...],
    edges: tuple[EvidenceEdge, ...],
) -> None:
    artifact_map = {item.artifact_digest: item for item in artifacts}
    for artifact in artifacts:
        for parent_digest in artifact.parent_artifact_digests:
            parent = artifact_map.get(parent_digest)
            if parent is None:
                _fail("research Artifact names a missing parent Artifact")
            if parent.problem_version != artifact.problem_version:
                _fail("research Artifact parent crosses problem versions")

    claim_map = {item.claim_digest: item for item in claims}
    for claim in claims:
        statement = artifact_map.get(claim.statement_artifact_digest)
        if statement is None:
            _fail("research Claim names a missing statement Artifact")
        if statement.problem_version != claim.problem_version:
            _fail("research Claim statement crosses problem versions")
        if statement.logical_scope != claim.logical_scope:
            _fail("research Claim statement has another logical scope")

    for edge in edges:
        if edge.kind not in _RESEARCH_EDGE_KINDS:
            _fail(f"research graph delta forbids authority-bearing edge kind {edge.kind!r}")
        parent = claim_map.get(edge.parent_claim_digest)
        if parent is None:
            _fail("research EvidenceEdge names a missing parent Claim")
        referenced_artifacts = (
            *edge.evidence_artifact_digests,
            *((edge.assembly_artifact_digest,) if edge.assembly_artifact_digest else ()),
            *((edge.coverage_obligation_digest,) if edge.coverage_obligation_digest else ()),
        )
        for artifact_digest in referenced_artifacts:
            artifact = artifact_map.get(artifact_digest)
            if artifact is None:
                _fail("research EvidenceEdge names a missing Artifact")
            if artifact.problem_version != parent.problem_version:
                _fail("research EvidenceEdge Artifact crosses problem versions")
            if artifact.logical_scope != parent.logical_scope:
                _fail("research EvidenceEdge Artifact has another logical scope")

    # Reuse the core's reference, shape, and dependency-cycle checker.
    ClaimGraph(claims, edges)


class ResearchCheckVerdict(str, Enum):
    VALID_CANDIDATE = "valid_candidate"
    INVALID_CANDIDATE = "invalid_candidate"
    INCONCLUSIVE = "inconclusive"


class ResearchAssessmentKind(str, Enum):
    CHECKED_INSTANCE = "checked_instance"
    EMPIRICALLY_SUPPORTED = "empirically_supported"
    REFUTED_BY_CHECKED_COUNTEREXAMPLE = "refuted_by_checked_counterexample"
    READY_FOR_CERTIFICATION = "ready_for_certification"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class RawResearchCheckOutcome:
    """Checker-owned facts before the framework adds routing identities."""

    verdict: ResearchCheckVerdict
    checked_output_digests: tuple[str, ...]
    reason_codes: tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.verdict) is not ResearchCheckVerdict:
            _fail("RawResearchCheckOutcome.verdict has wrong type")
        if type(self.checked_output_digests) is not tuple:
            _fail("RawResearchCheckOutcome.checked_output_digests must be a tuple")
        if type(self.reason_codes) is not tuple:
            _fail("RawResearchCheckOutcome.reason_codes must be a tuple")
        _sorted_unique_digests(
            self.checked_output_digests,
            "RawResearchCheckOutcome.checked_output_digests",
        )
        _sorted_unique_tokens(
            self.reason_codes,
            "RawResearchCheckOutcome.reason_codes",
        )
        if not self.reason_codes:
            _fail("RawResearchCheckOutcome.reason_codes cannot be empty")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchCampaignLimits(StrictModel):
    """Aggregate campaign limits; per-action limits remain in the envelope."""

    schema_version: int = SCHEMA_VERSION
    max_steps: int
    max_failures: int
    max_wall_time_ms: int
    max_total_output_bytes: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        bounds = (
            (self.max_steps, 1, MAX_CAMPAIGN_STEPS, "max_steps"),
            (self.max_failures, 0, MAX_CAMPAIGN_FAILURES, "max_failures"),
            (
                self.max_wall_time_ms,
                1,
                MAX_CAMPAIGN_WALL_TIME_MS,
                "max_wall_time_ms",
            ),
            (
                self.max_total_output_bytes,
                1,
                MAX_CAMPAIGN_OUTPUT_BYTES,
                "max_total_output_bytes",
            ),
        )
        for value, minimum, maximum, label in bounds:
            if type(value) is not int or not minimum <= value <= maximum:
                _fail(f"ResearchCampaignLimits.{label} is outside its bound")
        if self.max_failures > self.max_steps:
            _fail("ResearchCampaignLimits.max_failures cannot exceed max_steps")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchActionBinding(StrictModel):
    """Digest-bound routing metadata absent from ResearchNodeEnvelope.

    The envelope remains the complete worker request.  This record only binds
    it to one domain action, worker implementation, and checker implementation.
    """

    IDENTITY_FIELD: ClassVar[str] = "action_digest"

    schema_version: int = SCHEMA_VERSION
    action_digest: str = ""
    node_envelope_digest: str
    adapter_id: str
    action_kind: str
    strategy_id: str
    worker_identity_digest: str
    checker_capability: str
    checker_identity_digest: str
    profile: str = RESEARCH_ACTION_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.action_digest, "ResearchActionBinding.action_digest", draft=True)
        _digest(self.node_envelope_digest, "ResearchActionBinding.node_envelope_digest")
        _digest(self.worker_identity_digest, "ResearchActionBinding.worker_identity_digest")
        _digest(self.checker_identity_digest, "ResearchActionBinding.checker_identity_digest")
        for name in ("adapter_id", "action_kind", "strategy_id", "checker_capability"):
            _token(getattr(self, name), f"ResearchActionBinding.{name}")
        _constant_authority(
            profile=self.profile,
            expected_profile=RESEARCH_ACTION_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True)
class ProposedResearchAction:
    """In-memory pairing of an existing envelope with its routing record."""

    binding: ResearchActionBinding
    envelope: ResearchNodeEnvelope
    new_input_blobs: tuple[ResearchOutputBlob, ...] = ()

    def __post_init__(self) -> None:
        if type(self.binding) is not ResearchActionBinding:
            _fail("ProposedResearchAction.binding has wrong type")
        if type(self.envelope) is not ResearchNodeEnvelope:
            _fail("ProposedResearchAction.envelope has wrong type")
        if type(self.new_input_blobs) is not tuple or any(
            type(item) is not ResearchOutputBlob for item in self.new_input_blobs
        ):
            _fail("ProposedResearchAction.new_input_blobs must be an exact blob tuple")
        for item in self.new_input_blobs:
            item.__post_init__()
        if len(self.new_input_blobs) > MAX_OUTPUT_BLOBS:
            _fail("ProposedResearchAction.new_input_blobs exceeds its count cap")
        if sum(item.size_bytes for item in self.new_input_blobs) > MAX_TOTAL_OUTPUT_BYTES:
            _fail("ProposedResearchAction.new_input_blobs exceeds its byte cap")
        self.binding.__post_init__()
        self.binding.require_valid_digest()
        self.envelope.__post_init__()
        if self.binding.node_envelope_digest != self.envelope.payload_digest:
            _fail("research action is bound to another node envelope")
        blob_digests = tuple(item.payload_digest for item in self.new_input_blobs)
        if blob_digests != tuple(sorted(set(blob_digests))):
            _fail("ProposedResearchAction.new_input_blobs must be digest-sorted and unique")

    def require_for_state(
        self,
        state: "ResearchStateView",
        *,
        adapter_id: str,
        resolved_inputs: Mapping[str, bytes],
    ) -> None:
        if type(state) is not ResearchStateView:
            _fail("ProposedResearchAction state has wrong type")
        state.__post_init__()
        self.__post_init__()
        _token(adapter_id, "adapter_id")
        if self.binding.adapter_id != adapter_id:
            _fail("research action is routed to another domain adapter")
        if self.envelope.frontier_digest != state.frontier_digest:
            _fail("research action was proposed for another frontier")
        if self.binding.action_digest in {
            item.action_digest for item in state.completed_actions
        }:
            _fail("research action is already completed")
        required = {
            self.envelope.target_digest,
            *self.envelope.context_digests,
        }
        if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
            _fail("resolved research inputs must exactly match target and contexts")
        for digest_value, payload in resolved_inputs.items():
            _digest(digest_value, "resolved input digest")
            if type(payload) is not bytes:
                _fail("resolved research inputs must contain exact bytes")
            if sha256_digest(payload) != digest_value:
                _fail("resolved research input bytes differ from their digest")
        new_digests = {item.payload_digest for item in self.new_input_blobs}
        if not new_digests.issubset(required):
            _fail("proposed input blobs are not target/context inputs")
        for blob in self.new_input_blobs:
            if resolved_inputs[blob.payload_digest] != blob.payload:
                _fail("resolved research input differs from its proposed bytes")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchCheckResult(StrictModel):
    """Non-authoritative checker result over one exact worker submission."""

    IDENTITY_FIELD: ClassVar[str] = "check_digest"

    schema_version: int = SCHEMA_VERSION
    check_digest: str = ""
    action_digest: str
    node_envelope_digest: str
    submission_digest: str
    checker_capability: str
    checker_identity_digest: str
    verdict: ResearchCheckVerdict
    checked_output_digests: tuple[str, ...]
    reason_codes: tuple[str, ...]
    profile: str = RESEARCH_CHECK_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.check_digest, "ResearchCheckResult.check_digest", draft=True)
        for name in (
            "action_digest",
            "node_envelope_digest",
            "submission_digest",
            "checker_identity_digest",
        ):
            _digest(getattr(self, name), f"ResearchCheckResult.{name}")
        _token(self.checker_capability, "ResearchCheckResult.checker_capability")
        _sorted_unique_digests(
            self.checked_output_digests,
            "ResearchCheckResult.checked_output_digests",
        )
        _sorted_unique_tokens(self.reason_codes, "ResearchCheckResult.reason_codes")
        if not self.reason_codes:
            _fail("ResearchCheckResult.reason_codes cannot be empty")
        _constant_authority(
            profile=self.profile,
            expected_profile=RESEARCH_CHECK_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def require_for(
        self,
        action: ProposedResearchAction,
        submission: ResearchSubmission,
    ) -> None:
        if type(action) is not ProposedResearchAction:
            _fail("ResearchCheckResult action has wrong type")
        if type(submission) is not ResearchSubmission:
            _fail("ResearchCheckResult submission has wrong type")
        self.__post_init__()
        action.__post_init__()
        self.require_valid_digest()
        submission.require_for(action.envelope)
        binding = action.binding
        if submission.worker_identity_digest != binding.worker_identity_digest:
            _fail("research check submission came from another worker implementation")
        if (
            self.action_digest != binding.action_digest
            or self.node_envelope_digest != action.envelope.payload_digest
            or self.submission_digest != submission.payload_digest
            or self.checker_capability != binding.checker_capability
            or self.checker_identity_digest != binding.checker_identity_digest
        ):
            _fail("research check result differs from its action or submission")
        output_digests = {item.payload_digest for item in submission.outputs}
        if not set(self.checked_output_digests).issubset(output_digests):
            _fail("research checker names output bytes absent from the submission")
        if (
            self.verdict is ResearchCheckVerdict.VALID_CANDIDATE
            and not self.checked_output_digests
        ):
            _fail("a valid research candidate must bind checked output bytes")


def bind_check_outcome(
    action: ProposedResearchAction,
    submission: ResearchSubmission,
    outcome: RawResearchCheckOutcome,
) -> ResearchCheckResult:
    """Bind checker-owned facts to framework-owned action identities."""

    if type(action) is not ProposedResearchAction:
        _fail("check outcome action has wrong type")
    if type(submission) is not ResearchSubmission:
        _fail("check outcome submission has wrong type")
    if type(outcome) is not RawResearchCheckOutcome:
        _fail("check outcome has wrong type")
    action.__post_init__()
    outcome.__post_init__()
    submission.require_for(action.envelope)
    if submission.worker_identity_digest != action.binding.worker_identity_digest:
        _fail("research submission came from another worker implementation")
    result = ResearchCheckResult(
        action_digest=action.binding.action_digest,
        node_envelope_digest=action.envelope.payload_digest,
        submission_digest=submission.payload_digest,
        checker_capability=action.binding.checker_capability,
        checker_identity_digest=action.binding.checker_identity_digest,
        verdict=outcome.verdict,
        checked_output_digests=outcome.checked_output_digests,
        reason_codes=outcome.reason_codes,
    ).with_digest()
    result.require_for(action, submission)
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchAssessment(StrictModel):
    """Research-only interpretation; never a core mathematical status."""

    IDENTITY_FIELD: ClassVar[str] = "assessment_digest"

    schema_version: int = SCHEMA_VERSION
    assessment_digest: str = ""
    action_digest: str
    subject_claim_digest: str
    check_result_digest: str | None = None
    kind: ResearchAssessmentKind
    evidence_artifact_digests: tuple[str, ...]
    observation_payload_digests: tuple[str, ...]
    diagnostic: str
    profile: str = RESEARCH_ASSESSMENT_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.assessment_digest, "ResearchAssessment.assessment_digest", draft=True)
        _digest(self.action_digest, "ResearchAssessment.action_digest")
        _digest(self.subject_claim_digest, "ResearchAssessment.subject_claim_digest")
        if self.check_result_digest is not None:
            _digest(self.check_result_digest, "ResearchAssessment.check_result_digest")
        _sorted_unique_digests(
            self.evidence_artifact_digests,
            "ResearchAssessment.evidence_artifact_digests",
        )
        _sorted_unique_digests(
            self.observation_payload_digests,
            "ResearchAssessment.observation_payload_digests",
        )
        if type(self.diagnostic) is not str:
            _fail("ResearchAssessment.diagnostic must be text")
        try:
            diagnostic_size = len(self.diagnostic.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise SchemaValidationError(
                "ResearchAssessment.diagnostic must be Unicode text"
            ) from exc
        if diagnostic_size > MAX_DIAGNOSTIC_BYTES:
            _fail("ResearchAssessment.diagnostic exceeds its byte cap")
        evidence_bearing_kinds = {
            ResearchAssessmentKind.CHECKED_INSTANCE,
            ResearchAssessmentKind.EMPIRICALLY_SUPPORTED,
            ResearchAssessmentKind.REFUTED_BY_CHECKED_COUNTEREXAMPLE,
            ResearchAssessmentKind.READY_FOR_CERTIFICATION,
        }
        if self.kind in evidence_bearing_kinds and (
            self.check_result_digest is None or not self.evidence_artifact_digests
        ):
            _fail("checked research assessments require check and evidence digests")
        if self.kind in {
            ResearchAssessmentKind.REJECTED,
            ResearchAssessmentKind.INCONCLUSIVE,
        } and self.evidence_artifact_digests:
            _fail("rejected or inconclusive assessments cannot claim evidence artifacts")
        _constant_authority(
            profile=self.profile,
            expected_profile=RESEARCH_ASSESSMENT_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchGraphDelta(StrictModel):
    """One interpreted, non-authoritative update to the research graph."""

    IDENTITY_FIELD: ClassVar[str] = "delta_digest"

    schema_version: int = SCHEMA_VERSION
    delta_digest: str = ""
    action_digest: str
    check_result_digest: str | None = None
    artifacts: tuple[Artifact, ...]
    claims: tuple[Claim, ...]
    edges: tuple[EvidenceEdge, ...]
    assessments: tuple[ResearchAssessment, ...]
    opaque_observation_digests: tuple[str, ...]
    profile: str = RESEARCH_GRAPH_DELTA_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.delta_digest, "ResearchGraphDelta.delta_digest", draft=True)
        _digest(self.action_digest, "ResearchGraphDelta.action_digest")
        if self.check_result_digest is not None:
            _digest(self.check_result_digest, "ResearchGraphDelta.check_result_digest")
        _sorted_unique_records(
            self.artifacts,
            identity_field="artifact_digest",
            label="ResearchGraphDelta.artifacts",
        )
        _sorted_unique_records(
            self.claims,
            identity_field="claim_digest",
            label="ResearchGraphDelta.claims",
        )
        _sorted_unique_records(
            self.edges,
            identity_field="edge_digest",
            label="ResearchGraphDelta.edges",
        )
        _sorted_unique_records(
            self.assessments,
            identity_field="assessment_digest",
            label="ResearchGraphDelta.assessments",
        )
        _sorted_unique_digests(
            self.opaque_observation_digests,
            "ResearchGraphDelta.opaque_observation_digests",
        )
        for edge in self.edges:
            if edge.kind not in _RESEARCH_EDGE_KINDS:
                _fail(
                    f"research graph delta forbids authority-bearing edge kind {edge.kind!r}"
                )
        for assessment in self.assessments:
            if assessment.action_digest != self.action_digest:
                _fail("research assessment is bound to another action")
            if assessment.check_result_digest != self.check_result_digest:
                _fail("research assessment check binding differs from its delta")
        _constant_authority(
            profile=self.profile,
            expected_profile=RESEARCH_GRAPH_DELTA_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def require_for(
        self,
        state: "ResearchStateView",
        attempt: "CheckedResearchAttempt",
    ) -> None:
        if type(state) is not ResearchStateView:
            _fail("ResearchGraphDelta state has wrong type")
        if type(attempt) is not CheckedResearchAttempt:
            _fail("ResearchGraphDelta attempt has wrong type")
        state.__post_init__()
        attempt.__post_init__()
        self.__post_init__()
        self.require_valid_digest()
        if self.action_digest != attempt.action.binding.action_digest:
            _fail("research graph delta is bound to another action")
        if attempt.action.envelope.frontier_digest != state.frontier_digest:
            _fail("research graph delta action belongs to another frontier")
        if attempt.action.binding.action_digest in {
            item.action_digest for item in state.completed_actions
        }:
            _fail("research graph delta action is already completed")
        expected_check = (
            None if attempt.check_result is None else attempt.check_result.check_digest
        )
        if self.check_result_digest != expected_check:
            _fail("research graph delta is bound to another check result")

        artifacts = _merge_records(
            state.artifacts,
            self.artifacts,
            identity_field="artifact_digest",
            label="research Artifact union",
        )
        claims = _merge_records(
            state.claims,
            self.claims,
            identity_field="claim_digest",
            label="research Claim union",
        )
        edges = _merge_records(
            state.edges,
            self.edges,
            identity_field="edge_digest",
            label="research EvidenceEdge union",
        )
        _validate_graph_material(artifacts, claims, edges)  # type: ignore[arg-type]

        graph_records_added = bool(self.artifacts or self.claims or self.edges)
        if attempt.check_result is None:
            if graph_records_added:
                _fail("unchecked attempts cannot add research graph records")
            verdict = None
            checked_outputs: set[str] = set()
        else:
            verdict = attempt.check_result.verdict
            checked_outputs = set(attempt.check_result.checked_output_digests)
            if verdict is not ResearchCheckVerdict.VALID_CANDIDATE and graph_records_added:
                _fail("non-valid checks cannot add research graph records")

        artifact_map = {item.artifact_digest: item for item in artifacts}
        observation_digests = {
            *state.opaque_observation_digests,
            *self.opaque_observation_digests,
        }
        evidence_bearing = {
            ResearchAssessmentKind.CHECKED_INSTANCE,
            ResearchAssessmentKind.EMPIRICALLY_SUPPORTED,
            ResearchAssessmentKind.REFUTED_BY_CHECKED_COUNTEREXAMPLE,
            ResearchAssessmentKind.READY_FOR_CERTIFICATION,
        }
        if verdict is None and any(
            item.kind is not ResearchAssessmentKind.INCONCLUSIVE
            for item in self.assessments
        ):
            _fail("unchecked attempts may only be assessed as inconclusive")
        if verdict is ResearchCheckVerdict.INCONCLUSIVE and any(
            item.kind is not ResearchAssessmentKind.INCONCLUSIVE
            for item in self.assessments
        ):
            _fail("inconclusive checks may only be assessed as inconclusive")
        for assessment in self.assessments:
            subject = next(
                (
                    item
                    for item in claims
                    if item.claim_digest == assessment.subject_claim_digest
                ),
                None,
            )
            if subject is None:
                _fail("research assessment names a missing subject Claim")
            if not set(assessment.observation_payload_digests).issubset(
                observation_digests
            ):
                _fail("research assessment names a missing observation payload")
            evidence = []
            for artifact_digest in assessment.evidence_artifact_digests:
                artifact = artifact_map.get(artifact_digest)
                if artifact is None:
                    _fail("research assessment names a missing evidence Artifact")
                if artifact.problem_version != subject.problem_version:
                    _fail("research assessment evidence crosses problem versions")
                if artifact.logical_scope != subject.logical_scope:
                    _fail("research assessment evidence has another logical scope")
                evidence.append(artifact)
            if assessment.kind in evidence_bearing:
                if verdict is not ResearchCheckVerdict.VALID_CANDIDATE:
                    _fail("positive research assessment requires a valid candidate check")
                if any(item.payload_digest not in checked_outputs for item in evidence):
                    _fail("research assessment evidence differs from checked output bytes")
            elif assessment.kind is ResearchAssessmentKind.REJECTED:
                if verdict is ResearchCheckVerdict.VALID_CANDIDATE:
                    # A domain adapter may reject a syntactically valid candidate,
                    # but it must record that as inconclusive rather than asserting
                    # checker invalidity.
                    _fail("valid candidate checks cannot be labeled rejected")
            elif assessment.kind is ResearchAssessmentKind.INCONCLUSIVE:
                pass


@dataclass(frozen=True, slots=True)
class CheckedResearchAttempt:
    """In-memory, exactly cross-bound worker/checker outcome."""

    action: ProposedResearchAction
    submission: ResearchSubmission | None
    telemetry: ResearchNodeTelemetry
    check_result: ResearchCheckResult | None

    def __post_init__(self) -> None:
        if type(self.action) is not ProposedResearchAction:
            _fail("CheckedResearchAttempt.action has wrong type")
        if self.submission is not None and type(self.submission) is not ResearchSubmission:
            _fail("CheckedResearchAttempt.submission has wrong type")
        if type(self.telemetry) is not ResearchNodeTelemetry:
            _fail("CheckedResearchAttempt.telemetry has wrong type")
        if self.check_result is not None and type(self.check_result) is not ResearchCheckResult:
            _fail("CheckedResearchAttempt.check_result has wrong type")
        self.action.__post_init__()
        self.telemetry.require_for(self.action.envelope, self.submission)
        if self.telemetry.worker_identity_digest != self.action.binding.worker_identity_digest:
            _fail("worker telemetry differs from the selected action implementation")
        if (
            self.submission is not None
            and self.submission.worker_identity_digest
            != self.action.binding.worker_identity_digest
        ):
            _fail("worker submission differs from the selected action implementation")
        if self.submission is None:
            if self.check_result is not None:
                _fail("a worker outcome without a submission cannot have a check result")
        elif self.check_result is not None:
            self.check_result.require_for(self.action, self.submission)


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchStateView(StrictModel):
    """Immutable state supplied to domain adapters; persistence is elsewhere."""

    schema_version: int = SCHEMA_VERSION
    campaign_digest: str
    root_question_digest: str
    frontier_digest: str
    completed_steps: int
    failed_steps: int
    completed_actions: tuple[ResearchActionBinding, ...]
    artifacts: tuple[Artifact, ...]
    claims: tuple[Claim, ...]
    edges: tuple[EvidenceEdge, ...]
    assessments: tuple[ResearchAssessment, ...]
    opaque_observation_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _digest(self.campaign_digest, "ResearchStateView.campaign_digest")
        _digest(self.root_question_digest, "ResearchStateView.root_question_digest")
        _digest(self.frontier_digest, "ResearchStateView.frontier_digest")
        for value, label in (
            (self.completed_steps, "completed_steps"),
            (self.failed_steps, "failed_steps"),
        ):
            if type(value) is not int or value < 0:
                _fail(f"ResearchStateView.{label} must be nonnegative")
        if self.failed_steps > self.completed_steps:
            _fail("ResearchStateView.failed_steps cannot exceed completed_steps")
        _sorted_unique_records(
            self.completed_actions,
            identity_field="action_digest",
            label="ResearchStateView.completed_actions",
        )
        _sorted_unique_records(
            self.artifacts,
            identity_field="artifact_digest",
            label="ResearchStateView.artifacts",
        )
        _sorted_unique_records(
            self.claims,
            identity_field="claim_digest",
            label="ResearchStateView.claims",
        )
        _sorted_unique_records(
            self.edges,
            identity_field="edge_digest",
            label="ResearchStateView.edges",
        )
        _sorted_unique_records(
            self.assessments,
            identity_field="assessment_digest",
            label="ResearchStateView.assessments",
        )
        _sorted_unique_digests(
            self.opaque_observation_digests,
            "ResearchStateView.opaque_observation_digests",
        )
        _validate_graph_material(self.artifacts, self.claims, self.edges)
        artifact_digests = {item.artifact_digest for item in self.artifacts}
        claim_digests = {item.claim_digest for item in self.claims}
        observations = set(self.opaque_observation_digests)
        for assessment in self.assessments:
            if assessment.subject_claim_digest not in claim_digests:
                _fail("research state assessment names a missing subject Claim")
            if not set(assessment.evidence_artifact_digests).issubset(
                artifact_digests
            ):
                _fail("research state assessment names a missing evidence Artifact")
            if not set(assessment.observation_payload_digests).issubset(observations):
                _fail("research state assessment names a missing observation payload")


@dataclass(frozen=True, slots=True)
class DerivedResearchDelta:
    """Pure adapter return containing a delta plus newly derived exact bytes."""

    delta: ResearchGraphDelta
    new_blobs: tuple[ResearchOutputBlob, ...] = ()

    def __post_init__(self) -> None:
        if type(self.delta) is not ResearchGraphDelta:
            _fail("DerivedResearchDelta.delta has wrong type")
        if type(self.new_blobs) is not tuple or any(
            type(item) is not ResearchOutputBlob for item in self.new_blobs
        ):
            _fail("DerivedResearchDelta.new_blobs must be an exact blob tuple")
        self.delta.__post_init__()
        for item in self.new_blobs:
            item.__post_init__()
        if len(self.new_blobs) > MAX_OUTPUT_BLOBS:
            _fail("DerivedResearchDelta.new_blobs exceeds its count cap")
        if sum(item.size_bytes for item in self.new_blobs) > MAX_TOTAL_OUTPUT_BYTES:
            _fail("DerivedResearchDelta.new_blobs exceeds its byte cap")
        identities = tuple(item.payload_digest for item in self.new_blobs)
        if identities != tuple(sorted(set(identities))):
            _fail("DerivedResearchDelta.new_blobs must be digest-sorted and unique")

    def require_for(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
    ) -> None:
        self.delta.require_for(state, attempt)
        existing_payloads = {
            *(item.payload_digest for item in state.artifacts),
            *state.opaque_observation_digests,
            attempt.action.envelope.target_digest,
            *attempt.action.envelope.context_digests,
            *(item.payload_digest for item in attempt.action.new_input_blobs),
        }
        if attempt.submission is not None:
            existing_payloads.update(
                item.payload_digest for item in attempt.submission.outputs
            )
        new_payloads = {item.payload_digest for item in self.new_blobs}
        referenced_payloads = {
            *(item.payload_digest for item in self.delta.artifacts),
            *self.delta.opaque_observation_digests,
        }
        if not referenced_payloads.issubset(existing_payloads | new_payloads):
            _fail("research delta references unavailable payload bytes")
        if not new_payloads.issubset(referenced_payloads):
            _fail("research delta carries unreferenced derived bytes")


resolve_strict_model_annotations(
    ResearchCampaignLimits,
    ResearchActionBinding,
    ResearchCheckResult,
    ResearchAssessment,
    ResearchGraphDelta,
    ResearchStateView,
)


__all__ = [
    "CheckedResearchAttempt",
    "DerivedResearchDelta",
    "NO_AUTHORITY",
    "ProposedResearchAction",
    "RawResearchCheckOutcome",
    "ResearchActionBinding",
    "ResearchAssessment",
    "ResearchAssessmentKind",
    "ResearchCampaignLimits",
    "ResearchCheckResult",
    "ResearchCheckVerdict",
    "ResearchGraphDelta",
    "ResearchStateView",
    "bind_check_outcome",
]
