"""Graph-derived campaign coordinator for one exact three-spider batch.

The adapter has no mutable phase counter.  It reconstructs every next action
from checked, plan-tagged artifacts in :class:`ResearchStateView`, so restart
and replay produce the same proposal at the new frontier.  All records remain
research-only: even the successful terminal assessment says only that the
three frozen instances are ready for a separate certification workflow.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_CHECK_ACTION_KIND,
    LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
    LEAN_STDERR_MEDIA_TYPE,
    LEAN_STDOUT_MEDIA_TYPE,
    deterministic_lean_checker_identity,
)
from proofgraph_spider_research.end_to_end_wire import (
    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
    LEAN_GOAL_MEDIA_TYPE,
    LeanCheckObservation,
    LeanGoal,
)
from proofgraph_spiders.models import GracefulLabelingCertificate
from proofgraph_spiders.graphs import spider_graph

from .codex import (
    EXACT_SPIDER_CODEX_CANDIDATE_MEDIA_TYPE,
    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
    EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND,
    EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE,
    ExactSpiderExplorationMemo,
    build_exact_spider_codex_stage_action,
    exact_spider_codex_implementation_identity,
)
from .hints import (
    EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE,
    ExactSpiderNearLabelingHint,
)
from .inconclusive import (
    EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND,
    EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE,
    EXACT_SPIDER_LEAF_TERMINAL_BLOCKED,
    EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED,
    EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON,
    ExactSpiderInconclusiveSummaryReport,
    ExactSpiderInconclusiveSummaryRequest,
    ExactSpiderLeafTerminalBinding,
    build_exact_spider_inconclusive_action,
    exact_spider_inconclusive_checker_identity,
    exact_spider_inconclusive_worker_identity,
)
from .components import (
    ASSEMBLY_ACTION_KIND,
    BOUNDED_DFS_ACTION_KIND,
    CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE,
    CANDIDATE_MEDIA_TYPE,
    CANDIDATE_ROUTE_MEDIA_TYPE,
    CHECKED_LEAN_RECEIPT_MEDIA_TYPE,
    DFS_OBSERVATION_MEDIA_TYPE,
    FINAL_AUDIT_ACTION_KIND,
    FINAL_AUDIT_REPORT_MEDIA_TYPE,
    LEAN_PREPARATION_ACTION_KIND,
    PROMOTION_ACTION_KIND,
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
    SKEPTIC_REPORT_MEDIA_TYPE,
    ExactSpiderBoundedDFSChecker,
    ExactSpiderCandidateCheckReceipt,
    ExactSpiderCandidatePromotionChecker,
    ExactSpiderCheckedLeanReceipt,
    ExactSpiderDFSObservation,
    ExactSpiderFinalAuditChecker,
    ExactSpiderFinalAuditReport,
    ExactSpiderLeanPreparationChecker,
    ExactSpiderSkepticReport,
    ExactSpiderThreeLeafAssemblyChecker,
    exact_spider_component_checker_identity,
    exact_spider_component_worker_identity,
)
from .experiment import (
    ExactSpiderBatchCampaignPlan,
    ExactSpiderBatchCampaignSeed,
)
from .lean import (
    build_exact_spider_lean_action,
    exact_spider_lean_implementation_identity,
)
from .package import EXACT_SPIDER_BATCH_SIZE, ExactSpiderFrozenPackage
from .seed import EXACT_SPIDER_BATCH_ADAPTER_ID
from .wire import (
    BATCH_SCOPE,
    EXACT_SPIDER_BATCH_STAGE_REQUEST_MEDIA_TYPE,
    EXACT_SPIDER_FINAL_AUDIT_REQUEST_MEDIA_TYPE,
    LEAF_SCOPES,
    STAGE_BOUNDED_DFS_FALLBACK,
    STAGE_EXACT_CANDIDATE_PROMOTION,
    STAGE_LEAN_LEAF,
    STAGE_LIVE_EXPLORATION,
    STAGE_SKEPTIC,
    STAGE_THREE_LEAF_ASSEMBLY,
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchWorkflow,
    ExactSpiderCandidateRoute,
    ExactSpiderFinalAuditRequest,
)


class ExactSpiderBatchCampaignAdapterError(ValueError):
    """The retained exact-batch graph cannot be continued canonically."""


EXPLORATION_FALLBACK_ACTION_KIND: Final[str] = (
    "record-exact-spider-exploration-fallback"
)
SKEPTIC_FALLBACK_ACTION_KIND: Final[str] = (
    "record-exact-spider-skeptic-fallback"
)

STAGE_CHECKED_CANDIDATE: Final[str] = "checked-candidate"
STAGE_LIVE_REFINEMENT: Final[str] = "live-exploration-refinement"
STAGE_LEAN_EXECUTION: Final[str] = "lean-execution"
STAGE_ASSEMBLY_EXECUTION: Final[str] = "assembly-execution"
STAGE_FINAL_AUDIT: Final[str] = "final-audit"
STAGE_ROOT_INCONCLUSIVE: Final[str] = "root-inconclusive-summary"

ROLE_MEMO: Final[str] = "memo"
ROLE_LIVE_CANDIDATE: Final[str] = "live-candidate"
ROLE_NEAR_LABELING_HINT: Final[str] = "near-labeling-hint"
ROLE_CANDIDATE: Final[str] = "candidate"
ROLE_CANDIDATE_CHECK_RECEIPT: Final[str] = "candidate-check-receipt"
ROLE_ROUTE: Final[str] = "candidate-route"
ROLE_SOURCE: Final[str] = "source"
ROLE_GOAL: Final[str] = "goal"
ROLE_OBSERVATION: Final[str] = "observation"
ROLE_RECEIPT: Final[str] = "receipt"
ROLE_REPORT: Final[str] = "report"

EXACT_SPIDER_EXPLORATION_MEMO_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderExplorationMemo@2"
)
EXACT_SPIDER_LIVE_CANDIDATE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderLiveCandidate@1"
)
EXACT_SPIDER_NEAR_LABELING_HINT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderNearLabelingHint@1"
)
EXACT_SPIDER_CANDIDATE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderCheckedCandidate@1"
)
EXACT_SPIDER_CANDIDATE_CHECK_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderCandidateCheckReceipt@1"
)
EXACT_SPIDER_CANDIDATE_ROUTE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderCandidateRoute@1"
)
EXACT_SPIDER_LEAN_SOURCE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderLeanSourceArchive@1"
)
EXACT_SPIDER_LEAN_GOAL_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderLeanGoal@1"
)
EXACT_SPIDER_LEAN_OBSERVATION_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderLeanObservation@1"
)
EXACT_SPIDER_LEAN_RECEIPT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderCheckedLeanReceipt@1"
)
EXACT_SPIDER_SKEPTIC_REPORT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderSkepticReport@1"
)
EXACT_SPIDER_FINAL_AUDIT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/ExactSpiderFinalAudit@1"
)
EXACT_SPIDER_FALLBACK_CAUSE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-fallback-cause+json"
)

_STATIC_COMPONENT_ACTIONS: Final[frozenset[str]] = frozenset(
    {
        PROMOTION_ACTION_KIND,
        BOUNDED_DFS_ACTION_KIND,
        LEAN_PREPARATION_ACTION_KIND,
        ASSEMBLY_ACTION_KIND,
        FINAL_AUDIT_ACTION_KIND,
    }
)
_FALLBACK_ACTIONS: Final[frozenset[str]] = frozenset(
    {EXPLORATION_FALLBACK_ACTION_KIND, SKEPTIC_FALLBACK_ACTION_KIND}
)
# The generic research envelope schema caps each retained output at 1 MiB.
_MAX_STATIC_OUTPUT_BYTES: Final[int] = 1024 * 1024


def _fail(message: str) -> None:
    raise ExactSpiderBatchCampaignAdapterError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ExactSpiderBatchCampaignAdapterError(
            f"{label} must be a canonical digest"
        ) from exc


def _sorted_records(records: tuple[Any, ...], identity: str) -> tuple[Any, ...]:
    return tuple(sorted(records, key=lambda item: getattr(item, identity)))


def _sorted_digests(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted(set(values)))


def _same_route(
    actual: ProposedResearchAction, expected: ProposedResearchAction
) -> bool:
    return actual.binding == expected.binding and actual.envelope == expected.envelope


def _component_capability(action_kind: str) -> str:
    mapping = {
        PROMOTION_ACTION_KIND: ExactSpiderCandidatePromotionChecker.capability,
        BOUNDED_DFS_ACTION_KIND: ExactSpiderBoundedDFSChecker.capability,
        LEAN_PREPARATION_ACTION_KIND: ExactSpiderLeanPreparationChecker.capability,
        ASSEMBLY_ACTION_KIND: ExactSpiderThreeLeafAssemblyChecker.capability,
        FINAL_AUDIT_ACTION_KIND: ExactSpiderFinalAuditChecker.capability,
    }
    try:
        return mapping[action_kind]
    except KeyError as exc:
        raise ExactSpiderBatchCampaignAdapterError(
            "exact-spider static action kind is unsupported"
        ) from exc


def _fallback_identity(stage: str, workflow: ExactSpiderBatchWorkflow) -> str:
    if stage not in {STAGE_LIVE_EXPLORATION, STAGE_SKEPTIC}:
        _fail("exact-spider fallback stage is unsupported")
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_source_digest": sha256_digest(Path(__file__).read_bytes()),
                "coordinator_derivation_identity_digest": (
                    workflow.coordinator_derivation_identity_digest
                ),
                "manifest_payload_digest": workflow.manifest_payload_digest,
                "profile": "proofgraph.spiders.exact-batch/fallback-worker@1",
                "stage": stage,
                "workflow_payload_digest": workflow.payload_digest,
            }
        )
    )


def _fallback_checker_identity(
    stage: str,
    workflow: ExactSpiderBatchWorkflow,
    worker_identity_digest: str,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_source_digest": sha256_digest(Path(__file__).read_bytes()),
                "capability": f"check-exact-spider-{stage}-fallback",
                "profile": "proofgraph.spiders.exact-batch/fallback-checker@1",
                "stage": stage,
                "worker_identity_digest": _digest(
                    worker_identity_digest, label="fallback worker identity"
                ),
                "workflow_payload_digest": workflow.payload_digest,
            }
        )
    )


def _fallback_payload(
    request: ExactSpiderBatchStageRequest,
    workflow: ExactSpiderBatchWorkflow,
) -> tuple[str, bytes]:
    request.require_matches(workflow)
    if request.stage == STAGE_LIVE_EXPLORATION:
        memo = ExactSpiderExplorationMemo.for_request(
            request,
            workflow,
            body=(
                "The live research boundary did not return a checker-admitted "
                "memo and candidate handoff. This deterministic, authority-inert "
                "fallback records no candidate and activates only the precommitted "
                "bounded DFS route. It is not negative mathematical evidence."
            ),
            candidate_certificate_payload_digest=None,
        )
        return EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE, memo.to_bytes()
    if request.stage == STAGE_SKEPTIC:
        report = ExactSpiderSkepticReport.for_request(
            request,
            disposition=SKEPTIC_DISPOSITION_BLOCKED,
            blocking_issues=(
                "The live skeptic boundary did not return a checker-admitted report.",
            ),
            body=(
                "Deterministic authority-inert fallback after a live skeptic "
                "failure. Certification readiness remains blocked."
            ),
        )
        return SKEPTIC_REPORT_MEDIA_TYPE, report.to_bytes()
    _fail("exact-spider fallback received another stage")


class ExactSpiderBatchFallbackWorker:
    """Create one explicit inert fallback after a live-boundary failure."""

    interface_version = "research.worker/1"

    def __init__(
        self,
        store: ContentAddressedStore,
        workflow: ExactSpiderBatchWorkflow,
        *,
        stage: str,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("exact-spider fallback worker requires a CAS")
        if stage not in {STAGE_LIVE_EXPLORATION, STAGE_SKEPTIC}:
            _fail("exact-spider fallback worker stage is unsupported")
        self.store = store
        self.workflow = workflow
        self.stage = stage
        self.worker_identity_digest = _fallback_identity(stage, workflow)

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        required = {envelope.target_digest, *envelope.context_digests}
        inputs = {digest: self.store.get(digest) for digest in required}
        if any(sha256_digest(payload) != digest for digest, payload in inputs.items()):
            _fail("exact-spider fallback input bytes changed")
        request = ExactSpiderBatchStageRequest.from_bytes(
            inputs[envelope.target_digest]
        )
        if (
            request.stage != self.stage
            or not set(request.ordered_input_digests).issubset(
                envelope.context_digests
            )
            or len(envelope.context_digests)
            <= len(request.ordered_input_digests)
        ):
            _fail("exact-spider fallback request or contexts changed")
        return (_fallback_payload(request, self.workflow),)


class ExactSpiderBatchFallbackChecker:
    """Byte-recompute one deterministic fallback output."""

    interface_version = "research.checker/1"

    def __init__(
        self, workflow: ExactSpiderBatchWorkflow, *, stage: str
    ) -> None:
        self.workflow = workflow
        self.stage = stage
        self.capability = f"check-exact-spider-{stage}-fallback"
        self.expected_worker_identity_digest = _fallback_identity(stage, workflow)
        self.checker_identity_digest = _fallback_checker_identity(
            stage, workflow, self.expected_worker_identity_digest
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            submission.require_for(envelope)
            required = {envelope.target_digest, *envelope.context_digests}
            if set(resolved_inputs) != required:
                _fail("exact-spider fallback resolved inputs changed")
            for digest, payload in resolved_inputs.items():
                if type(payload) is not bytes or sha256_digest(payload) != digest:
                    _fail("exact-spider fallback resolved bytes changed")
            request = ExactSpiderBatchStageRequest.from_bytes(
                resolved_inputs[envelope.target_digest]
            )
            expected_media, expected_payload = _fallback_payload(
                request, self.workflow
            )
            if (
                request.stage != self.stage
                or not set(request.ordered_input_digests).issubset(
                    envelope.context_digests
                )
                or len(envelope.context_digests)
                <= len(request.ordered_input_digests)
                or submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type != expected_media
                or submission.outputs[0].payload != expected_payload
            ):
                _fail("exact-spider fallback output differs from replay")
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("exact-spider-fallback-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("exact-spider-fallback-bound",),
        )


def build_exact_spider_component_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    request: ExactSpiderBatchStageRequest | ExactSpiderFinalAuditRequest,
    action_kind: str,
    store: ContentAddressedStore,
    workflow: ExactSpiderBatchWorkflow,
    finder_identity_digest: str | None = None,
    max_dfs_wall_time_ms: int | None = None,
) -> ProposedResearchAction:
    """Build one zero-tool deterministic component action."""

    if action_kind not in _STATIC_COMPONENT_ACTIONS:
        _fail("exact-spider component action kind is unsupported")
    _digest(frontier_digest, label="exact-spider component frontier")
    if action_kind == FINAL_AUDIT_ACTION_KIND:
        if type(request) is not ExactSpiderFinalAuditRequest:
            _fail("final audit component requires its exact request")
        request.require_matches(workflow)
        contexts = tuple(
            sorted(
                {
                    request.selection_pool_payload_digest,
                    request.selection_payload_digest,
                    request.manifest_payload_digest,
                    request.workflow_payload_digest,
                    *request.candidate_route_payload_digests,
                    *request.lean_leaf_receipt_payload_digests,
                    request.assembly_receipt_payload_digest,
                    request.skeptic_report_payload_digest,
                }
            )
        )
        media_type = EXACT_SPIDER_FINAL_AUDIT_REQUEST_MEDIA_TYPE
        output_count = 1
    else:
        if type(request) is not ExactSpiderBatchStageRequest:
            _fail("stage component requires its exact request")
        request.require_matches(workflow)
        contexts = tuple(sorted(request.ordered_input_digests))
        media_type = EXACT_SPIDER_BATCH_STAGE_REQUEST_MEDIA_TYPE
        output_count = 3 if action_kind in {
            PROMOTION_ACTION_KIND,
            BOUNDED_DFS_ACTION_KIND,
        } else 2
    implementation = (
        _digest(finder_identity_digest, label="bounded DFS implementation")
        if action_kind == BOUNDED_DFS_ACTION_KIND
        else None
    )
    if action_kind == BOUNDED_DFS_ACTION_KIND:
        if (
            type(max_dfs_wall_time_ms) is not int
            or not 0 < max_dfs_wall_time_ms <= 7 * 24 * 60 * 60 * 1000
        ):
            _fail("bounded DFS wall-time budget is outside its exact bound")
        selected_wall_time_ms = max_dfs_wall_time_ms
    else:
        if max_dfs_wall_time_ms is not None:
            _fail("non-DFS component rejects a DFS wall-time budget")
        selected_wall_time_ms = 120_000
    worker_identity = exact_spider_component_worker_identity(
        action_kind,
        workflow,
        implementation_identity_digest=implementation,
    )
    checker_identity = exact_spider_component_checker_identity(
        action_kind, workflow, worker_identity
    )
    envelope = ResearchNodeEnvelope(
        node_id=(
            f"exact-spider-{action_kind}-{request.payload_digest[7:19]}"
        ),
        frontier_digest=frontier_digest,
        target_digest=request.payload_digest,
        context_digests=contexts,
        instruction=(
            "Execute the exact package-bound deterministic component and return "
            "only its canonical authority-inert outputs."
        ),
        budget=ResearchResourceBudget(
            max_output_blobs=output_count,
            max_output_blob_bytes=_MAX_STATIC_OUTPUT_BYTES,
            max_total_output_bytes=output_count * _MAX_STATIC_OUTPUT_BYTES,
            max_wall_time_ms=selected_wall_time_ms,
            max_peak_memory_bytes=4 * 1024 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sha256_digest(
                canonical_json_bytes(
                    {
                        "action_kind": action_kind,
                        "profile": "proofgraph.spiders.exact-batch/static-zero-tool/1",
                        "workflow_payload_digest": workflow.payload_digest,
                    }
                )
            )
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=action_kind,
        strategy_id=f"exact-spider-{action_kind}-v1",
        worker_identity_digest=worker_identity,
        checker_capability=_component_capability(action_kind),
        checker_identity_digest=checker_identity,
    ).with_digest()
    blob = ResearchOutputBlob.capture(media_type, request.to_bytes())
    return ProposedResearchAction(binding, envelope, (blob,))


def build_exact_spider_fallback_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    request: ExactSpiderBatchStageRequest,
    workflow: ExactSpiderBatchWorkflow,
    failed_live_assessment: ResearchAssessment,
) -> ProposedResearchAction:
    request.require_matches(workflow)
    if type(failed_live_assessment) is not ResearchAssessment:
        _fail("exact-spider fallback requires the failed live assessment")
    failed_live_assessment.require_valid_digest()
    if request.stage == STAGE_LIVE_EXPLORATION:
        action_kind = EXPLORATION_FALLBACK_ACTION_KIND
    elif request.stage == STAGE_SKEPTIC:
        action_kind = SKEPTIC_FALLBACK_ACTION_KIND
    else:
        _fail("exact-spider fallback action stage is unsupported")
    worker_identity = _fallback_identity(request.stage, workflow)
    checker_identity = _fallback_checker_identity(
        request.stage, workflow, worker_identity
    )
    cause_payload = canonical_json_bytes(
        {
            "action_digest": failed_live_assessment.action_digest,
            "assessment_digest": failed_live_assessment.assessment_digest,
            "check_result_digest": failed_live_assessment.check_result_digest,
            "diagnostic": failed_live_assessment.diagnostic,
            "observation_payload_digests": list(
                failed_live_assessment.observation_payload_digests
            ),
            "profile": "proofgraph.spiders.exact-batch/fallback-cause@1",
            "request_payload_digest": request.payload_digest,
            "workflow_payload_digest": workflow.payload_digest,
        }
    )
    cause_blob = ResearchOutputBlob.capture(
        EXACT_SPIDER_FALLBACK_CAUSE_MEDIA_TYPE, cause_payload
    )
    envelope = ResearchNodeEnvelope(
        node_id=f"exact-spider-{action_kind}-{request.payload_digest[7:19]}",
        frontier_digest=frontier_digest,
        target_digest=request.payload_digest,
        context_digests=tuple(
            sorted(
                {
                    *request.ordered_input_digests,
                    *failed_live_assessment.observation_payload_digests,
                    cause_blob.payload_digest,
                }
            )
        ),
        instruction="Record the deterministic authority-inert blocked fallback.",
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=1024 * 1024,
            max_total_output_bytes=1024 * 1024,
            max_wall_time_ms=30_000,
            max_peak_memory_bytes=512 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sha256_digest(
                canonical_json_bytes(
                    {
                        "profile": "proofgraph.spiders.exact-batch/fallback-zero-tool/1",
                        "stage": request.stage,
                        "workflow_payload_digest": workflow.payload_digest,
                    }
                )
            )
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=action_kind,
        strategy_id=f"exact-spider-{request.stage}-fallback-v1",
        worker_identity_digest=worker_identity,
        checker_capability=f"check-exact-spider-{request.stage}-fallback",
        checker_identity_digest=checker_identity,
    ).with_digest()
    return ProposedResearchAction(
        binding,
        envelope,
        tuple(
            sorted(
                (
                    ResearchOutputBlob.capture(
                        EXACT_SPIDER_BATCH_STAGE_REQUEST_MEDIA_TYPE,
                        request.to_bytes(),
                    ),
                    cause_blob,
                ),
                key=lambda blob: blob.payload_digest,
            )
        ),
    )


class ExactSpiderBatchResearchCampaignAdapter:
    """Coordinate the fixed exact-batch workflow from retained graph state."""

    interface_version = "research.domain-adapter/1"
    adapter_id = EXACT_SPIDER_BATCH_ADAPTER_ID

    def __init__(
        self,
        campaign_seed: ExactSpiderBatchCampaignSeed,
        store: ContentAddressedStore,
        *,
        boundary_profile: str,
    ) -> None:
        if type(campaign_seed) is not ExactSpiderBatchCampaignSeed:
            _fail("exact-spider adapter requires an exact campaign seed")
        if not isinstance(store, ContentAddressedStore):
            _fail("exact-spider adapter requires a content-addressed store")
        campaign_seed.__post_init__()
        if type(boundary_profile) is not str or not boundary_profile:
            _fail("exact-spider boundary profile must be nonempty text")
        package = campaign_seed.frozen_package
        seed = campaign_seed.domain_seed
        plan = campaign_seed.plan
        workflow = seed.workflow
        if campaign_seed.spec.adapter_id != self.adapter_id:
            _fail("exact-spider campaign seed is routed to another adapter")
        if (
            package.pool != seed.pool
            or package.selection != seed.selection
            or package.manifest != seed.manifest
            or workflow.manifest_payload_digest != package.manifest.payload_digest
        ):
            _fail("exact-spider campaign seed package or workflow changed")
        if plan.coordinator_derivation_identity_digest != (
            workflow.coordinator_derivation_identity_digest
        ):
            _fail("exact-spider plan coordinator identity changed")
        expected_exploration = exact_spider_codex_implementation_identity(
            stage=STAGE_LIVE_EXPLORATION,
            model=plan.model,
            boundary_manifest_digest=plan.codex_boundary_manifest_digest,
            boundary_profile=boundary_profile,
            frozen_package=package,
            workflow=workflow,
        )
        expected_skeptic = exact_spider_codex_implementation_identity(
            stage=STAGE_SKEPTIC,
            model=plan.model,
            boundary_manifest_digest=plan.codex_boundary_manifest_digest,
            boundary_profile=boundary_profile,
            frozen_package=package,
            workflow=workflow,
        )
        if plan.exploration_implementation_digest != expected_exploration:
            _fail("exact-spider plan exploration implementation changed")
        if plan.skeptic_implementation_digest != expected_skeptic:
            _fail("exact-spider plan skeptic implementation changed")
        expected_lean = exact_spider_lean_implementation_identity(
            manifest=package.manifest,
            workflow=workflow,
            base_project_payload_digest=plan.lean_base_project_payload_digest,
        )
        if plan.lean_implementation_digest != expected_lean:
            _fail("exact-spider plan Lean implementation changed")
        _digest(plan.finder_implementation_digest, label="exact-spider finder identity")
        base = store.get(plan.lean_base_project_payload_digest)
        if sha256_digest(base) != plan.lean_base_project_payload_digest:
            _fail("exact-spider Lean base project bytes changed")
        if store.get(plan.payload_digest) != plan.to_bytes():
            _fail("exact-spider campaign plan bytes are absent or changed")
        for digest, payload in seed.payloads.items():
            if store.get(digest) != payload:
                _fail("exact-spider seed payload is absent or changed")

        self.campaign_seed = campaign_seed
        self.seed = seed
        self.frozen_package = package
        self.workflow = workflow
        self.plan = plan
        self.store = store
        self.boundary_profile = boundary_profile

    @property
    def coordinator_derivation_identity_digest(self) -> str:
        return self.workflow.coordinator_derivation_identity_digest

    @property
    def static_worker_checker_identity_digests(self) -> Mapping[str, str]:
        pairs: dict[str, str] = {}
        for action_kind in (
            PROMOTION_ACTION_KIND,
            LEAN_PREPARATION_ACTION_KIND,
            ASSEMBLY_ACTION_KIND,
            FINAL_AUDIT_ACTION_KIND,
        ):
            worker = exact_spider_component_worker_identity(
                action_kind, self.workflow
            )
            pairs[worker] = exact_spider_component_checker_identity(
                action_kind, self.workflow, worker
            )
        dfs_worker = exact_spider_component_worker_identity(
            BOUNDED_DFS_ACTION_KIND,
            self.workflow,
            implementation_identity_digest=self.plan.finder_implementation_digest,
        )
        pairs[dfs_worker] = exact_spider_component_checker_identity(
            BOUNDED_DFS_ACTION_KIND, self.workflow, dfs_worker
        )
        for stage in (STAGE_LIVE_EXPLORATION, STAGE_SKEPTIC):
            worker = _fallback_identity(stage, self.workflow)
            pairs[worker] = _fallback_checker_identity(
                stage, self.workflow, worker
            )
        inconclusive_worker = exact_spider_inconclusive_worker_identity(
            self.workflow
        )
        pairs[inconclusive_worker] = exact_spider_inconclusive_checker_identity(
            self.workflow,
            inconclusive_worker,
        )
        return dict(sorted(pairs.items()))

    def _require_state(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes] | None,
    ) -> None:
        if type(state) is not ResearchStateView:
            _fail("exact-spider adapter state has another type")
        state.__post_init__()
        if (
            state.campaign_digest != self.campaign_seed.spec.campaign_digest
            or state.root_question_digest != self.seed.root_claim.claim_digest
        ):
            _fail("exact-spider adapter received another campaign state")
        artifact_ids = {item.artifact_digest for item in state.artifacts}
        claim_ids = {item.claim_digest for item in state.claims}
        if not {
            item.artifact_digest
            for item in self.campaign_seed.initial_graph.artifacts
        }.issubset(artifact_ids) or not {
            item.claim_digest for item in self.campaign_seed.initial_graph.claims
        }.issubset(claim_ids):
            _fail("exact-spider campaign lost its plan-bound seed graph")
        if resolved_observations is not None:
            if (
                not isinstance(resolved_observations, Mapping)
                or set(resolved_observations)
                != set(state.opaque_observation_digests)
            ):
                _fail("exact-spider resolved observations differ from state")
            for digest, payload in resolved_observations.items():
                if type(payload) is not bytes or sha256_digest(payload) != digest:
                    _fail("exact-spider resolved observation bytes changed")

    def _artifact(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        role: str,
        leaf_ordinal: int | None,
    ) -> Artifact | None:
        matches = tuple(
            artifact
            for artifact in state.artifacts
            if artifact.provenance.get("plan_payload_digest")
            == self.plan.payload_digest
            and artifact.provenance.get("stage") == stage
            and artifact.provenance.get("role") == role
            and artifact.provenance.get("leaf_ordinal") == leaf_ordinal
        )
        if len(matches) > 1:
            _fail("exact-spider state contains duplicate stage artifacts")
        return None if not matches else matches[0]

    def _required_artifact(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        role: str,
        leaf_ordinal: int | None,
    ) -> Artifact:
        artifact = self._artifact(
            state, stage=stage, role=role, leaf_ordinal=leaf_ordinal
        )
        if artifact is None:
            _fail(f"exact-spider stage artifact {stage}/{role} is not ready")
        return artifact

    @staticmethod
    def _failure_diagnostic(stage: str, scope: str, route: str) -> str:
        return f"exact-spider-stage-failure:{stage}:{scope}:{route}"

    def _failed(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        scope: str,
        route: str,
    ) -> bool:
        diagnostic = self._failure_diagnostic(stage, scope, route)
        return any(
            item.diagnostic == diagnostic
            or item.diagnostic.startswith(f"{diagnostic}:")
            for item in state.assessments
        )

    def _live_failure_assessment(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        scope: str,
    ) -> ResearchAssessment:
        prefix = self._failure_diagnostic(stage, scope, "live")
        matches = tuple(
            assessment
            for assessment in state.assessments
            if assessment.diagnostic == prefix
            or assessment.diagnostic.startswith(f"{prefix}:")
        )
        if len(matches) != 1:
            _fail("exact-spider fallback lacks one exact failed live assessment")
        return matches[0]

    def _route_failure_assessment(
        self,
        state: ResearchStateView,
        *,
        stage: str,
        scope: str,
        route: str,
    ) -> ResearchAssessment | None:
        prefix = self._failure_diagnostic(stage, scope, route)
        matches = tuple(
            assessment
            for assessment in state.assessments
            if assessment.diagnostic == prefix
            or assessment.diagnostic.startswith(f"{prefix}:")
        )
        if len(matches) > 1:
            _fail("exact-spider state contains duplicate route failures")
        return None if not matches else matches[0]

    def _leaf_terminal_assessment(
        self,
        state: ResearchStateView,
        ordinal: int,
    ) -> ResearchAssessment | None:
        """Return the exact final assessment only after a leaf has no successor."""

        scope = LEAF_SCOPES[ordinal]
        exploration = self._exploration_handoff(state, ordinal)
        if exploration is None:
            return self._route_failure_assessment(
                state,
                stage=STAGE_LIVE_EXPLORATION,
                scope=scope,
                route="fallback",
            )

        memo, live_candidate, hint = exploration
        checked = self._checked_candidate(state, ordinal)
        if checked is None:
            action_kind, initial_request = self._candidate_request(
                ordinal=ordinal,
                memo=memo,
                live_candidate=live_candidate,
                hint=hint,
            )
            initial_route = (
                "promotion"
                if action_kind == PROMOTION_ACTION_KIND
                else "bounded-dfs"
            )
            initial_failure = self._route_failure_assessment(
                state,
                stage=initial_request.stage,
                scope=scope,
                route=initial_route,
            )
            if initial_failure is None:
                return None

            refinement_request = self._refinement_request(state, ordinal)
            if refinement_request is None:
                return initial_failure
            refinement = self._exploration_handoff(
                state,
                ordinal,
                refinement=True,
            )
            if refinement is None:
                return self._route_failure_assessment(
                    state,
                    stage=STAGE_LIVE_EXPLORATION,
                    scope=scope,
                    route="refinement",
                )

            refinement_memo, refinement_candidate, refinement_hint = refinement
            if refinement_candidate is None and (
                refinement_hint is None
                or self._dfs_same_route(ordinal, refinement_hint, hint)
            ):
                return self._route_failure_assessment(
                    state,
                    stage=STAGE_LIVE_EXPLORATION,
                    scope=scope,
                    route="refinement",
                )

            refined_kind, refined_request = self._candidate_request(
                ordinal=ordinal,
                memo=refinement_memo,
                live_candidate=refinement_candidate,
                hint=refinement_hint,
            )
            refined_route = (
                "promotion-refinement"
                if refined_kind == PROMOTION_ACTION_KIND
                else "bounded-dfs-refinement"
            )
            return self._route_failure_assessment(
                state,
                stage=refined_request.stage,
                scope=scope,
                route=refined_route,
            )

        goal = self._artifact(
            state,
            stage=STAGE_LEAN_LEAF,
            role=ROLE_GOAL,
            leaf_ordinal=ordinal,
        )
        if goal is None:
            return self._route_failure_assessment(
                state,
                stage=STAGE_LEAN_LEAF,
                scope=scope,
                route="preparation",
            )
        return self._route_failure_assessment(
            state,
            stage=STAGE_LEAN_EXECUTION,
            scope=scope,
            route="generic-lean",
        )

    def _inconclusive_summary_material(
        self,
        state: ResearchStateView,
    ) -> tuple[ExactSpiderInconclusiveSummaryRequest, dict[str, bytes]] | None:
        terminals: list[ExactSpiderLeafTerminalBinding] = []
        payloads: dict[str, bytes] = {}
        for ordinal in range(EXACT_SPIDER_BATCH_SIZE):
            instance = self.frozen_package.manifest.instances[ordinal]
            claim = self.seed.instance_claims[ordinal]
            receipt_artifact = self._artifact(
                state,
                stage=STAGE_LEAN_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=ordinal,
            )
            if receipt_artifact is not None:
                payload = self.store.get(receipt_artifact.payload_digest)
                receipt = ExactSpiderCheckedLeanReceipt.from_bytes(payload)
                receipt.require_matches(
                    manifest=self.frozen_package.manifest,
                    workflow=self.workflow,
                )
                if (
                    receipt.scope != LEAF_SCOPES[ordinal]
                    or receipt.lean_goal.task_claim_digest != claim.claim_digest
                ):
                    _fail("exact-spider checked terminal names another leaf")
                binding = ExactSpiderLeafTerminalBinding(
                    leaf_ordinal=ordinal,
                    scope=LEAF_SCOPES[ordinal],
                    instance_payload_digest=instance.payload_digest,
                    leaf_claim_digest=claim.claim_digest,
                    disposition=EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED,
                    terminal_record_payload_digest=receipt_artifact.payload_digest,
                )
            else:
                assessment = self._leaf_terminal_assessment(state, ordinal)
                if assessment is None:
                    return None
                assessment.require_valid_digest()
                payload = canonical_json_bytes(assessment.to_dict())
                binding = ExactSpiderLeafTerminalBinding(
                    leaf_ordinal=ordinal,
                    scope=LEAF_SCOPES[ordinal],
                    instance_payload_digest=instance.payload_digest,
                    leaf_claim_digest=claim.claim_digest,
                    disposition=EXACT_SPIDER_LEAF_TERMINAL_BLOCKED,
                    terminal_record_payload_digest=sha256_digest(payload),
                    observation_payload_digests=(
                        assessment.observation_payload_digests
                    ),
                )
            if sha256_digest(payload) != binding.terminal_record_payload_digest:
                _fail("exact-spider terminal record bytes changed")
            terminals.append(binding)
            payloads[binding.terminal_record_payload_digest] = payload

        if not any(
            terminal.disposition == EXACT_SPIDER_LEAF_TERMINAL_BLOCKED
            for terminal in terminals
        ):
            return None
        request = ExactSpiderInconclusiveSummaryRequest(
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            root_claim_digest=self.seed.root_claim.claim_digest,
            frontier_digest=state.frontier_digest,
            leaf_terminals=tuple(terminals),
        )
        return request, payloads

    def _inconclusive_summary_action(
        self,
        state: ResearchStateView,
    ) -> ProposedResearchAction | None:
        material = self._inconclusive_summary_material(state)
        if material is None:
            return None
        request, payloads = material
        return build_exact_spider_inconclusive_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            workflow=self.workflow,
            terminal_record_payloads=payloads,
        )

    def _root_inconclusive_assessment(
        self,
        state: ResearchStateView,
    ) -> ResearchAssessment | None:
        matches = tuple(
            assessment
            for assessment in state.assessments
            if assessment.diagnostic == EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON
        )
        if len(matches) > 1:
            _fail("exact-spider state contains duplicate root summaries")
        if matches and (
            matches[0].subject_claim_digest != self.seed.root_claim.claim_digest
            or matches[0].kind is not ResearchAssessmentKind.INCONCLUSIVE
            or matches[0].evidence_artifact_digests
            or len(matches[0].observation_payload_digests) != 1
        ):
            _fail("exact-spider root summary assessment changed shape")
        return None if not matches else matches[0]

    def _exploration_request(self, ordinal: int) -> ExactSpiderBatchStageRequest:
        instance = self.frozen_package.manifest.instances[ordinal]
        return ExactSpiderBatchStageRequest(
            stage=STAGE_LIVE_EXPLORATION,
            scope=LEAF_SCOPES[ordinal],
            subject_claim_digest=self.seed.instance_claims[ordinal].claim_digest,
            subject_payload_digest=instance.payload_digest,
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.frozen_package.manifest.payload_digest,
                self.workflow.payload_digest,
                instance.payload_digest,
            ),
        )

    def _live_action(
        self, state: ResearchStateView, request: ExactSpiderBatchStageRequest
    ) -> ProposedResearchAction:
        return build_exact_spider_codex_stage_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            model=self.plan.model,
            boundary_manifest_digest=self.plan.codex_boundary_manifest_digest,
            boundary_profile=self.boundary_profile,
            frozen_package=self.frozen_package,
            workflow=self.workflow,
            max_wall_time_ms=self.plan.max_codex_wall_time_ms,
            max_tool_calls=self.plan.max_codex_tool_calls,
            max_network_requests=self.plan.max_codex_network_requests,
        )

    def _exploration_handoff(
        self,
        state: ResearchStateView,
        ordinal: int,
        *,
        refinement: bool = False,
    ) -> tuple[Artifact, Artifact | None, Artifact | None] | None:
        provenance_stage = (
            STAGE_LIVE_REFINEMENT if refinement else STAGE_LIVE_EXPLORATION
        )
        memo_artifact = self._artifact(
            state,
            stage=provenance_stage,
            role=ROLE_MEMO,
            leaf_ordinal=ordinal,
        )
        if memo_artifact is None:
            return None
        memo = ExactSpiderExplorationMemo.from_bytes(
            self.store.get(memo_artifact.payload_digest)
        )
        request = (
            self._refinement_request(state, ordinal)
            if refinement
            else self._exploration_request(ordinal)
        )
        if request is None:
            _fail("exact-spider refinement memo lacks its causal DFS progress")
        memo.require_for(request, self.workflow)
        candidate_artifact = self._artifact(
            state,
            stage=provenance_stage,
            role=ROLE_LIVE_CANDIDATE,
            leaf_ordinal=ordinal,
        )
        hint_artifact = self._artifact(
            state,
            stage=provenance_stage,
            role=ROLE_NEAR_LABELING_HINT,
            leaf_ordinal=ordinal,
        )
        if memo.candidate_certificate_payload_digest is None:
            if candidate_artifact is not None:
                _fail("exact-spider memo without candidate has a candidate artifact")
        else:
            if (
                candidate_artifact is None
                or candidate_artifact.payload_digest
                != memo.candidate_certificate_payload_digest
            ):
                _fail("exact-spider live memo lost its exact candidate artifact")
            GracefulLabelingCertificate.from_bytes(
                self.store.get(candidate_artifact.payload_digest)
            )
        if memo.near_labeling_hint_payload_digest is None:
            if hint_artifact is not None:
                _fail("exact-spider memo without hint has a hint artifact")
        else:
            if (
                hint_artifact is None
                or hint_artifact.payload_digest
                != memo.near_labeling_hint_payload_digest
            ):
                _fail("exact-spider live memo lost its exact hint artifact")
            hint = ExactSpiderNearLabelingHint.from_bytes(
                self.store.get(hint_artifact.payload_digest)
            )
            hint.require_for(
                request,
                self.workflow,
                self.frozen_package.manifest.instances[ordinal],
            )
        if candidate_artifact is not None and hint_artifact is not None:
            _fail("exact-spider live handoff cannot contain candidate and hint")
        return memo_artifact, candidate_artifact, hint_artifact

    @staticmethod
    def _normalized_hint_labels(labels: tuple[int, ...]) -> tuple[int, ...]:
        edge_count = len(labels) - 1
        return (
            tuple(edge_count - label for label in labels)
            if labels[0] > edge_count // 2
            else labels
        )

    def _dfs_same_route(self, ordinal, left, right) -> bool:
        from .hints import canonical_hint_labels

        if self._dfs_entered_state_route_key(ordinal, left) == self._dfs_entered_state_route_key(ordinal, right):
            return True
        if left is None or right is None:
            return False
        instance = self.frozen_package.manifest.instances[ordinal]

        def labels(hint):
            record = ExactSpiderNearLabelingHint.from_bytes(self.store.get(hint.payload_digest)) if type(hint) is Artifact else hint
            return canonical_hint_labels(instance, record.vertex_labels)

        return labels(left) == labels(right)

    def _dfs_entered_state_route_key(
        self,
        ordinal: int,
        hint: Artifact | ExactSpiderNearLabelingHint | None,
    ) -> tuple[tuple[int, ...], ...]:
        """Return the first one or two states the configured DFS will enter."""

        if self.workflow.dfs_node_limit == 0:
            return ()
        instance = self.frozen_package.manifest.instances[ordinal]
        if hint is None:
            # The legacy order starts at hub 0 and then takes label M on the
            # first arm vertex because that maximizes the first difference.
            hub_label = 0
            first_child_label = instance.edge_count
        else:
            if type(hint) is Artifact:
                record = ExactSpiderNearLabelingHint.from_bytes(
                    self.store.get(hint.payload_digest)
                )
            elif type(hint) is ExactSpiderNearLabelingHint:
                record = hint
            else:
                _fail("exact-spider DFS route key received another hint type")
            preferred = self._normalized_hint_labels(record.vertex_labels)
            hub_label = preferred[0]
            first_vertex = instance.arm_vertices(0)[0]
            # A permutation gives this vertex a label distinct from the hub,
            # so it is always the guided order's first admissible child.
            first_child_label = preferred[first_vertex]

        states: list[tuple[int, ...]] = [(hub_label,)]
        if self.workflow.dfs_node_limit >= 2:
            states.append((hub_label, first_child_label))
        return tuple(states)

    def _dfs_progress(
        self,
        state: ResearchStateView,
        ordinal: int,
        *,
        refinement: bool = False,
    ) -> tuple[str, ExactSpiderDFSObservation, ResearchAssessment] | None:
        route = "bounded-dfs-refinement" if refinement else "bounded-dfs"
        prefix = self._failure_diagnostic(
            STAGE_BOUNDED_DFS_FALLBACK,
            LEAF_SCOPES[ordinal],
            route,
        )
        matches = tuple(
            assessment
            for assessment in state.assessments
            if assessment.diagnostic.startswith(f"{prefix}:honest-")
        )
        if not matches:
            return None
        if len(matches) != 1:
            _fail("exact-spider state contains duplicate DFS progress assessments")
        assessment = matches[0]
        if (
            assessment.kind is not ResearchAssessmentKind.INCONCLUSIVE
            or assessment.subject_claim_digest
            != self.seed.instance_claims[ordinal].claim_digest
            or assessment.evidence_artifact_digests
            or len(assessment.observation_payload_digests) != 1
        ):
            _fail("exact-spider DFS progress assessment changed shape")
        progress_digest = assessment.observation_payload_digests[0]
        observation = ExactSpiderDFSObservation.from_bytes(
            self.store.get(progress_digest)
        )
        exploration = self._exploration_handoff(
            state, ordinal, refinement=refinement
        )
        if exploration is None:
            _fail("exact-spider DFS progress lost its exploration handoff")
        memo, candidate, hint = exploration
        if candidate is not None:
            _fail("exact-spider DFS progress cannot follow a live candidate")
        action_kind, expected_request = self._candidate_request(
            ordinal=ordinal,
            memo=memo,
            live_candidate=None,
            hint=hint,
        )
        if action_kind != BOUNDED_DFS_ACTION_KIND:
            _fail("exact-spider DFS progress reconstructed another route")
        completed = tuple(
            action
            for action in state.completed_actions
            if action.action_digest == assessment.action_digest
        )
        if (
            len(completed) != 1
            or completed[0].action_kind != BOUNDED_DFS_ACTION_KIND
        ):
            _fail("exact-spider DFS progress lost its completed action binding")
        expected_hint_digest = None if hint is None else hint.payload_digest
        instance = self.frozen_package.manifest.instances[ordinal]
        if (
            observation.leaf_ordinal != ordinal
            or observation.instance_payload_digest
            != instance.payload_digest
            or observation.manifest_payload_digest
            != self.frozen_package.manifest.payload_digest
            or observation.workflow_payload_digest != self.workflow.payload_digest
            or observation.request_payload_digest != expected_request.payload_digest
            or observation.graph_payload_digest
            != spider_graph(instance).payload_digest
            or observation.exploration_memo_payload_digest
            != memo.payload_digest
            or observation.near_labeling_hint_payload_digest
            != expected_hint_digest
            or observation.configured_dfs_node_limit
            != self.workflow.dfs_node_limit
            or assessment.diagnostic
            != f"{prefix}:honest-{observation.status}"
        ):
            _fail("exact-spider DFS progress was cross-spliced")
        return progress_digest, observation, assessment

    def _refinement_request(
        self, state: ResearchStateView, ordinal: int
    ) -> ExactSpiderBatchStageRequest | None:
        initial = self._exploration_handoff(state, ordinal)
        progress = self._dfs_progress(state, ordinal)
        if initial is None or progress is None:
            return None
        memo, _, hint = initial
        progress_digest, observation, _ = progress
        if observation.status != "node_limit":
            return None
        extras = [memo.payload_digest, progress_digest]
        if hint is not None:
            extras.append(hint.payload_digest)
        instance = self.frozen_package.manifest.instances[ordinal]
        return ExactSpiderBatchStageRequest(
            stage=STAGE_LIVE_EXPLORATION,
            scope=LEAF_SCOPES[ordinal],
            subject_claim_digest=self.seed.instance_claims[ordinal].claim_digest,
            subject_payload_digest=instance.payload_digest,
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.frozen_package.manifest.payload_digest,
                self.workflow.payload_digest,
                instance.payload_digest,
                *tuple(sorted(extras)),
            ),
        )

    def _checked_candidate(
        self, state: ResearchStateView, ordinal: int
    ) -> tuple[Artifact, Artifact, Artifact] | None:
        values = tuple(
            self._artifact(
                state,
                stage=STAGE_CHECKED_CANDIDATE,
                role=role,
                leaf_ordinal=ordinal,
            )
            for role in (
                ROLE_CANDIDATE,
                ROLE_CANDIDATE_CHECK_RECEIPT,
                ROLE_ROUTE,
            )
        )
        if all(value is None for value in values):
            return None
        if any(value is None for value in values):
            _fail("exact-spider checked candidate handoff is incomplete")
        candidate, receipt, route = values
        assert candidate is not None and receipt is not None and route is not None
        parsed_route = ExactSpiderCandidateRoute.from_bytes(
            self.store.get(route.payload_digest)
        )
        parsed_route.require_matches(self.workflow)
        if (
            parsed_route.leaf_ordinal != ordinal
            or parsed_route.candidate_payload_digest != candidate.payload_digest
            or parsed_route.route_receipt_payload_digest != receipt.payload_digest
        ):
            _fail("exact-spider checked candidate handoff was cross-spliced")
        GracefulLabelingCertificate.from_bytes(
            self.store.get(candidate.payload_digest)
        )
        return candidate, receipt, route

    def _candidate_request(
        self,
        *,
        ordinal: int,
        memo: Artifact,
        live_candidate: Artifact | None,
        hint: Artifact | None,
    ) -> tuple[str, ExactSpiderBatchStageRequest]:
        instance = self.frozen_package.manifest.instances[ordinal]
        if live_candidate is not None:
            stage = STAGE_EXACT_CANDIDATE_PROMOTION
            action_kind = PROMOTION_ACTION_KIND
            trailing = (memo.payload_digest, live_candidate.payload_digest)
        else:
            stage = STAGE_BOUNDED_DFS_FALLBACK
            action_kind = BOUNDED_DFS_ACTION_KIND
            trailing = (
                (memo.payload_digest,)
                if hint is None
                else (memo.payload_digest, hint.payload_digest)
            )
        return action_kind, ExactSpiderBatchStageRequest(
            stage=stage,
            scope=LEAF_SCOPES[ordinal],
            subject_claim_digest=self.seed.instance_claims[ordinal].claim_digest,
            subject_payload_digest=instance.payload_digest,
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.frozen_package.manifest.payload_digest,
                self.workflow.payload_digest,
                instance.payload_digest,
                *trailing,
            ),
        )

    def _lean_preparation_request(
        self,
        *,
        ordinal: int,
        candidate: Artifact,
        route: Artifact,
    ) -> ExactSpiderBatchStageRequest:
        instance = self.frozen_package.manifest.instances[ordinal]
        return ExactSpiderBatchStageRequest(
            stage=STAGE_LEAN_LEAF,
            scope=LEAF_SCOPES[ordinal],
            subject_claim_digest=self.seed.instance_claims[ordinal].claim_digest,
            subject_payload_digest=instance.payload_digest,
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.frozen_package.manifest.payload_digest,
                self.workflow.payload_digest,
                instance.payload_digest,
                route.payload_digest,
                candidate.payload_digest,
                self.plan.lean_base_project_payload_digest,
            ),
        )

    def _assembly_preparation_request(
        self, state: ResearchStateView
    ) -> ExactSpiderBatchStageRequest:
        receipts = tuple(
            self._required_artifact(
                state,
                stage=STAGE_LEAN_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=ordinal,
            ).payload_digest
            for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
        )
        return ExactSpiderBatchStageRequest(
            stage=STAGE_THREE_LEAF_ASSEMBLY,
            scope=BATCH_SCOPE,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            subject_payload_digest=self.frozen_package.manifest.payload_digest,
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.frozen_package.manifest.payload_digest,
                self.workflow.payload_digest,
                *receipts,
            ),
        )

    def _skeptic_request(
        self, state: ResearchStateView
    ) -> ExactSpiderBatchStageRequest:
        routes = tuple(
            self._required_artifact(
                state,
                stage=STAGE_CHECKED_CANDIDATE,
                role=ROLE_ROUTE,
                leaf_ordinal=ordinal,
            ).payload_digest
            for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
        )
        candidates = tuple(
            self._required_artifact(
                state,
                stage=STAGE_CHECKED_CANDIDATE,
                role=ROLE_CANDIDATE,
                leaf_ordinal=ordinal,
            ).payload_digest
            for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
        )
        receipts = tuple(
            self._required_artifact(
                state,
                stage=STAGE_LEAN_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=ordinal,
            ).payload_digest
            for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
        )
        assembly = self._required_artifact(
            state,
            stage=STAGE_ASSEMBLY_EXECUTION,
            role=ROLE_RECEIPT,
            leaf_ordinal=None,
        )
        return ExactSpiderBatchStageRequest(
            stage=STAGE_SKEPTIC,
            scope=BATCH_SCOPE,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            subject_payload_digest=self.frozen_package.manifest.payload_digest,
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.frozen_package.manifest.payload_digest,
                self.workflow.payload_digest,
                *routes,
                *candidates,
                *receipts,
                assembly.payload_digest,
            ),
        )

    def _final_audit_request(
        self, state: ResearchStateView, skeptic: Artifact
    ) -> ExactSpiderFinalAuditRequest:
        return ExactSpiderFinalAuditRequest(
            manifest_payload_digest=self.frozen_package.manifest.payload_digest,
            selection_pool_payload_digest=self.frozen_package.pool.payload_digest,
            selection_payload_digest=self.frozen_package.selection.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            candidate_route_payload_digests=tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_CHECKED_CANDIDATE,
                    role=ROLE_ROUTE,
                    leaf_ordinal=ordinal,
                ).payload_digest
                for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
            ),
            lean_leaf_receipt_payload_digests=tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_EXECUTION,
                    role=ROLE_RECEIPT,
                    leaf_ordinal=ordinal,
                ).payload_digest
                for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
            ),
            assembly_receipt_payload_digest=self._required_artifact(
                state,
                stage=STAGE_ASSEMBLY_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=None,
            ).payload_digest,
            skeptic_report_payload_digest=skeptic.payload_digest,
        )

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        self._require_state(state, resolved_observations)

        for ordinal in range(EXACT_SPIDER_BATCH_SIZE):
            if self._artifact(
                state,
                stage=STAGE_LEAN_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=ordinal,
            ) is not None:
                continue
            scope = LEAF_SCOPES[ordinal]
            exploration = self._exploration_handoff(state, ordinal)
            if exploration is None:
                request = self._exploration_request(ordinal)
                if self._failed(
                    state,
                    stage=STAGE_LIVE_EXPLORATION,
                    scope=scope,
                    route="fallback",
                ):
                    continue
                if self._failed(
                    state,
                    stage=STAGE_LIVE_EXPLORATION,
                    scope=scope,
                    route="live",
                ):
                    return (
                        build_exact_spider_fallback_action(
                            adapter_id=self.adapter_id,
                            frontier_digest=state.frontier_digest,
                            request=request,
                            workflow=self.workflow,
                            failed_live_assessment=(
                                self._live_failure_assessment(
                                    state,
                                    stage=STAGE_LIVE_EXPLORATION,
                                    scope=scope,
                                )
                            ),
                        ),
                    )
                return (self._live_action(state, request),)

            memo, live_candidate, hint = exploration
            checked = self._checked_candidate(state, ordinal)
            if checked is None:
                action_kind, request = self._candidate_request(
                    ordinal=ordinal,
                    memo=memo,
                    live_candidate=live_candidate,
                    hint=hint,
                )
                route = "promotion" if live_candidate is not None else "bounded-dfs"
                if not self._failed(
                    state, stage=request.stage, scope=scope, route=route
                ):
                    return (
                        build_exact_spider_component_action(
                            adapter_id=self.adapter_id,
                            frontier_digest=state.frontier_digest,
                            request=request,
                            action_kind=action_kind,
                            store=self.store,
                            workflow=self.workflow,
                            finder_identity_digest=(
                                self.plan.finder_implementation_digest
                                if action_kind == BOUNDED_DFS_ACTION_KIND
                                else None
                            ),
                            max_dfs_wall_time_ms=(
                                self.plan.max_dfs_wall_time_ms
                                if action_kind == BOUNDED_DFS_ACTION_KIND
                                else None
                            ),
                        ),
                    )

                refinement_request = self._refinement_request(state, ordinal)
                if refinement_request is None:
                    continue
                refinement = self._exploration_handoff(
                    state, ordinal, refinement=True
                )
                if refinement is None:
                    if self._failed(
                        state,
                        stage=STAGE_LIVE_EXPLORATION,
                        scope=scope,
                        route="refinement",
                    ):
                        continue
                    return (self._live_action(state, refinement_request),)

                refinement_memo, refinement_candidate, refinement_hint = refinement
                # A second deterministic slice is legal only when the causal
                # refinement supplied genuinely new checked traversal guidance.
                if refinement_candidate is None:
                    if refinement_hint is None:
                        continue
                    if self._dfs_same_route(ordinal, refinement_hint, hint):
                        continue
                action_kind, request = self._candidate_request(
                    ordinal=ordinal,
                    memo=refinement_memo,
                    live_candidate=refinement_candidate,
                    hint=refinement_hint,
                )
                route = (
                    "promotion-refinement"
                    if refinement_candidate is not None
                    else "bounded-dfs-refinement"
                )
                if self._failed(
                    state, stage=request.stage, scope=scope, route=route
                ):
                    continue
                return (
                    build_exact_spider_component_action(
                        adapter_id=self.adapter_id,
                        frontier_digest=state.frontier_digest,
                        request=request,
                        action_kind=action_kind,
                        store=self.store,
                        workflow=self.workflow,
                        finder_identity_digest=(
                            self.plan.finder_implementation_digest
                            if action_kind == BOUNDED_DFS_ACTION_KIND
                            else None
                        ),
                        max_dfs_wall_time_ms=(
                            self.plan.max_dfs_wall_time_ms
                            if action_kind == BOUNDED_DFS_ACTION_KIND
                            else None
                        ),
                    ),
                )

            candidate, _, route = checked
            goal_artifact = self._artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_GOAL,
                leaf_ordinal=ordinal,
            )
            if goal_artifact is None:
                if self._failed(
                    state,
                    stage=STAGE_LEAN_LEAF,
                    scope=scope,
                    route="preparation",
                ):
                    continue
                request = self._lean_preparation_request(
                    ordinal=ordinal, candidate=candidate, route=route
                )
                return (
                    build_exact_spider_component_action(
                        adapter_id=self.adapter_id,
                        frontier_digest=state.frontier_digest,
                        request=request,
                        action_kind=LEAN_PREPARATION_ACTION_KIND,
                        store=self.store,
                        workflow=self.workflow,
                    ),
                )
            if self._failed(
                state,
                stage=STAGE_LEAN_EXECUTION,
                scope=scope,
                route="generic-lean",
            ):
                continue
            goal = LeanGoal.from_bytes(self.store.get(goal_artifact.payload_digest))
            return (
                build_exact_spider_lean_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal=goal,
                ),
            )

        # A failed leaf route is local to that independent finite instance.
        # Explore the remaining leaves, but never assemble a partial batch.
        if any(
            self._artifact(
                state,
                stage=STAGE_LEAN_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=ordinal,
            )
            is None
            for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
        ):
            if self._root_inconclusive_assessment(state) is not None or self._failed(
                state,
                stage=STAGE_ROOT_INCONCLUSIVE,
                scope=BATCH_SCOPE,
                route="deterministic-summary",
            ):
                return ()
            summary = self._inconclusive_summary_action(state)
            if summary is None:
                _fail(
                    "exact-spider incomplete batch has neither a successor nor "
                    "a complete terminal inventory"
                )
            return (summary,)

        assembly_receipt = self._artifact(
            state,
            stage=STAGE_ASSEMBLY_EXECUTION,
            role=ROLE_RECEIPT,
            leaf_ordinal=None,
        )
        if assembly_receipt is None:
            assembly_goal = self._artifact(
                state,
                stage=STAGE_THREE_LEAF_ASSEMBLY,
                role=ROLE_GOAL,
                leaf_ordinal=None,
            )
            if assembly_goal is None:
                if self._failed(
                    state,
                    stage=STAGE_THREE_LEAF_ASSEMBLY,
                    scope=BATCH_SCOPE,
                    route="preparation",
                ):
                    return ()
                request = self._assembly_preparation_request(state)
                return (
                    build_exact_spider_component_action(
                        adapter_id=self.adapter_id,
                        frontier_digest=state.frontier_digest,
                        request=request,
                        action_kind=ASSEMBLY_ACTION_KIND,
                        store=self.store,
                        workflow=self.workflow,
                    ),
                )
            if self._failed(
                state,
                stage=STAGE_ASSEMBLY_EXECUTION,
                scope=BATCH_SCOPE,
                route="generic-lean",
            ):
                return ()
            goal = LeanGoal.from_bytes(self.store.get(assembly_goal.payload_digest))
            return (
                build_exact_spider_lean_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal=goal,
                ),
            )

        skeptic = self._artifact(
            state,
            stage=STAGE_SKEPTIC,
            role=ROLE_REPORT,
            leaf_ordinal=None,
        )
        if skeptic is None:
            request = self._skeptic_request(state)
            if self._failed(
                state,
                stage=STAGE_SKEPTIC,
                scope=BATCH_SCOPE,
                route="fallback",
            ):
                return ()
            if self._failed(
                state,
                stage=STAGE_SKEPTIC,
                scope=BATCH_SCOPE,
                route="live",
            ):
                return (
                    build_exact_spider_fallback_action(
                        adapter_id=self.adapter_id,
                        frontier_digest=state.frontier_digest,
                        request=request,
                        workflow=self.workflow,
                        failed_live_assessment=self._live_failure_assessment(
                            state,
                            stage=STAGE_SKEPTIC,
                            scope=BATCH_SCOPE,
                        ),
                    ),
                )
            return (self._live_action(state, request),)

        if self._artifact(
            state,
            stage=STAGE_FINAL_AUDIT,
            role=ROLE_REPORT,
            leaf_ordinal=None,
        ) is not None or self._failed(
            state,
            stage=STAGE_FINAL_AUDIT,
            scope=BATCH_SCOPE,
            route="deterministic-audit",
        ):
            return ()
        request = self._final_audit_request(state, skeptic)
        return (
            build_exact_spider_component_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                request=request,
                action_kind=FINAL_AUDIT_ACTION_KIND,
                store=self.store,
                workflow=self.workflow,
            ),
        )

    @staticmethod
    def _valid(attempt: CheckedResearchAttempt) -> bool:
        return (
            attempt.submission is not None
            and attempt.check_result is not None
            and attempt.check_result.verdict
            is ResearchCheckVerdict.VALID_CANDIDATE
        )

    def _claim(self, claim_digest: str) -> Claim:
        if claim_digest == self.seed.root_claim.claim_digest:
            return self.seed.root_claim
        matches = tuple(
            claim
            for claim in self.seed.instance_claims
            if claim.claim_digest == claim_digest
        )
        if len(matches) != 1:
            _fail("exact-spider stage names another subject claim")
        return matches[0]

    def _make_artifact(
        self,
        *,
        payload_digest: str,
        media_type: str,
        kind: str,
        claim: Claim,
        attempt: CheckedResearchAttempt,
        parents: tuple[str, ...],
        stage: str,
        role: str,
        leaf_ordinal: int | None,
        source: str,
    ) -> Artifact:
        return Artifact(
            payload_digest=payload_digest,
            kind=kind,
            problem_version=claim.problem_version,
            domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=_sorted_digests(parents),
            declared_trust_requirements={
                "authority_effect": "none",
                "classification": "exact-finite-research-poc",
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "leaf_ordinal": leaf_ordinal,
                "plan_payload_digest": self.plan.payload_digest,
                "role": role,
                "source": source,
                "stage": stage,
                "workflow_payload_digest": self.workflow.payload_digest,
            },
            media_type=media_type,
        ).with_digest()

    @staticmethod
    def _delta(
        attempt: CheckedResearchAttempt,
        *,
        artifacts: tuple[Artifact, ...] = (),
        edges: tuple[EvidenceEdge, ...] = (),
        assessments: tuple[ResearchAssessment, ...] = (),
        observations: tuple[str, ...] = (),
        new_blobs: tuple[ResearchOutputBlob, ...] = (),
    ) -> DerivedResearchDelta:
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=check_digest,
            artifacts=_sorted_records(artifacts, "artifact_digest"),
            claims=(),
            edges=_sorted_records(edges, "edge_digest"),
            assessments=_sorted_records(assessments, "assessment_digest"),
            opaque_observation_digests=_sorted_digests(observations),
        ).with_digest()
        return DerivedResearchDelta(
            delta,
            tuple(sorted(new_blobs, key=lambda blob: blob.payload_digest)),
        )

    def _failure_delta(
        self,
        attempt: CheckedResearchAttempt,
        *,
        subject_claim_digest: str,
        stage: str,
        scope: str,
        route: str,
        diagnostic_suffix: str = "",
    ) -> DerivedResearchDelta:
        observations = (
            ()
            if attempt.submission is None
            else _sorted_digests(
                tuple(output.payload_digest for output in attempt.submission.outputs)
            )
        )
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        kind = (
            ResearchAssessmentKind.REJECTED
            if attempt.check_result is not None
            and attempt.check_result.verdict
            is ResearchCheckVerdict.INVALID_CANDIDATE
            else ResearchAssessmentKind.INCONCLUSIVE
        )
        diagnostic = self._failure_diagnostic(stage, scope, route)
        if diagnostic_suffix:
            diagnostic = f"{diagnostic}:{diagnostic_suffix}"
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=subject_claim_digest,
            check_result_digest=check_digest,
            kind=kind,
            evidence_artifact_digests=(),
            observation_payload_digests=observations,
            diagnostic=diagnostic,
        ).with_digest()
        return self._delta(
            attempt,
            assessments=(assessment,),
            observations=observations,
        )

    def _exact_attempt_inputs(
        self,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> dict[str, bytes]:
        if type(attempt) is not CheckedResearchAttempt:
            _fail("exact-spider checked attempt has another type")
        attempt.__post_init__()
        if attempt.action.binding.adapter_id != self.adapter_id:
            _fail("exact-spider attempt is routed to another adapter")
        required = {
            attempt.action.envelope.target_digest,
            *attempt.action.envelope.context_digests,
        }
        if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
            _fail("exact-spider attempt inputs differ from its exact action")
        result = dict(resolved_inputs)
        for digest, payload in result.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest:
                _fail("exact-spider attempt input bytes changed")
        return result

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        self._require_state(state, None)
        inputs = self._exact_attempt_inputs(attempt, resolved_inputs)
        kind = attempt.action.binding.action_kind
        if kind in {
            EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
            EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND,
        }:
            return self._derive_live(state, attempt, inputs)
        if kind in _FALLBACK_ACTIONS:
            return self._derive_fallback(state, attempt, inputs)
        if kind in {PROMOTION_ACTION_KIND, BOUNDED_DFS_ACTION_KIND}:
            return self._derive_candidate(state, attempt, inputs)
        if kind in {LEAN_PREPARATION_ACTION_KIND, ASSEMBLY_ACTION_KIND}:
            return self._derive_preparation(state, attempt, inputs)
        if kind == LEAN_CHECK_ACTION_KIND:
            return self._derive_lean(state, attempt, inputs)
        if kind == EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND:
            return self._derive_inconclusive_summary(state, attempt, inputs)
        if kind == FINAL_AUDIT_ACTION_KIND:
            return self._derive_final_audit(state, attempt, inputs)
        _fail(f"exact-spider action kind {kind!r} is unsupported")

    def _derive_live(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = ExactSpiderBatchStageRequest.from_bytes(
            inputs[attempt.action.envelope.target_digest]
        )
        if request.stage == STAGE_LIVE_EXPLORATION:
            ordinal = LEAF_SCOPES.index(request.scope)
            initial = self._exploration_request(ordinal)
            refinement = self._refinement_request(state, ordinal)
            if request == initial:
                canonical = initial
                provenance_stage = STAGE_LIVE_EXPLORATION
                live_route = "live"
                is_refinement = False
            elif refinement is not None and request == refinement:
                canonical = refinement
                provenance_stage = STAGE_LIVE_REFINEMENT
                live_route = "refinement"
                is_refinement = True
            else:
                _fail("exact-spider live request differs from campaign state")
            retained = self._artifact(
                state,
                stage=provenance_stage,
                role=ROLE_MEMO,
                leaf_ordinal=ordinal,
            )
            scope = request.scope
            subject = self.seed.instance_claims[ordinal].claim_digest
        elif request.stage == STAGE_SKEPTIC:
            ordinal = None
            canonical = self._skeptic_request(state)
            retained = self._artifact(
                state,
                stage=STAGE_SKEPTIC,
                role=ROLE_REPORT,
                leaf_ordinal=None,
            )
            scope = BATCH_SCOPE
            subject = self.seed.root_claim.claim_digest
            provenance_stage = STAGE_SKEPTIC
            live_route = "live"
            is_refinement = False
        else:
            _fail("exact-spider live attempt has another stage")
        if request != canonical or retained is not None:
            _fail("exact-spider live request differs from campaign state")
        expected = self._live_action(state, request)
        if not _same_route(attempt.action, expected):
            _fail("exact-spider live attempt differs from its proposal")
        if self._failed(
            state, stage=request.stage, scope=scope, route=live_route
        ):
            _fail("exact-spider live route was already attempted")
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=subject,
                stage=request.stage,
                scope=scope,
                route=live_route,
            )
        assert attempt.submission is not None and attempt.check_result is not None
        checked = set(attempt.check_result.checked_output_digests)
        if any(
            output.payload_digest not in checked
            for output in attempt.submission.outputs
        ):
            _fail("exact-spider live checker did not bind every retained output")
        if (
            len(attempt.submission.outputs) < 2
            or attempt.submission.outputs[-1].media_type
            != CODEX_RUN_OBSERVATION_MEDIA_TYPE
        ):
            _fail("exact-spider live output inventory changed")
        observations = _sorted_digests(
            tuple(output.payload_digest for output in attempt.submission.outputs)
        )
        if request.stage == STAGE_SKEPTIC:
            reports = tuple(
                output
                for output in attempt.submission.outputs
                if output.media_type == SKEPTIC_REPORT_MEDIA_TYPE
            )
            if len(reports) != 1:
                _fail("exact-spider live skeptic report inventory changed")
            report = ExactSpiderSkepticReport.from_bytes(reports[0].payload)
            report.require_for(request)
            assembly = self._required_artifact(
                state,
                stage=STAGE_ASSEMBLY_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=None,
            )
            claim = self.seed.root_claim
            artifact = self._make_artifact(
                payload_digest=reports[0].payload_digest,
                media_type=SKEPTIC_REPORT_MEDIA_TYPE,
                kind=EXACT_SPIDER_SKEPTIC_REPORT_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(assembly.artifact_digest,),
                stage=STAGE_SKEPTIC,
                role=ROLE_REPORT,
                leaf_ordinal=None,
                source="live-structured-skeptic-report",
            )
            assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=claim.claim_digest,
                check_result_digest=attempt.check_result.check_digest,
                kind=ResearchAssessmentKind.INCONCLUSIVE,
                evidence_artifact_digests=(),
                observation_payload_digests=observations,
                diagnostic=(
                    "authority-inert live skeptic report retained with "
                    f"{report.disposition} disposition"
                ),
            ).with_digest()
            return self._delta(
                attempt,
                artifacts=(artifact,),
                assessments=(assessment,),
                observations=observations,
            )

        assert ordinal is not None
        memo_outputs = tuple(
            output
            for output in attempt.submission.outputs
            if output.media_type == EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE
        )
        candidate_outputs = tuple(
            output
            for output in attempt.submission.outputs
            if output.media_type == EXACT_SPIDER_CODEX_CANDIDATE_MEDIA_TYPE
        )
        hint_outputs = tuple(
            output
            for output in attempt.submission.outputs
            if output.media_type == EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE
        )
        if (
            len(memo_outputs) != 1
            or len(candidate_outputs) > 1
            or len(hint_outputs) > 1
            or (candidate_outputs and hint_outputs)
        ):
            _fail("exact-spider exploration output inventory changed")
        memo = ExactSpiderExplorationMemo.from_bytes(memo_outputs[0].payload)
        memo.require_for(request, self.workflow)
        candidate_output = None if not candidate_outputs else candidate_outputs[0]
        hint_output = None if not hint_outputs else hint_outputs[0]
        if candidate_output is None:
            if memo.candidate_certificate_payload_digest is not None:
                _fail("exact-spider exploration memo names a missing candidate")
        else:
            GracefulLabelingCertificate.from_bytes(candidate_output.payload)
            if memo.candidate_certificate_payload_digest != candidate_output.payload_digest:
                _fail("exact-spider exploration memo names another candidate")
        hint_record: ExactSpiderNearLabelingHint | None = None
        if hint_output is None:
            if memo.near_labeling_hint_payload_digest is not None:
                _fail("exact-spider exploration memo names a missing hint")
        else:
            hint_record = ExactSpiderNearLabelingHint.from_bytes(hint_output.payload)
            hint_record.require_for(
                request,
                self.workflow,
                self.frozen_package.manifest.instances[ordinal],
            )
            if memo.near_labeling_hint_payload_digest != hint_output.payload_digest:
                _fail("exact-spider exploration memo names another hint")
        claim = self.seed.instance_claims[ordinal]
        terminal_refinement = False
        if is_refinement:
            initial = self._exploration_handoff(state, ordinal)
            progress = self._dfs_progress(state, ordinal)
            if initial is None or progress is None:
                _fail("exact-spider refinement output lost its causal inputs")
            initial_memo, _, initial_hint = initial
            memo_parents = tuple(
                artifact.artifact_digest
                for artifact in (initial_memo, initial_hint)
                if artifact is not None
            )
            terminal_refinement = candidate_output is None and (
                hint_record is None
                or self._dfs_same_route(ordinal, hint_record, initial_hint)
            )
        else:
            memo_parents = (
                self.seed.instance_artifacts[ordinal].artifact_digest,
            )
        memo_artifact = self._make_artifact(
            payload_digest=memo_outputs[0].payload_digest,
            media_type=EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE,
            kind=EXACT_SPIDER_EXPLORATION_MEMO_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=memo_parents,
            stage=provenance_stage,
            role=ROLE_MEMO,
            leaf_ordinal=ordinal,
            source=(
                "causal-live-refinement-memo"
                if is_refinement
                else "live-exploration-memo"
            ),
        )
        artifacts: tuple[Artifact, ...] = (memo_artifact,)
        if candidate_output is not None:
            candidate_artifact = self._make_artifact(
                payload_digest=candidate_output.payload_digest,
                media_type=CANDIDATE_MEDIA_TYPE,
                kind=EXACT_SPIDER_LIVE_CANDIDATE_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(memo_artifact.artifact_digest,),
                stage=provenance_stage,
                role=ROLE_LIVE_CANDIDATE,
                leaf_ordinal=ordinal,
                source=(
                    "causal-refinement-dual-checked-candidate"
                    if is_refinement
                    else "live-dual-checked-candidate"
                ),
            )
            artifacts = (memo_artifact, candidate_artifact)
        elif hint_output is not None:
            hint_artifact = self._make_artifact(
                payload_digest=hint_output.payload_digest,
                media_type=EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE,
                kind=EXACT_SPIDER_NEAR_LABELING_HINT_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(memo_artifact.artifact_digest,),
                stage=provenance_stage,
                role=ROLE_NEAR_LABELING_HINT,
                leaf_ordinal=ordinal,
                source=(
                    "causal-refinement-checked-search-guidance"
                    if is_refinement
                    else "live-checked-search-guidance"
                ),
            )
            artifacts = (memo_artifact, hint_artifact)
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=observations,
            diagnostic=(
                self._failure_diagnostic(
                    STAGE_LIVE_EXPLORATION,
                    scope,
                    "refinement",
                )
                + ":no-new-route"
                if terminal_refinement
                else "authority-inert causal exact leaf refinement retained"
                if is_refinement
                else "authority-inert exact leaf exploration retained"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=artifacts,
            assessments=(assessment,),
            observations=observations,
        )

    def _derive_fallback(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = ExactSpiderBatchStageRequest.from_bytes(
            inputs[attempt.action.envelope.target_digest]
        )
        if request.stage == STAGE_LIVE_EXPLORATION:
            ordinal = LEAF_SCOPES.index(request.scope)
            canonical = self._exploration_request(ordinal)
            subject = self.seed.instance_claims[ordinal].claim_digest
            role = ROLE_MEMO
            scope = request.scope
        elif request.stage == STAGE_SKEPTIC:
            ordinal = None
            canonical = self._skeptic_request(state)
            subject = self.seed.root_claim.claim_digest
            role = ROLE_REPORT
            scope = BATCH_SCOPE
        else:
            _fail("exact-spider fallback attempt has another stage")
        if request != canonical or self._artifact(
            state,
            stage=request.stage,
            role=role,
            leaf_ordinal=ordinal,
        ) is not None:
            _fail("exact-spider fallback request differs from campaign state")
        expected = build_exact_spider_fallback_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            workflow=self.workflow,
            failed_live_assessment=self._live_failure_assessment(
                state, stage=request.stage, scope=scope
            ),
        )
        if not _same_route(attempt.action, expected):
            _fail("exact-spider fallback attempt differs from its proposal")
        if not self._failed(
            state, stage=request.stage, scope=scope, route="live"
        ):
            _fail("exact-spider fallback precedes its failed live route")
        if self._failed(
            state, stage=request.stage, scope=scope, route="fallback"
        ):
            _fail("exact-spider fallback route was already attempted")
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=subject,
                stage=request.stage,
                scope=scope,
                route="fallback",
            )
        assert attempt.submission is not None and attempt.check_result is not None
        if (
            len(attempt.submission.outputs) != 1
            or attempt.submission.outputs[0].payload_digest
            not in attempt.check_result.checked_output_digests
        ):
            _fail("exact-spider fallback checked output inventory changed")
        output = attempt.submission.outputs[0]
        claim = self._claim(subject)
        if request.stage == STAGE_LIVE_EXPLORATION:
            memo = ExactSpiderExplorationMemo.from_bytes(output.payload)
            memo.require_for(request, self.workflow)
            if (
                memo.candidate_certificate_payload_digest is not None
                or memo.near_labeling_hint_payload_digest is not None
            ):
                _fail("exact-spider exploration fallback cannot name live outputs")
            parent = self.seed.instance_artifacts[ordinal].artifact_digest  # type: ignore[index]
            artifact = self._make_artifact(
                payload_digest=output.payload_digest,
                media_type=EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE,
                kind=EXACT_SPIDER_EXPLORATION_MEMO_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(parent,),
                stage=STAGE_LIVE_EXPLORATION,
                role=ROLE_MEMO,
                leaf_ordinal=ordinal,
                source="deterministic-exploration-fallback",
            )
        else:
            report = ExactSpiderSkepticReport.from_bytes(output.payload)
            report.require_for(request)
            if report.disposition != SKEPTIC_DISPOSITION_BLOCKED:
                _fail("exact-spider skeptic fallback cannot clear readiness")
            assembly = self._required_artifact(
                state,
                stage=STAGE_ASSEMBLY_EXECUTION,
                role=ROLE_RECEIPT,
                leaf_ordinal=None,
            )
            artifact = self._make_artifact(
                payload_digest=output.payload_digest,
                media_type=SKEPTIC_REPORT_MEDIA_TYPE,
                kind=EXACT_SPIDER_SKEPTIC_REPORT_ARTIFACT_KIND,
                claim=claim,
                attempt=attempt,
                parents=(assembly.artifact_digest,),
                stage=STAGE_SKEPTIC,
                role=ROLE_REPORT,
                leaf_ordinal=None,
                source="deterministic-blocked-skeptic-fallback",
            )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                f"authority-inert deterministic {request.stage} fallback retained"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )

    def _derive_candidate(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = ExactSpiderBatchStageRequest.from_bytes(
            inputs[attempt.action.envelope.target_digest]
        )
        ordinal = LEAF_SCOPES.index(request.scope)
        if self._checked_candidate(state, ordinal) is not None:
            _fail("exact-spider candidate route was already retained")
        initial = self._exploration_handoff(state, ordinal)
        if initial is None:
            _fail("exact-spider candidate route lacks exploration handoff")
        possible: list[
            tuple[bool, Artifact, Artifact | None, Artifact | None, str, ExactSpiderBatchStageRequest]
        ] = []
        for is_refinement, exploration in (
            (False, initial),
            (True, self._exploration_handoff(state, ordinal, refinement=True)),
        ):
            if exploration is None:
                continue
            memo_value, candidate_value, hint_value = exploration
            if is_refinement and candidate_value is None:
                initial_hint = initial[2]
                if hint_value is None:
                    continue
                if self._dfs_same_route(ordinal, hint_value, initial_hint):
                    continue
            kind_value, request_value = self._candidate_request(
                ordinal=ordinal,
                memo=memo_value,
                live_candidate=candidate_value,
                hint=hint_value,
            )
            if (
                request == request_value
                and attempt.action.binding.action_kind == kind_value
            ):
                possible.append(
                    (
                        is_refinement,
                        memo_value,
                        candidate_value,
                        hint_value,
                        kind_value,
                        request_value,
                    )
                )
        if len(possible) != 1:
            _fail("exact-spider candidate request differs from campaign state")
        (
            is_refinement,
            memo,
            live_candidate,
            hint,
            action_kind,
            canonical,
        ) = possible[0]
        expected = build_exact_spider_component_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            action_kind=action_kind,
            store=self.store,
            workflow=self.workflow,
            finder_identity_digest=(
                self.plan.finder_implementation_digest
                if action_kind == BOUNDED_DFS_ACTION_KIND
                else None
            ),
            max_dfs_wall_time_ms=(
                self.plan.max_dfs_wall_time_ms
                if action_kind == BOUNDED_DFS_ACTION_KIND
                else None
            ),
        )
        if not _same_route(attempt.action, expected):
            _fail("exact-spider candidate attempt differs from its proposal")
        route_name = (
            ("promotion-refinement" if is_refinement else "promotion")
            if live_candidate is not None
            else (
                "bounded-dfs-refinement" if is_refinement else "bounded-dfs"
            )
        )
        if self._failed(
            state, stage=request.stage, scope=request.scope, route=route_name
        ):
            _fail("exact-spider candidate route was already attempted")
        if not self._valid(attempt):
            if (
                action_kind == BOUNDED_DFS_ACTION_KIND
                and attempt.check_result is not None
                and attempt.check_result.verdict
                is ResearchCheckVerdict.INCONCLUSIVE
                and attempt.submission is not None
                and len(attempt.submission.outputs) == 1
                and attempt.submission.outputs[0].media_type
                == DFS_OBSERVATION_MEDIA_TYPE
            ):
                output = attempt.submission.outputs[0]
                if output.payload_digest not in (
                    attempt.check_result.checked_output_digests
                ):
                    _fail("exact-spider DFS checker did not bind its progress")
                observation = ExactSpiderDFSObservation.from_bytes(output.payload)
                expected_hint_digest = (
                    None if hint is None else hint.payload_digest
                )
                if (
                    observation.request_payload_digest != request.payload_digest
                    or observation.manifest_payload_digest
                    != self.frozen_package.manifest.payload_digest
                    or observation.workflow_payload_digest
                    != self.workflow.payload_digest
                    or observation.leaf_ordinal != ordinal
                    or observation.instance_payload_digest
                    != self.frozen_package.manifest.instances[ordinal].payload_digest
                    or observation.exploration_memo_payload_digest
                    != memo.payload_digest
                    or observation.near_labeling_hint_payload_digest
                    != expected_hint_digest
                ):
                    _fail("exact-spider DFS progress differs from its exact route")
                return self._failure_delta(
                    attempt,
                    subject_claim_digest=request.subject_claim_digest,
                    stage=request.stage,
                    scope=request.scope,
                    route=route_name,
                    diagnostic_suffix=f"honest-{observation.status}",
                )
            return self._failure_delta(
                attempt,
                subject_claim_digest=request.subject_claim_digest,
                stage=request.stage,
                scope=request.scope,
                route=route_name,
            )
        assert attempt.submission is not None and attempt.check_result is not None
        by_media = {output.media_type: output for output in attempt.submission.outputs}
        if (
            len(by_media) != 3
            or set(by_media)
            != {
                CANDIDATE_MEDIA_TYPE,
                CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE,
                CANDIDATE_ROUTE_MEDIA_TYPE,
            }
            or any(
                output.payload_digest
                not in attempt.check_result.checked_output_digests
                for output in attempt.submission.outputs
            )
        ):
            _fail("exact-spider positive candidate output inventory changed")
        candidate_output = by_media[CANDIDATE_MEDIA_TYPE]
        check_output = by_media[CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE]
        route_output = by_media[CANDIDATE_ROUTE_MEDIA_TYPE]
        candidate = GracefulLabelingCertificate.from_bytes(candidate_output.payload)
        check_receipt = ExactSpiderCandidateCheckReceipt.from_bytes(
            check_output.payload
        )
        route = ExactSpiderCandidateRoute.from_bytes(route_output.payload)
        route.require_matches(self.workflow)
        if (
            route.leaf_ordinal != ordinal
            or route.candidate_payload_digest != candidate.payload_digest
            or route.route_receipt_payload_digest != check_receipt.payload_digest
            or check_receipt.candidate_payload_digest != candidate.payload_digest
        ):
            _fail("exact-spider positive candidate outputs were cross-spliced")
        if live_candidate is not None and (
            candidate_output.payload_digest != live_candidate.payload_digest
            or candidate_output.payload != self.store.get(live_candidate.payload_digest)
        ):
            _fail("exact-spider promotion changed live candidate bytes")
        claim = self.seed.instance_claims[ordinal]
        parent = (
            live_candidate.artifact_digest
            if live_candidate is not None
            else (
                hint.artifact_digest if hint is not None else memo.artifact_digest
            )
        )
        candidate_artifact = self._make_artifact(
            payload_digest=candidate_output.payload_digest,
            media_type=CANDIDATE_MEDIA_TYPE,
            kind=EXACT_SPIDER_CANDIDATE_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(parent,),
            stage=STAGE_CHECKED_CANDIDATE,
            role=ROLE_CANDIDATE,
            leaf_ordinal=ordinal,
            source=(
                (
                    "byte-identical-causal-refinement-candidate-promotion"
                    if is_refinement
                    else "byte-identical-live-candidate-promotion"
                )
                if live_candidate is not None
                else (
                    "causal-refinement-guided-dfs-dual-check"
                    if is_refinement
                    else "precommitted-bounded-dfs-dual-check"
                )
            ),
        )
        check_artifact = self._make_artifact(
            payload_digest=check_output.payload_digest,
            media_type=CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE,
            kind=EXACT_SPIDER_CANDIDATE_CHECK_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(candidate_artifact.artifact_digest,),
            stage=STAGE_CHECKED_CANDIDATE,
            role=ROLE_CANDIDATE_CHECK_RECEIPT,
            leaf_ordinal=ordinal,
            source="primary-and-independent-verifier-receipt",
        )
        route_artifact = self._make_artifact(
            payload_digest=route_output.payload_digest,
            media_type=CANDIDATE_ROUTE_MEDIA_TYPE,
            kind=EXACT_SPIDER_CANDIDATE_ROUTE_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(check_artifact.artifact_digest,),
            stage=STAGE_CHECKED_CANDIDATE,
            role=ROLE_ROUTE,
            leaf_ordinal=ordinal,
            source="exact-candidate-route",
        )
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(candidate_artifact.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(candidate_artifact.artifact_digest,),
            observation_payload_digests=_sorted_digests(
                tuple(output.payload_digest for output in attempt.submission.outputs)
            ),
            diagnostic="exact finite candidate passed both executable verifiers",
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(candidate_artifact, check_artifact, route_artifact),
            edges=(edge,),
            assessments=(assessment,),
            observations=_sorted_digests(
                tuple(output.payload_digest for output in attempt.submission.outputs)
            ),
        )

    def _derive_preparation(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = ExactSpiderBatchStageRequest.from_bytes(
            inputs[attempt.action.envelope.target_digest]
        )
        action_kind = attempt.action.binding.action_kind
        if action_kind == LEAN_PREPARATION_ACTION_KIND:
            ordinal = LEAF_SCOPES.index(request.scope)
            checked = self._checked_candidate(state, ordinal)
            if checked is None:
                _fail("exact-spider Lean preparation lacks checked candidate")
            candidate, _, route = checked
            canonical = self._lean_preparation_request(
                ordinal=ordinal, candidate=candidate, route=route
            )
            stage = STAGE_LEAN_LEAF
            scope = request.scope
            claim = self.seed.instance_claims[ordinal]
            parents = (candidate.artifact_digest, route.artifact_digest)
        elif action_kind == ASSEMBLY_ACTION_KIND:
            ordinal = None
            canonical = self._assembly_preparation_request(state)
            stage = STAGE_THREE_LEAF_ASSEMBLY
            scope = BATCH_SCOPE
            claim = self.seed.root_claim
            parents = tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_EXECUTION,
                    role=ROLE_RECEIPT,
                    leaf_ordinal=index,
                ).artifact_digest
                for index in range(EXACT_SPIDER_BATCH_SIZE)
            )
        else:
            _fail("exact-spider preparation received another action kind")
        if request != canonical or self._artifact(
            state, stage=stage, role=ROLE_GOAL, leaf_ordinal=ordinal
        ) is not None:
            _fail("exact-spider preparation request differs from campaign state")
        expected = build_exact_spider_component_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            action_kind=action_kind,
            store=self.store,
            workflow=self.workflow,
        )
        if not _same_route(attempt.action, expected):
            _fail("exact-spider preparation attempt differs from its proposal")
        if self._failed(
            state, stage=stage, scope=scope, route="preparation"
        ):
            _fail("exact-spider preparation route was already attempted")
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=claim.claim_digest,
                stage=stage,
                scope=scope,
                route="preparation",
            )
        assert attempt.submission is not None and attempt.check_result is not None
        if tuple(output.media_type for output in attempt.submission.outputs) != (
            LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
            LEAN_GOAL_MEDIA_TYPE,
        ):
            _fail("exact-spider preparation transport output order changed")
        source_output, goal_output = attempt.submission.outputs
        if any(
            output.payload_digest not in attempt.check_result.checked_output_digests
            for output in attempt.submission.outputs
        ):
            _fail("exact-spider preparation outputs were not checker-approved")
        goal = LeanGoal.from_bytes(goal_output.payload)
        if source_output.payload_digest != goal.source_payload_digest:
            _fail("exact-spider preparation source archive was not transported")
        source_artifact = self._make_artifact(
            payload_digest=source_output.payload_digest,
            media_type=LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
            kind=EXACT_SPIDER_LEAN_SOURCE_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=parents,
            stage=stage,
            role=ROLE_SOURCE,
            leaf_ordinal=ordinal,
            source="deterministic-package-bound-lean-rendering",
        )
        goal_artifact = self._make_artifact(
            payload_digest=goal_output.payload_digest,
            media_type=LEAN_GOAL_MEDIA_TYPE,
            kind=EXACT_SPIDER_LEAN_GOAL_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(source_artifact.artifact_digest,),
            stage=stage,
            role=ROLE_GOAL,
            leaf_ordinal=ordinal,
            source="transport-complete-sealed-lean-goal",
        )
        observations = _sorted_digests(
            tuple(output.payload_digest for output in attempt.submission.outputs)
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=observations,
            diagnostic="exact Lean source archive and goal prepared for execution",
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(source_artifact, goal_artifact),
            assessments=(assessment,),
            observations=observations,
        )

    def _goal_artifact_for_attempt(
        self, state: ResearchStateView, goal_digest: str
    ) -> tuple[Artifact, int | None]:
        matches: list[tuple[Artifact, int | None]] = []
        for ordinal in range(EXACT_SPIDER_BATCH_SIZE):
            artifact = self._artifact(
                state,
                stage=STAGE_LEAN_LEAF,
                role=ROLE_GOAL,
                leaf_ordinal=ordinal,
            )
            if artifact is not None and artifact.payload_digest == goal_digest:
                matches.append((artifact, ordinal))
        assembly = self._artifact(
            state,
            stage=STAGE_THREE_LEAF_ASSEMBLY,
            role=ROLE_GOAL,
            leaf_ordinal=None,
        )
        if assembly is not None and assembly.payload_digest == goal_digest:
            matches.append((assembly, None))
        if len(matches) != 1:
            _fail("exact-spider Lean attempt goal is absent or ambiguous")
        return matches[0]

    def _derive_lean(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        goal = LeanGoal.from_bytes(inputs[attempt.action.envelope.target_digest])
        goal_artifact, ordinal = self._goal_artifact_for_attempt(
            state, goal.payload_digest
        )
        expected = build_exact_spider_lean_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            goal=goal,
        )
        if not _same_route(attempt.action, expected):
            _fail("exact-spider Lean attempt differs from its proposal")
        stage = STAGE_ASSEMBLY_EXECUTION if ordinal is None else STAGE_LEAN_EXECUTION
        scope = BATCH_SCOPE if ordinal is None else LEAF_SCOPES[ordinal]
        claim = self.seed.root_claim if ordinal is None else self.seed.instance_claims[ordinal]
        if self._artifact(
            state, stage=stage, role=ROLE_RECEIPT, leaf_ordinal=ordinal
        ) is not None:
            _fail("exact-spider checked Lean receipt was already retained")
        if self._failed(
            state, stage=stage, scope=scope, route="generic-lean"
        ):
            _fail("exact-spider generic Lean route was already attempted")
        if not self._valid(attempt):
            return self._failure_delta(
                attempt,
                subject_claim_digest=claim.claim_digest,
                stage=stage,
                scope=scope,
                route="generic-lean",
            )
        assert attempt.submission is not None and attempt.check_result is not None
        if tuple(output.media_type for output in attempt.submission.outputs) != (
            LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
            LEAN_STDOUT_MEDIA_TYPE,
            LEAN_STDERR_MEDIA_TYPE,
        ):
            _fail("exact-spider generic Lean output inventory changed")
        observation_output = attempt.submission.outputs[0]
        observation = LeanCheckObservation.from_bytes(observation_output.payload)
        observation.require_for(goal)
        if (
            observation.result != "pass"
            or observation_output.payload_digest
            not in attempt.check_result.checked_output_digests
            or attempt.action.binding.checker_identity_digest
            != deterministic_lean_checker_identity()
        ):
            _fail("exact-spider generic Lean observation did not pass exactly")
        raw_outcome = RawResearchCheckOutcome(
            attempt.check_result.verdict,
            attempt.check_result.checked_output_digests,
            attempt.check_result.reason_codes,
        )
        if ordinal is None:
            routes = tuple(
                ExactSpiderCandidateRoute.from_bytes(
                    self.store.get(
                        self._required_artifact(
                            state,
                            stage=STAGE_CHECKED_CANDIDATE,
                            role=ROLE_ROUTE,
                            leaf_ordinal=index,
                        ).payload_digest
                    )
                )
                for index in range(EXACT_SPIDER_BATCH_SIZE)
            )
            certificates = tuple(
                GracefulLabelingCertificate.from_bytes(
                    self.store.get(
                        self._required_artifact(
                            state,
                            stage=STAGE_CHECKED_CANDIDATE,
                            role=ROLE_CANDIDATE,
                            leaf_ordinal=index,
                        ).payload_digest
                    )
                )
                for index in range(EXACT_SPIDER_BATCH_SIZE)
            )
            support_digests = tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_EXECUTION,
                    role=ROLE_RECEIPT,
                    leaf_ordinal=index,
                ).payload_digest
                for index in range(EXACT_SPIDER_BATCH_SIZE)
            )
            parent_artifacts = tuple(
                self._required_artifact(
                    state,
                    stage=STAGE_LEAN_EXECUTION,
                    role=ROLE_RECEIPT,
                    leaf_ordinal=index,
                ).artifact_digest
                for index in range(EXACT_SPIDER_BATCH_SIZE)
            )
            receipt_scope = BATCH_SCOPE
        else:
            route_artifact = self._required_artifact(
                state,
                stage=STAGE_CHECKED_CANDIDATE,
                role=ROLE_ROUTE,
                leaf_ordinal=ordinal,
            )
            candidate_artifact = self._required_artifact(
                state,
                stage=STAGE_CHECKED_CANDIDATE,
                role=ROLE_CANDIDATE,
                leaf_ordinal=ordinal,
            )
            routes = (
                ExactSpiderCandidateRoute.from_bytes(
                    self.store.get(route_artifact.payload_digest)
                ),
            )
            certificates = (
                GracefulLabelingCertificate.from_bytes(
                    self.store.get(candidate_artifact.payload_digest)
                ),
            )
            support_digests = ()
            parent_artifacts = (
                route_artifact.artifact_digest,
                candidate_artifact.artifact_digest,
            )
            receipt_scope = LEAF_SCOPES[ordinal]
        receipt = ExactSpiderCheckedLeanReceipt.from_valid_check(
            manifest=self.frozen_package.manifest,
            workflow=self.workflow,
            scope=receipt_scope,
            candidate_routes=routes,
            certificates=certificates,
            lean_goal=goal,
            lean_observation=observation,
            generic_checker_identity_digest=(
                attempt.action.binding.checker_identity_digest
            ),
            generic_outcome=raw_outcome,
            supporting_leaf_receipt_payload_digests=support_digests,
        )
        receipt_blob = ResearchOutputBlob.capture(
            CHECKED_LEAN_RECEIPT_MEDIA_TYPE, receipt.to_bytes()
        )
        observation_artifact = self._make_artifact(
            payload_digest=observation_output.payload_digest,
            media_type=LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
            kind=EXACT_SPIDER_LEAN_OBSERVATION_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(goal_artifact.artifact_digest,),
            stage=stage,
            role=ROLE_OBSERVATION,
            leaf_ordinal=ordinal,
            source="generic-sealed-lean-replay",
        )
        receipt_artifact = self._make_artifact(
            payload_digest=receipt_blob.payload_digest,
            media_type=CHECKED_LEAN_RECEIPT_MEDIA_TYPE,
            kind=EXACT_SPIDER_LEAN_RECEIPT_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(observation_artifact.artifact_digest, *parent_artifacts),
            stage=stage,
            role=ROLE_RECEIPT,
            leaf_ordinal=ordinal,
            source="coordinator-bound-generic-valid-lean-receipt",
        )
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(observation_artifact.artifact_digest,),
        ).with_digest()
        observations = _sorted_digests(
            tuple(output.payload_digest for output in attempt.submission.outputs)
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=(
                ResearchAssessmentKind.EMPIRICALLY_SUPPORTED
                if ordinal is None
                else ResearchAssessmentKind.CHECKED_INSTANCE
            ),
            evidence_artifact_digests=(observation_artifact.artifact_digest,),
            observation_payload_digests=observations,
            diagnostic=(
                "exact three-leaf conjunction passed sealed Lean replay"
                if ordinal is None
                else "exact finite leaf passed sealed Lean replay"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(observation_artifact, receipt_artifact),
            edges=(edge,),
            assessments=(assessment,),
            observations=observations,
            new_blobs=(receipt_blob,),
        )

    def _derive_inconclusive_summary(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = ExactSpiderInconclusiveSummaryRequest.from_bytes(
            inputs[attempt.action.envelope.target_digest]
        )
        expected = self._inconclusive_summary_action(state)
        if expected is None or not _same_route(attempt.action, expected):
            _fail("exact-spider inconclusive summary differs from campaign state")
        if (
            self._root_inconclusive_assessment(state) is not None
            or self._failed(
                state,
                stage=STAGE_ROOT_INCONCLUSIVE,
                scope=BATCH_SCOPE,
                route="deterministic-summary",
            )
        ):
            _fail("exact-spider inconclusive summary was already attempted")

        output = None
        report = None
        if (
            attempt.submission is not None
            and attempt.check_result is not None
            and attempt.check_result.verdict
            is ResearchCheckVerdict.INCONCLUSIVE
            and len(attempt.submission.outputs) == 1
            and attempt.submission.outputs[0].media_type
            == EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE
        ):
            output = attempt.submission.outputs[0]
            report = ExactSpiderInconclusiveSummaryReport.from_bytes(output.payload)
            report.require_for(request)
        if (
            output is None
            or report is None
            or attempt.check_result is None
            or output.payload_digest
            not in attempt.check_result.checked_output_digests
        ):
            return self._failure_delta(
                attempt,
                subject_claim_digest=self.seed.root_claim.claim_digest,
                stage=STAGE_ROOT_INCONCLUSIVE,
                scope=BATCH_SCOPE,
                route="deterministic-summary",
            )

        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.seed.root_claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON,
        ).with_digest()
        return self._delta(
            attempt,
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )

    def _derive_final_audit(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        request = ExactSpiderFinalAuditRequest.from_bytes(
            inputs[attempt.action.envelope.target_digest]
        )
        skeptic = self._required_artifact(
            state,
            stage=STAGE_SKEPTIC,
            role=ROLE_REPORT,
            leaf_ordinal=None,
        )
        if request != self._final_audit_request(state, skeptic):
            _fail("exact-spider final audit request differs from campaign state")
        expected = build_exact_spider_component_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
            action_kind=FINAL_AUDIT_ACTION_KIND,
            store=self.store,
            workflow=self.workflow,
        )
        if not _same_route(attempt.action, expected):
            _fail("exact-spider final audit attempt differs from its proposal")
        if self._artifact(
            state,
            stage=STAGE_FINAL_AUDIT,
            role=ROLE_REPORT,
            leaf_ordinal=None,
        ) is not None or self._failed(
            state,
            stage=STAGE_FINAL_AUDIT,
            scope=BATCH_SCOPE,
            route="deterministic-audit",
        ):
            _fail("exact-spider final audit was already completed")
        output = None
        report = None
        if (
            attempt.submission is not None
            and attempt.check_result is not None
            and attempt.check_result.verdict
            in {
                ResearchCheckVerdict.VALID_CANDIDATE,
                ResearchCheckVerdict.INCONCLUSIVE,
            }
        ):
            if (
                len(attempt.submission.outputs) != 1
                or attempt.submission.outputs[0].media_type
                != FINAL_AUDIT_REPORT_MEDIA_TYPE
            ):
                _fail("exact-spider final audit output inventory changed")
            output = attempt.submission.outputs[0]
            report = ExactSpiderFinalAuditReport.from_bytes(output.payload)
            skeptic_report = ExactSpiderSkepticReport.from_bytes(
                self.store.get(skeptic.payload_digest)
            )
            report.require_for(request, skeptic_report)
        if not self._valid(attempt):
            # A blocked skeptic intentionally makes the deterministic checker
            # inconclusive while still returning a fully replayed audit report.
            if (
                attempt.check_result is not None
                and attempt.check_result.verdict
                is ResearchCheckVerdict.INCONCLUSIVE
                and output is not None
                and report is not None
                and report.result == "inconclusive"
                and output.payload_digest
                in attempt.check_result.checked_output_digests
            ):
                assessment = ResearchAssessment(
                    action_digest=attempt.action.binding.action_digest,
                    subject_claim_digest=self.seed.root_claim.claim_digest,
                    check_result_digest=attempt.check_result.check_digest,
                    kind=ResearchAssessmentKind.INCONCLUSIVE,
                    evidence_artifact_digests=(),
                    observation_payload_digests=(output.payload_digest,),
                    diagnostic=self._failure_diagnostic(
                        STAGE_FINAL_AUDIT,
                        BATCH_SCOPE,
                        "deterministic-audit",
                    )
                    + ":skeptic-blocked",
                ).with_digest()
                return self._delta(
                    attempt,
                    assessments=(assessment,),
                    observations=(output.payload_digest,),
                )
            return self._failure_delta(
                attempt,
                subject_claim_digest=self.seed.root_claim.claim_digest,
                stage=STAGE_FINAL_AUDIT,
                scope=BATCH_SCOPE,
                route="deterministic-audit",
            )
        assert (
            attempt.submission is not None
            and attempt.check_result is not None
            and output is not None
            and report is not None
        )
        if (
            report.result != "pass"
            or report.skeptic_disposition != SKEPTIC_DISPOSITION_CLEAR
            or output.payload_digest
            not in attempt.check_result.checked_output_digests
        ):
            _fail("exact-spider valid final audit is not skeptic-clear and passing")
        assembly = self._required_artifact(
            state,
            stage=STAGE_ASSEMBLY_EXECUTION,
            role=ROLE_RECEIPT,
            leaf_ordinal=None,
        )
        claim = self.seed.root_claim
        artifact = self._make_artifact(
            payload_digest=output.payload_digest,
            media_type=FINAL_AUDIT_REPORT_MEDIA_TYPE,
            kind=EXACT_SPIDER_FINAL_AUDIT_ARTIFACT_KIND,
            claim=claim,
            attempt=attempt,
            parents=(skeptic.artifact_digest, assembly.artifact_digest),
            stage=STAGE_FINAL_AUDIT,
            role=ROLE_REPORT,
            leaf_ordinal=None,
            source="deterministic-exact-finite-formal-chain-audit",
        )
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.READY_FOR_CERTIFICATION,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                "all three frozen candidates, Lean leaves, assembly, and a "
                "clear skeptic report passed the authority-inert final audit"
            ),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )


__all__ = [
    "ASSEMBLY_ACTION_KIND",
    "BOUNDED_DFS_ACTION_KIND",
    "EXACT_SPIDER_CANDIDATE_ARTIFACT_KIND",
    "EXACT_SPIDER_CANDIDATE_CHECK_ARTIFACT_KIND",
    "EXACT_SPIDER_CANDIDATE_ROUTE_ARTIFACT_KIND",
    "EXACT_SPIDER_EXPLORATION_MEMO_ARTIFACT_KIND",
    "EXACT_SPIDER_FALLBACK_CAUSE_MEDIA_TYPE",
    "EXACT_SPIDER_FINAL_AUDIT_ARTIFACT_KIND",
    "EXACT_SPIDER_LEAN_GOAL_ARTIFACT_KIND",
    "EXACT_SPIDER_LEAN_OBSERVATION_ARTIFACT_KIND",
    "EXACT_SPIDER_LEAN_RECEIPT_ARTIFACT_KIND",
    "EXACT_SPIDER_LEAN_SOURCE_ARTIFACT_KIND",
    "EXACT_SPIDER_LIVE_CANDIDATE_ARTIFACT_KIND",
    "EXACT_SPIDER_SKEPTIC_REPORT_ARTIFACT_KIND",
    "EXPLORATION_FALLBACK_ACTION_KIND",
    "FINAL_AUDIT_ACTION_KIND",
    "LEAN_PREPARATION_ACTION_KIND",
    "PROMOTION_ACTION_KIND",
    "ROLE_CANDIDATE",
    "ROLE_CANDIDATE_CHECK_RECEIPT",
    "ROLE_GOAL",
    "ROLE_LIVE_CANDIDATE",
    "ROLE_MEMO",
    "ROLE_OBSERVATION",
    "ROLE_RECEIPT",
    "ROLE_REPORT",
    "ROLE_ROUTE",
    "ROLE_SOURCE",
    "SKEPTIC_FALLBACK_ACTION_KIND",
    "STAGE_ASSEMBLY_EXECUTION",
    "STAGE_CHECKED_CANDIDATE",
    "STAGE_FINAL_AUDIT",
    "STAGE_LEAN_EXECUTION",
    "ExactSpiderBatchCampaignAdapterError",
    "ExactSpiderBatchFallbackChecker",
    "ExactSpiderBatchFallbackWorker",
    "ExactSpiderBatchResearchCampaignAdapter",
    "build_exact_spider_component_action",
    "build_exact_spider_fallback_action",
]
