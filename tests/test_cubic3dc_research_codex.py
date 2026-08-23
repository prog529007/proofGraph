from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CodexCliResearchExecutor,
    CodexRunObservation,
)
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.models import ProposedResearchAction, ResearchCheckVerdict
from proofgraph_research.strategy import (
    CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION,
    RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
    ResearchStrategySelection,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
)

from proofgraph_cubic3dc.instances import FROZEN_MANIFEST, graph_for_house_of_graphs_id
from proofgraph_cubic3dc.models import (
    EXACT_EDGE_COUNT,
    EXACT_HOG_IDS,
    ThreeDecompositionCertificate,
)
from proofgraph_cubic3dc.search import find_three_decomposition
from proofgraph_cubic3dc_research.lean import (
    CUBIC3DC_ALLOWED_AXIOMS,
    Cubic3DCLeanObservation,
    build_cubic3dc_lean_base_archive,
    checked_leaf_receipt,
    prepare_assembly_lean_goal,
    prepare_leaf_lean_goal,
)
from proofgraph_cubic3dc_research.codex import (
    CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH,
    CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE,
    CUBIC3DC_CODEX_IMPLEMENTATION_PROFILE,
    CUBIC3DC_CODEX_OUTPUT_PATH,
    CUBIC3DC_CODEX_OUTPUT_ROLE,
    CUBIC3DC_CODEX_PROMPT_PROFILE,
    CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH,
    CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE,
    CUBIC3DC_CODEX_SOURCE_CLOSURE_PROFILE,
    CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH,
    CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE,
    Cubic3DCCodexStageChecker,
    Cubic3DCLiveCodexExecutorFactory,
    build_cubic3dc_codex_stage_action,
    cubic3dc_codex_implementation_identity,
    cubic3dc_codex_output_role_specs,
)
from proofgraph_cubic3dc_research.components import (
    CERTIFICATE_MEDIA_TYPE,
    EXPLORE_ACTION_KIND,
    SKEPTIC_ACTION_KIND,
    SKEPTIC_REPORT_MEDIA_TYPE,
    STAGE_MEMO_MEDIA_TYPE,
)
from proofgraph_cubic3dc_research.wire import (
    CAMPAIGN_SCOPE,
    CUBIC3DC_STAGE_MEMO_TYPE,
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
    Cubic3DCSkepticReport,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    scope_for_hog_id,
)


ADAPTER_ID = "proofgraph.cubic3dc.research.codex-test.v1"
MODEL = "gpt-5.6-cubic3dc-test"
FRONTIER = sha256_digest(b"cubic3dc-codex-frontier")
BOUNDARY_DIGEST = sha256_digest(b"cubic3dc-test-live-boundary")
BOUNDARY_PROFILE = (
    f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{BOUNDARY_DIGEST}"
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _exploration() -> tuple[ProposedResearchAction, dict[str, bytes]]:
    house_of_graphs_id = EXACT_HOG_IDS[0]
    graph = graph_for_house_of_graphs_id(house_of_graphs_id)
    request = Cubic3DCStageRequest(
        stage=STAGE_EXPLORATION,
        scope=scope_for_hog_id(house_of_graphs_id),
        subject_claim_digest=_digest("exploration-subject"),
        ordered_input_digests=(
            FROZEN_MANIFEST.payload_digest,
            graph.payload_digest,
        ),
    )
    action = build_cubic3dc_codex_stage_action(
        adapter_id=ADAPTER_ID,
        frontier_digest=FRONTIER,
        request=request,
        model=MODEL,
        boundary_manifest_digest=BOUNDARY_DIGEST,
        boundary_profile=BOUNDARY_PROFILE,
    )
    return action, {
        request.payload_digest: request.to_bytes(),
        FROZEN_MANIFEST.payload_digest: FROZEN_MANIFEST.to_bytes(),
        graph.payload_digest: graph.to_bytes(),
    }


@lru_cache(maxsize=1)
def _skeptic() -> tuple[ProposedResearchAction, dict[str, bytes]]:
    with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-skeptic-") as root:
        store = FilesystemContentAddressedStore(Path(root) / "store")
        store.put(
            FROZEN_MANIFEST.to_bytes(),
            expected_id=FROZEN_MANIFEST.payload_digest,
        )
        base_digest = store.put(
            build_cubic3dc_lean_base_archive(Path("cubic3dc_lean_pack"))
        )
        empty_digest = store.put(b"")
        exploration_memos = []
        graphs = []
        certificates = []
        leaf_goals = []
        leaf_observations = []
        leaf_receipts = []
        for house_of_graphs_id in EXACT_HOG_IDS:
            graph = graph_for_house_of_graphs_id(house_of_graphs_id)
            store.put(graph.to_bytes(), expected_id=graph.payload_digest)
            exploration_request = Cubic3DCStageRequest(
                stage=STAGE_EXPLORATION,
                scope=scope_for_hog_id(house_of_graphs_id),
                subject_claim_digest=_digest(
                    f"skeptic-leaf-subject-{house_of_graphs_id}"
                ),
                ordered_input_digests=(
                    FROZEN_MANIFEST.payload_digest,
                    graph.payload_digest,
                ),
            )
            certificate = find_three_decomposition(graph)
            assert certificate is not None
            store.put(
                certificate.to_bytes(), expected_id=certificate.payload_digest
            )
            memo = Cubic3DCStageMemo.for_request(
                exploration_request,
                body=f"exploration memo for {house_of_graphs_id}",
                candidate_certificate_payload_digest=(
                    certificate.payload_digest
                ),
            )
            store.put(memo.to_bytes(), expected_id=memo.payload_digest)
            goal = prepare_leaf_lean_goal(
                store,
                base_project_payload_digest=base_digest,
                task_claim_digest=exploration_request.subject_claim_digest,
                house_of_graphs_id=house_of_graphs_id,
                certificate=certificate,
            )
            observation = Cubic3DCLeanObservation(
                goal_payload_digest=goal.payload_digest,
                theorem_name=goal.theorem_name,
                candidate_source_payload_digest=(
                    goal.candidate_source_payload_digest
                ),
                source_archive_payload_digest=goal.source_archive_payload_digest,
                support_source_payload_digests=(),
                support_observation_payload_digests=(),
                support_receipt_payload_digests=(),
                result="pass",
                raw_exit_status="succeeded",
                raw_exit_code=0,
                wall_time_ms=1,
                stdout_payload_digest=empty_digest,
                stdout_size_bytes=0,
                stderr_payload_digest=empty_digest,
                stderr_size_bytes=0,
                reported_axiom_surface=CUBIC3DC_ALLOWED_AXIOMS,
                escape_hatch_tokens=(),
            )
            store.put(
                observation.to_bytes(), expected_id=observation.payload_digest
            )
            receipt = checked_leaf_receipt(store, goal, observation)
            exploration_memos.append(memo)
            graphs.append(graph)
            certificates.append(certificate)
            leaf_goals.append(goal)
            leaf_observations.append(observation)
            leaf_receipts.append(receipt)

        leaf_receipt_digests = tuple(
            item.payload_digest for item in leaf_receipts
        )
        assembly_goal = prepare_assembly_lean_goal(
            store,
            task_claim_digest=_digest("skeptic-subject"),
            checked_leaf_receipt_payload_digests=leaf_receipt_digests,
        )
        assembly_observation = Cubic3DCLeanObservation(
            goal_payload_digest=assembly_goal.payload_digest,
            theorem_name=assembly_goal.theorem_name,
            candidate_source_payload_digest=(
                assembly_goal.candidate_source_payload_digest
            ),
            source_archive_payload_digest=(
                assembly_goal.source_archive_payload_digest
            ),
            support_source_payload_digests=(
                assembly_goal.support_source_payload_digests
            ),
            support_observation_payload_digests=(
                assembly_goal.support_observation_payload_digests
            ),
            support_receipt_payload_digests=(
                assembly_goal.support_receipt_payload_digests
            ),
            result="pass",
            raw_exit_status="succeeded",
            raw_exit_code=0,
            wall_time_ms=1,
            stdout_payload_digest=empty_digest,
            stdout_size_bytes=0,
            stderr_payload_digest=empty_digest,
            stderr_size_bytes=0,
            reported_axiom_surface=CUBIC3DC_ALLOWED_AXIOMS,
            escape_hatch_tokens=(),
        )
        store.put(
            assembly_observation.to_bytes(),
            expected_id=assembly_observation.payload_digest,
        )
        ordered = (
            FROZEN_MANIFEST.payload_digest,
            *(item.payload_digest for item in exploration_memos),
            *(item.payload_digest for item in graphs),
            *(item.payload_digest for item in certificates),
            base_digest,
            *(item.candidate_source_payload_digest for item in leaf_goals),
            *(item.payload_digest for item in leaf_goals),
            *(item.payload_digest for item in leaf_observations),
            *leaf_receipt_digests,
            assembly_goal.candidate_source_payload_digest,
            assembly_goal.payload_digest,
            assembly_observation.payload_digest,
        )
        request = Cubic3DCStageRequest(
            stage=STAGE_SKEPTIC,
            scope=CAMPAIGN_SCOPE,
            subject_claim_digest=_digest("skeptic-subject"),
            ordered_input_digests=ordered,
        )
        action = build_cubic3dc_codex_stage_action(
            adapter_id=ADAPTER_ID,
            frontier_digest=FRONTIER,
            request=request,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
        )
        return action, {
            request.payload_digest: request.to_bytes(),
            **{digest: store.get(digest) for digest in ordered},
        }


def _candidate(action: ProposedResearchAction) -> ThreeDecompositionCertificate:
    request = Cubic3DCStageRequest.from_bytes(action.new_input_blobs[0].payload)
    if request.stage != STAGE_EXPLORATION:
        raise AssertionError("only exploration has a candidate certificate")
    graph = graph_for_house_of_graphs_id(EXACT_HOG_IDS[0])
    assert graph.payload_digest == request.ordered_input_digests[1]
    candidate = find_three_decomposition(graph)
    assert candidate is not None
    return candidate


def _memo(
    action: ProposedResearchAction,
    *,
    candidate_payload: bytes | None = None,
) -> Cubic3DCStageMemo:
    request = Cubic3DCStageRequest.from_bytes(action.new_input_blobs[0].payload)
    if request.stage != STAGE_EXPLORATION:
        raise AssertionError("only exploration emits a stage memo")
    return Cubic3DCStageMemo.for_request(
        request,
        body=(
            "Mathematical research memo with an explicit decomposition route, "
            "failure modes, and cited-source placeholders."
        ),
        candidate_certificate_payload_digest=(
            sha256_digest(candidate_payload)
            if candidate_payload is not None
            else None
        ),
    )


def _strategy_selection() -> ResearchStrategySelection:
    return ResearchStrategySelection(
        recipe_id=CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION
    )


def _skeptic_report(
    action: ProposedResearchAction,
    *,
    disposition: str = SKEPTIC_DISPOSITION_CLEAR,
    blocking_issues: tuple[str, ...] = (),
) -> Cubic3DCSkepticReport:
    request = Cubic3DCStageRequest.from_bytes(action.new_input_blobs[0].payload)
    if request.stage != STAGE_SKEPTIC:
        raise AssertionError("only skepticism emits a skeptic report")
    return Cubic3DCSkepticReport.for_request(
        request,
        disposition=disposition,
        blocking_issues=blocking_issues,
        body=(
            "Exact skeptical review of all proof-bearing inputs, including "
            "certificate semantics, Lean receipts, and campaign assembly."
        ),
    )


def _telemetry(
    payloads: tuple[bytes, ...],
    *,
    status: str = "succeeded",
) -> CodexWorkerTelemetry:
    succeeded = status == "succeeded"
    return CodexWorkerTelemetry(
        status=status,
        diagnostic="" if succeeded else "fake process failure",
        exit_code=0 if succeeded else 7,
        wall_time_ms=23,
        timed_out=False,
        limit_exceeded=None,
        stdout_bytes=17,
        stderr_bytes=0,
        event_count=3,
        tool_calls=2,
        network_requests=1,
        output_files=len(payloads) if succeeded else 0,
        output_bytes=sum(len(payload) for payload in payloads) if succeeded else 0,
        input_tokens=10,
        cached_input_tokens=0,
        output_tokens=5,
        reasoning_output_tokens=2,
    )


def _result(
    action: ProposedResearchAction,
    *,
    candidate_payload: bytes | None = None,
    memo_payload: bytes | None = None,
    strategy_payload: bytes | None = None,
    skeptic_report_payload: bytes | None = None,
    skeptic_disposition: str = SKEPTIC_DISPOSITION_CLEAR,
    skeptic_blocking_issues: tuple[str, ...] = (),
    artifact_target: str = "memo",
    artifact_path: str | None = None,
    artifact_role: str | None = None,
    artifact_media: str | None = None,
    artifact_payload: bytes | None = None,
) -> CodexWorkerResult:
    request = Cubic3DCStageRequest.from_bytes(action.new_input_blobs[0].payload)
    if request.stage == STAGE_EXPLORATION:
        candidate = (
            _candidate(action).to_bytes()
            if candidate_payload is None
            else candidate_payload
        )
        memo = (
            _memo(action, candidate_payload=candidate).to_bytes()
            if memo_payload is None
            else memo_payload
        )
        strategy = (
            _strategy_selection().to_bytes()
            if strategy_payload is None
            else strategy_payload
        )
        output_records = (
            (
                CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH,
                CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE,
                CERTIFICATE_MEDIA_TYPE,
                candidate,
                "candidate",
            ),
            (
                CUBIC3DC_CODEX_OUTPUT_PATH,
                CUBIC3DC_CODEX_OUTPUT_ROLE,
                STAGE_MEMO_MEDIA_TYPE,
                memo,
                "memo",
            ),
            (
                CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH,
                CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE,
                RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
                strategy,
                "strategy",
            ),
        )
    else:
        report = (
            _skeptic_report(
                action,
                disposition=skeptic_disposition,
                blocking_issues=skeptic_blocking_issues,
            ).to_bytes()
            if skeptic_report_payload is None
            else skeptic_report_payload
        )
        output_records = (
            (
                CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH,
                CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE,
                SKEPTIC_REPORT_MEDIA_TYPE,
                report,
                "report",
            ),
        )
    retained = tuple(
        CodexRetainedArtifact.capture(
            (
                artifact_path
                if label == artifact_target and artifact_path is not None
                else f"outputs/{path}"
            ),
            (
                artifact_role
                if label == artifact_target and artifact_role is not None
                else role
            ),
            (
                artifact_media
                if label == artifact_target and artifact_media is not None
                else media
            ),
            (
                artifact_payload
                if label == artifact_target and artifact_payload is not None
                else payload
            ),
        )
        for path, role, media, payload, label in output_records
    )
    outputs = tuple(
        (media, payload)
        for _path, _role, media, payload, _label in output_records
    )
    payloads = tuple(
        payload
        for _path, _role, _media, payload, _label in output_records
    )
    return CodexWorkerResult(
        outputs=outputs,
        retained_artifacts=retained,
        telemetry=_telemetry(payloads),
        invocation_argv=("codex", "exec", "--model", MODEL, "-"),
    )


class _FakeBoundary:
    def __init__(self, result: CodexWorkerResult) -> None:
        self.result = result

    def run(self, _envelope, _resolved_inputs):  # type: ignore[no-untyped-def]
        return self.result


def _execute(
    action: ProposedResearchAction,
    resolved: dict[str, bytes],
    result: CodexWorkerResult,
):  # type: ignore[no-untyped-def]
    checker = Cubic3DCCodexStageChecker(
        action,
        model=MODEL,
        boundary_manifest_digest=BOUNDARY_DIGEST,
        boundary_profile=BOUNDARY_PROFILE,
    )
    with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-codex-") as root:
        executor = CodexCliResearchExecutor(
            _FakeBoundary(result),
            worker_identity_digest=action.binding.worker_identity_digest,
            store=FilesystemContentAddressedStore(Path(root) / "store"),
            checkers={action.binding.checker_identity_digest: checker},
        )
        return checker, executor.execute(action, resolved)


class Cubic3DCCodexActionTests(unittest.TestCase):
    def test_action_is_live_research_enabled_and_identity_bound(self) -> None:
        exploration, _resolved = _exploration()
        skeptic, _skeptic_resolved = _skeptic()
        self.assertEqual(
            CUBIC3DC_CODEX_PROMPT_PROFILE,
            "proofgraph.cubic3dc.research/live-causal-stage-prompt@7",
        )
        self.assertEqual(
            CUBIC3DC_CODEX_IMPLEMENTATION_PROFILE,
            "proofgraph.cubic3dc.research/live-codex-stage-implementation@7",
        )
        self.assertEqual(
            CUBIC3DC_CODEX_SOURCE_CLOSURE_PROFILE,
            "proofgraph.cubic3dc.research/live-codex-source-closure@7",
        )
        expected_tools = tuple(
            sorted(
                (CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL)
            )
        )

        for action, action_kind, stage, output_blobs in (
            (exploration, EXPLORE_ACTION_KIND, STAGE_EXPLORATION, 4),
            (skeptic, SKEPTIC_ACTION_KIND, STAGE_SKEPTIC, 2),
        ):
            with self.subTest(stage=stage):
                self.assertEqual(action.binding.action_kind, action_kind)
                self.assertEqual(
                    action.envelope.budget.max_output_blobs,
                    output_blobs,
                )
                self.assertEqual(
                    action.envelope.budget.max_total_output_bytes,
                    output_blobs * 1024 * 1024,
                )
                self.assertEqual(
                    action.envelope.tool_policy.allowed_tool_ids,
                    expected_tools,
                )
                self.assertEqual(action.envelope.network_policy.mode, "unrestricted")
                self.assertIn(
                    CUBIC3DC_CODEX_PROMPT_PROFILE,
                    action.envelope.instruction,
                )
                self.assertIn("inputs/target.bin", action.envelope.instruction)
                self.assertIn("ensure_ascii=False", action.envelope.instruction)
                self.assertIn(
                    "Internet research is enabled",
                    action.envelope.instruction,
                )
                self.assertIn(
                    "substantive mathematical research",
                    action.envelope.instruction,
                )
                if stage == STAGE_EXPLORATION:
                    self.assertIn(
                        CUBIC3DC_CODEX_OUTPUT_PATH,
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "candidate_certificate_payload_digest",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH,
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "edge_colors to a JSON array",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "edge_colors must never be a compact JSON string",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        f"exactly {EXACT_EDGE_COUNT} elements for this graph",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "one-character strings 'G', 'R', or 'B'",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "type(parsed_certificate['edge_colors']) is list",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "its length equals len(graph['edges'])",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "body to exactly one nonempty JSON string",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "body must not be a JSON object or array",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "isinstance(parsed_memo['body'], str)",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH,
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "witness_material_included to false",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "select exactly one recipe_id and no parameters",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "only in the quarantined stage memo",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION,
                        action.envelope.instruction,
                    )
                else:
                    self.assertIn(
                        CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH,
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "disposition to 'clear' if and only if",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "disposition to 'blocked' if and only if",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "body to exactly one nonempty JSON string",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "body must not be a JSON object or array",
                        action.envelope.instruction,
                    )
                    self.assertIn(
                        "isinstance(parsed_report['body'], str)",
                        action.envelope.instruction,
                    )

        exploration_specs = cubic3dc_codex_output_role_specs(STAGE_EXPLORATION)
        skeptic_specs = cubic3dc_codex_output_role_specs(STAGE_SKEPTIC)
        self.assertEqual(
            tuple(item.role for item in exploration_specs),
            (
                CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE,
                CUBIC3DC_CODEX_OUTPUT_ROLE,
                CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE,
            ),
        )
        self.assertEqual(
            tuple(item.role for item in skeptic_specs),
            (CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE,),
        )
        self.assertTrue(
            all(
                (item.min_count, item.max_count) == (1, 1)
                for item in (*exploration_specs, *skeptic_specs)
            )
        )
        identity = cubic3dc_codex_implementation_identity(
            stage=STAGE_EXPLORATION,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
        )
        other_digest = sha256_digest(b"another-boundary")
        other = cubic3dc_codex_implementation_identity(
            stage=STAGE_EXPLORATION,
            model=MODEL,
            boundary_manifest_digest=other_digest,
            boundary_profile=(
                f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{other_digest}"
            ),
        )
        self.assertNotEqual(identity, other)

    def test_factory_reconstructs_both_exact_tasks_from_cas_bytes(self) -> None:
        for action, resolved in (_exploration(), _skeptic()):
            with self.subTest(action_kind=action.binding.action_kind):
                cas_only = ProposedResearchAction(
                    action.binding,
                    action.envelope,
                    (),
                )
                request = Cubic3DCLiveCodexExecutorFactory._request_for_action(
                    cas_only,
                    resolved,
                    model=MODEL,
                    boundary_manifest_digest=BOUNDARY_DIGEST,
                    boundary_profile=BOUNDARY_PROFILE,
                )
                self.assertEqual(request.payload_digest, action.envelope.target_digest)


class Cubic3DCCodexFakeBoundaryTests(unittest.TestCase):
    def test_exploration_candidate_and_skeptic_report_are_exactly_bound(self) -> None:
        for action, resolved in (_exploration(), _skeptic()):
            with self.subTest(action_kind=action.binding.action_kind):
                _checker, attempt = _execute(action, resolved, _result(action))
                self.assertIsNotNone(attempt.submission)
                self.assertIsNotNone(attempt.check_result)
                assert attempt.submission is not None
                assert attempt.check_result is not None
                expected_outputs = (
                    4
                    if action.binding.action_kind == EXPLORE_ACTION_KIND
                    else 2
                )
                self.assertEqual(
                    len(attempt.submission.outputs),
                    expected_outputs,
                )
                self.assertEqual(
                    attempt.submission.outputs[-1].media_type,
                    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
                )
                self.assertIs(
                    attempt.check_result.verdict,
                    ResearchCheckVerdict.VALID_CANDIDATE,
                )
                self.assertEqual(
                    attempt.check_result.reason_codes,
                    ("cubic3dc-codex-stage-output-bound",),
                )
                model_outputs = attempt.submission.outputs[:-1]
                if action.binding.action_kind == EXPLORE_ACTION_KIND:
                    by_media = {item.media_type: item for item in model_outputs}
                    memo = Cubic3DCStageMemo.from_bytes(
                        by_media[STAGE_MEMO_MEDIA_TYPE].payload
                    )
                    self.assertEqual(
                        memo.candidate_certificate_payload_digest,
                        by_media[CERTIFICATE_MEDIA_TYPE].payload_digest,
                    )
                    ResearchStrategySelection.from_bytes(
                        by_media[RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE].payload
                    )
                else:
                    report = Cubic3DCSkepticReport.from_bytes(
                        model_outputs[0].payload
                    )
                    skeptic_request = Cubic3DCStageRequest.from_bytes(
                        resolved[action.envelope.target_digest]
                    )
                    report.require_for(skeptic_request)
                    self.assertEqual(
                        report.disposition,
                        SKEPTIC_DISPOSITION_CLEAR,
                    )
                    self.assertEqual(report.blocking_issues, ())

    def test_live_skeptic_accepts_blocked_as_a_bound_gate_result(self) -> None:
        action, resolved = _skeptic()
        _checker, attempt = _execute(
            action,
            resolved,
            _result(
                action,
                skeptic_disposition=SKEPTIC_DISPOSITION_BLOCKED,
                skeptic_blocking_issues=(
                    "The assembly claim retains an unresolved semantic gap.",
                ),
            ),
        )
        assert attempt.submission is not None
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        report = Cubic3DCSkepticReport.from_bytes(
            attempt.submission.outputs[0].payload
        )
        self.assertEqual(report.disposition, SKEPTIC_DISPOSITION_BLOCKED)
        self.assertEqual(len(report.blocking_issues), 1)

    def test_live_skeptic_rejects_legacy_memo_and_malformed_report(self) -> None:
        action, resolved = _skeptic()
        request = Cubic3DCStageRequest.from_bytes(
            resolved[action.envelope.target_digest]
        )
        legacy_memo = canonical_json_bytes(
            {
                "authoritative_status_created": False,
                "authority_effect": "none",
                "body": "Legacy free-text skepticism cannot gate certification.",
                "candidate_certificate_payload_digest": None,
                "closure_created": False,
                "ordered_input_digests": list(request.ordered_input_digests),
                "request_payload_digest": request.payload_digest,
                "result_kind": "skeptic-memo",
                "schema_version": 2,
                "scope": request.scope,
                "stage": request.stage,
                "subject_claim_digest": request.subject_claim_digest,
                "type": CUBIC3DC_STAGE_MEMO_TYPE,
                "universal_claim_created": False,
            }
        )
        malformed = _skeptic_report(action).to_dict()
        malformed["blocking_issues"] = [
            "A clear disposition cannot retain a blocking issue."
        ]
        wrong_binding = _skeptic_report(action).to_dict()
        wrong_binding["request_payload_digest"] = _digest(
            "another skeptic request"
        )
        for payload in (
            legacy_memo,
            canonical_json_bytes(malformed),
            canonical_json_bytes(wrong_binding),
        ):
            with self.subTest(payload=payload):
                _checker, attempt = _execute(
                    action,
                    resolved,
                    _result(action, skeptic_report_payload=payload),
                )
                assert attempt.check_result is not None
                self.assertIs(
                    attempt.check_result.verdict,
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                )

    def test_live_skeptic_rejects_cross_spliced_receipt_inventory(self) -> None:
        action, resolved = _skeptic()
        request = Cubic3DCStageRequest.from_bytes(
            resolved[action.envelope.target_digest]
        )
        ordered = list(request.ordered_input_digests)
        ordered[20], ordered[21] = ordered[21], ordered[20]
        swapped_request = replace(
            request, ordered_input_digests=tuple(ordered)
        )
        swapped_action = build_cubic3dc_codex_stage_action(
            adapter_id=ADAPTER_ID,
            frontier_digest=FRONTIER,
            request=swapped_request,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
        )
        swapped_inputs = {
            digest: payload
            for digest, payload in resolved.items()
            if digest != request.payload_digest
        }
        swapped_inputs[swapped_request.payload_digest] = (
            swapped_request.to_bytes()
        )
        _checker, attempt = _execute(
            swapped_action,
            swapped_inputs,
            _result(swapped_action),
        )
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_worker_failure_and_omitted_resource_output_are_inconclusive(self) -> None:
        action, resolved = _exploration()
        failed = CodexWorkerResult(
            outputs=(),
            retained_artifacts=(),
            telemetry=_telemetry((), status="process_failed"),
            invocation_argv=("codex", "exec", "--model", MODEL, "-"),
        )
        _checker, failed_attempt = _execute(action, resolved, failed)
        assert failed_attempt.check_result is not None
        self.assertIs(
            failed_attempt.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )

        successful = _result(action)
        over_budget = replace(
            successful,
            telemetry=replace(
                successful.telemetry,
                tool_calls=action.envelope.budget.max_tool_calls + 1,
            ),
        )
        _checker, omitted_attempt = _execute(action, resolved, over_budget)
        assert omitted_attempt.check_result is not None
        self.assertIs(
            omitted_attempt.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )
        self.assertEqual(
            omitted_attempt.check_result.reason_codes,
            ("cubic3dc-codex-run-output-omitted-inconclusive",),
        )

    def test_retained_path_role_media_and_digest_are_all_checked(self) -> None:
        action, resolved = _exploration()
        corruptions = (
            {"artifact_path": "outputs/other.json"},
            {"artifact_role": "wrong_memo_role"},
            {"artifact_media": "application/json"},
            {"artifact_payload": b"different retained bytes"},
            {
                "artifact_target": "candidate",
                "artifact_path": "outputs/other-certificate.json",
            },
            {
                "artifact_target": "candidate",
                "artifact_role": "wrong_candidate_role",
            },
            {
                "artifact_target": "candidate",
                "artifact_media": "application/json",
            },
            {
                "artifact_target": "candidate",
                "artifact_payload": b"different retained certificate bytes",
            },
        )
        for changes in corruptions:
            with self.subTest(changes=changes):
                _checker, attempt = _execute(
                    action,
                    resolved,
                    _result(action, **changes),
                )
                assert attempt.check_result is not None
                self.assertIs(
                    attempt.check_result.verdict,
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                )

    def test_exploration_rejects_memo_certificate_digest_cross_splice(self) -> None:
        action, resolved = _exploration()
        candidate_payload = _candidate(action).to_bytes()
        wrong_memo = _memo(
            action,
            candidate_payload=b"another candidate byte string",
        ).to_bytes()
        _checker, attempt = _execute(
            action,
            resolved,
            _result(
                action,
                candidate_payload=candidate_payload,
                memo_payload=wrong_memo,
            ),
        )
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_exploration_rejects_candidate_for_another_graph(self) -> None:
        action, resolved = _exploration()
        cross_graph = replace(
            _candidate(action),
            graph_payload_digest=_digest("another-exact-graph"),
        ).to_bytes()
        _checker, attempt = _execute(
            action,
            resolved,
            _result(action, candidate_payload=cross_graph),
        )
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_exploration_rejects_semantically_invalid_candidate(self) -> None:
        action, resolved = _exploration()
        valid = _candidate(action)
        all_green = replace(
            valid,
            edge_colors=("G",) * len(valid.edge_colors),
        ).to_bytes()
        _checker, attempt = _execute(
            action,
            resolved,
            _result(action, candidate_payload=all_green),
        )
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_exploration_rejects_compact_string_edge_colors(self) -> None:
        action, resolved = _exploration()
        valid = _candidate(action)
        compact_string = canonical_json_bytes(
            {
                "edge_colors": "".join(valid.edge_colors),
                "edge_order": valid.edge_order,
                "graph_payload_digest": valid.graph_payload_digest,
                "schema_version": valid.schema_version,
            }
        )
        _checker, attempt = _execute(
            action,
            resolved,
            _result(action, candidate_payload=compact_string),
        )
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_exploration_rejects_object_stage_memo_body(self) -> None:
        action, resolved = _exploration()
        candidate_payload = _candidate(action).to_bytes()
        memo = _memo(action, candidate_payload=candidate_payload).to_dict()
        memo["body"] = {
            "summary": "A structured object is not a StageMemo body string."
        }
        _checker, attempt = _execute(
            action,
            resolved,
            _result(
                action,
                candidate_payload=candidate_payload,
                memo_payload=canonical_json_bytes(memo),
            ),
        )
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_exploration_rejects_witness_bearing_strategy_selection(self) -> None:
        action, resolved = _exploration()
        attacked = _strategy_selection().to_dict()
        attacked["edge_colors"] = ["G", "R", "B"]
        _checker, attempt = _execute(
            action,
            resolved,
            _result(
                action,
                strategy_payload=canonical_json_bytes(attacked),
            ),
        )
        assert attempt.check_result is not None
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_exploration_binds_exact_output_count_and_byte_telemetry(self) -> None:
        action, resolved = _exploration()
        result = _result(action)
        mutations = (
            replace(
                result,
                telemetry=replace(
                    result.telemetry,
                    output_files=result.telemetry.output_files - 1,
                ),
            ),
            replace(
                result,
                telemetry=replace(
                    result.telemetry,
                    output_bytes=result.telemetry.output_bytes + 1,
                ),
            ),
        )
        for changed in mutations:
            with self.subTest(telemetry=changed.telemetry):
                _checker, attempt = _execute(action, resolved, changed)
                assert attempt.check_result is not None
                self.assertIs(
                    attempt.check_result.verdict,
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                )

    def test_observation_action_worker_checker_and_exact_pair_are_checked(self) -> None:
        action, resolved = _exploration()
        checker, attempt = _execute(action, resolved, _result(action))
        assert attempt.submission is not None
        *model_outputs, observation_output = attempt.submission.outputs
        observation = CodexRunObservation.from_bytes(observation_output.payload)
        mutations = (
            replace(observation, action_digest=_digest("wrong-action")),
            replace(observation, worker_identity_digest=_digest("wrong-worker")),
            replace(observation, checker_identity_digest=_digest("wrong-checker")),
        )
        for changed in mutations:
            with self.subTest(changed=changed):
                submission = wrap_worker_outputs(
                    action.envelope,
                    action.binding.worker_identity_digest,
                    (
                        *(
                            (output.media_type, output.payload)
                            for output in model_outputs
                        ),
                        (CODEX_RUN_OBSERVATION_MEDIA_TYPE, changed.to_bytes()),
                    ),
                )
                outcome = checker.check(action.envelope, submission, resolved)
                self.assertIs(
                    outcome.verdict,
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                )

        without_observation = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            tuple(
                (output.media_type, output.payload)
                for output in model_outputs
            ),
        )
        self.assertIs(
            checker.check(action.envelope, without_observation, resolved).verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )


if __name__ == "__main__":
    unittest.main()
