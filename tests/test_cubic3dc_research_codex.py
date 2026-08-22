from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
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
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
)

from proofgraph_cubic3dc.instances import FROZEN_MANIFEST, graph_for_house_of_graphs_id
from proofgraph_cubic3dc.models import EXACT_HOG_IDS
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
    CUBIC3DC_CODEX_OUTPUT_PATH,
    CUBIC3DC_CODEX_OUTPUT_ROLE,
    CUBIC3DC_CODEX_PROMPT_PROFILE,
    Cubic3DCCodexStageChecker,
    Cubic3DCLiveCodexExecutorFactory,
    build_cubic3dc_codex_stage_action,
    cubic3dc_codex_implementation_identity,
    cubic3dc_codex_output_role_specs,
)
from proofgraph_cubic3dc_research.components import (
    EXPLORE_ACTION_KIND,
    SKEPTIC_ACTION_KIND,
    STAGE_MEMO_MEDIA_TYPE,
)
from proofgraph_cubic3dc_research.wire import (
    CAMPAIGN_SCOPE,
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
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
            memo = Cubic3DCStageMemo.for_request(
                exploration_request,
                body=f"exploration memo for {house_of_graphs_id}",
            )
            store.put(memo.to_bytes(), expected_id=memo.payload_digest)
            certificate = find_three_decomposition(graph)
            assert certificate is not None
            store.put(
                certificate.to_bytes(), expected_id=certificate.payload_digest
            )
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


def _memo(action: ProposedResearchAction) -> Cubic3DCStageMemo:
    request = Cubic3DCStageRequest.from_bytes(action.new_input_blobs[0].payload)
    return Cubic3DCStageMemo.for_request(
        request,
        body=(
            "Mathematical research memo with an explicit decomposition route, "
            "failure modes, and cited-source placeholders."
        ),
    )


def _telemetry(payload: bytes, *, status: str = "succeeded") -> CodexWorkerTelemetry:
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
        output_files=1 if succeeded else 0,
        output_bytes=len(payload) if succeeded else 0,
        input_tokens=10,
        cached_input_tokens=0,
        output_tokens=5,
        reasoning_output_tokens=2,
    )


def _result(
    action: ProposedResearchAction,
    *,
    artifact_path: str | None = None,
    artifact_role: str | None = None,
    artifact_media: str | None = None,
    artifact_payload: bytes | None = None,
) -> CodexWorkerResult:
    memo = _memo(action).to_bytes()
    retained = CodexRetainedArtifact.capture(
        artifact_path or f"outputs/{CUBIC3DC_CODEX_OUTPUT_PATH}",
        artifact_role or CUBIC3DC_CODEX_OUTPUT_ROLE,
        artifact_media or STAGE_MEMO_MEDIA_TYPE,
        memo if artifact_payload is None else artifact_payload,
    )
    return CodexWorkerResult(
        outputs=((STAGE_MEMO_MEDIA_TYPE, memo),),
        retained_artifacts=(retained,),
        telemetry=_telemetry(memo),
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
        expected_tools = tuple(
            sorted(
                (CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL)
            )
        )

        for action, action_kind, stage in (
            (exploration, EXPLORE_ACTION_KIND, STAGE_EXPLORATION),
            (skeptic, SKEPTIC_ACTION_KIND, STAGE_SKEPTIC),
        ):
            with self.subTest(stage=stage):
                self.assertEqual(action.binding.action_kind, action_kind)
                self.assertEqual(action.envelope.budget.max_output_blobs, 2)
                self.assertEqual(action.envelope.tool_policy.allowed_tool_ids, expected_tools)
                self.assertEqual(action.envelope.network_policy.mode, "unrestricted")
                self.assertIn(CUBIC3DC_CODEX_PROMPT_PROFILE, action.envelope.instruction)
                self.assertIn("inputs/target.bin", action.envelope.instruction)
                self.assertIn("ensure_ascii=False", action.envelope.instruction)
                self.assertIn("Internet research is enabled", action.envelope.instruction)
                self.assertIn("substantive mathematical research", action.envelope.instruction)
                self.assertIn(CUBIC3DC_CODEX_OUTPUT_PATH, action.envelope.instruction)

        specs = cubic3dc_codex_output_role_specs()
        self.assertEqual(len(specs), 1)
        self.assertEqual(specs[0].role, CUBIC3DC_CODEX_OUTPUT_ROLE)
        self.assertEqual((specs[0].min_count, specs[0].max_count), (1, 1))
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
    def test_exploration_and_skeptic_create_valid_stage_memo_nodes(self) -> None:
        for action, resolved in (_exploration(), _skeptic()):
            with self.subTest(action_kind=action.binding.action_kind):
                _checker, attempt = _execute(action, resolved, _result(action))
                self.assertIsNotNone(attempt.submission)
                self.assertIsNotNone(attempt.check_result)
                assert attempt.submission is not None
                assert attempt.check_result is not None
                self.assertEqual(len(attempt.submission.outputs), 2)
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

    def test_worker_failure_and_omitted_resource_output_are_inconclusive(self) -> None:
        action, resolved = _exploration()
        failed = CodexWorkerResult(
            outputs=(),
            retained_artifacts=(),
            telemetry=_telemetry(b"", status="process_failed"),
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

    def test_observation_action_worker_checker_and_exact_pair_are_checked(self) -> None:
        action, resolved = _exploration()
        checker, attempt = _execute(action, resolved, _result(action))
        assert attempt.submission is not None
        memo_output, observation_output = attempt.submission.outputs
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
                        (memo_output.media_type, memo_output.payload),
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
            ((memo_output.media_type, memo_output.payload),),
        )
        self.assertIs(
            checker.check(action.envelope, without_observation, resolved).verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )


if __name__ == "__main__":
    unittest.main()
