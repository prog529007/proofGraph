from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import (
    ResearchNodeTelemetry,
    wrap_worker_outputs,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.models import (
    CheckedResearchAttempt,
    RawResearchCheckOutcome,
    ResearchCheckVerdict,
    bind_check_outcome,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
)

from proofgraph_cubic3dc.instances import graph_for_house_of_graphs_id
from proofgraph_cubic3dc.models import EXACT_HOG_IDS
from proofgraph_cubic3dc.search import find_three_decomposition
from proofgraph_cubic3dc_research.adapter import (
    CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND,
    CUBIC3DC_LEAN_RECEIPT_ARTIFACT_KIND,
    Cubic3DCResearchCampaignAdapter,
    cubic3dc_finder_implementation_identity,
)
from proofgraph_cubic3dc_research.codex import (
    build_cubic3dc_codex_stage_action,
    cubic3dc_codex_implementation_identity,
)
from proofgraph_cubic3dc_research.components import (
    CERTIFICATE_MEDIA_TYPE,
    DISCOVER_ACTION_KIND,
    EXPLORE_ACTION_KIND,
    FINAL_AUDIT_ACTION_KIND,
    FINAL_AUDIT_REPORT_MEDIA_TYPE,
    SKEPTIC_ACTION_KIND,
    STAGE_MEMO_MEDIA_TYPE,
)
from proofgraph_cubic3dc_research.experiment import (
    Cubic3DCCampaignPlan,
    prepare_cubic3dc_seed,
)
from proofgraph_cubic3dc_research.lean import (
    CUBIC3DC_ALLOWED_AXIOMS,
    Cubic3DCCheckedLeafReceipt,
    Cubic3DCLeanGoal,
    Cubic3DCLeanObservation,
    build_cubic3dc_lean_base_archive,
    cubic3dc_lean_executor_identity,
)
from proofgraph_cubic3dc_research.lean_components import (
    LEAN_ASSEMBLY_ACTION_KIND,
    LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE,
    LEAN_LEAF_ACTION_KIND,
    LEAN_OBSERVATION_MEDIA_TYPE,
)
from proofgraph_cubic3dc_research.wire import (
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
    Cubic3DCFinalAuditReport,
    Cubic3DCFinalAuditRequest,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
)


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "cubic3dc_lean_pack"
MODEL = "gpt-5.6-cubic3dc-adapter-fixture"
BOUNDARY_DIGEST = sha256_digest(b"cubic3dc-adapter-fake-boundary")
BOUNDARY_PROFILE = (
    f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{BOUNDARY_DIGEST}"
)
FIXTURE_TOOLCHAIN_DIGEST = sha256_digest(b"cubic3dc-adapter-fixture-toolchain")


class _DeterministicAttemptExecutor:
    def __init__(
        self,
        store,  # type: ignore[no-untyped-def]
        certificates,
        *,
        fail_first_live_exploration: bool = False,
    ):
        self.store = store
        self.certificates = certificates
        self.fail_first_live_exploration = fail_first_live_exploration
        self.failed_live_exploration = False

    def _observation(self, goal: Cubic3DCLeanGoal) -> Cubic3DCLeanObservation:
        empty = self.store.put(b"")
        return Cubic3DCLeanObservation(
            goal_payload_digest=goal.payload_digest,
            theorem_name=goal.theorem_name,
            candidate_source_payload_digest=goal.candidate_source_payload_digest,
            source_archive_payload_digest=goal.source_archive_payload_digest,
            support_source_payload_digests=goal.support_source_payload_digests,
            support_observation_payload_digests=(
                goal.support_observation_payload_digests
            ),
            support_receipt_payload_digests=goal.support_receipt_payload_digests,
            result="pass",
            raw_exit_status="succeeded",
            raw_exit_code=0,
            wall_time_ms=1,
            stdout_payload_digest=empty,
            stdout_size_bytes=0,
            stderr_payload_digest=empty,
            stderr_size_bytes=0,
            reported_axiom_surface=CUBIC3DC_ALLOWED_AXIOMS,
            escape_hatch_tokens=(),
        )

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        verdict = ResearchCheckVerdict.VALID_CANDIDATE
        if kind in {EXPLORE_ACTION_KIND, SKEPTIC_ACTION_KIND}:
            request = Cubic3DCStageRequest.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            live = action.envelope.network_policy.mode == "unrestricted"
            if (
                self.fail_first_live_exploration
                and not self.failed_live_exploration
                and live
                and request.stage == STAGE_EXPLORATION
            ):
                self.failed_live_exploration = True
                outputs = (
                    (
                        CODEX_RUN_OBSERVATION_MEDIA_TYPE,
                        b"deterministic failed live observation",
                    ),
                )
                verdict = ResearchCheckVerdict.INCONCLUSIVE
            else:
                memo = Cubic3DCStageMemo.for_request(
                    request,
                    body=(
                        "Deterministic fake-boundary mathematical memo for "
                        f"{request.stage} over {request.scope}."
                    ),
                )
                outputs = ((STAGE_MEMO_MEDIA_TYPE, memo.to_bytes()),)
                if live:
                    outputs = (
                        *outputs,
                        (
                            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
                            b"deterministic successful live observation",
                        ),
                    )
        elif kind == DISCOVER_ACTION_KIND:
            request = Cubic3DCStageRequest.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            house_of_graphs_id = int(request.scope.removeprefix("hog-"))
            certificate = self.certificates[house_of_graphs_id]
            outputs = ((CERTIFICATE_MEDIA_TYPE, certificate.to_bytes()),)
        elif kind in {LEAN_LEAF_ACTION_KIND, LEAN_ASSEMBLY_ACTION_KIND}:
            goal = Cubic3DCLeanGoal.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            observation = self._observation(goal)
            outputs = ((LEAN_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),)
            if kind == LEAN_LEAF_ACTION_KIND:
                receipt = Cubic3DCCheckedLeafReceipt.for_success(
                    goal, observation
                )
                outputs = (
                    *outputs,
                    (
                        LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE,
                        receipt.to_bytes(),
                    ),
                )
        elif kind == FINAL_AUDIT_ACTION_KIND:
            request = Cubic3DCFinalAuditRequest.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            report = Cubic3DCFinalAuditReport(
                request_payload_digest=request.payload_digest,
                checked_input_digests=request.ordered_input_digests,
            )
            outputs = ((FINAL_AUDIT_REPORT_MEDIA_TYPE, report.to_bytes()),)
        else:
            raise AssertionError(f"unexpected action kind {kind}")

        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            outputs,
        )
        checked = tuple(sorted(item.payload_digest for item in submission.outputs))
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                verdict,
                checked,
                (
                    "fixture-inconclusive"
                    if verdict is ResearchCheckVerdict.INCONCLUSIVE
                    else "fixture-valid"
                ,),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            1,
            1024,
            0,
            0,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)


class Cubic3DCResearchCampaignAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.certificates = {}
        for house_of_graphs_id in EXACT_HOG_IDS:
            certificate = find_three_decomposition(
                graph_for_house_of_graphs_id(house_of_graphs_id)
            )
            if certificate is None:
                raise AssertionError("fixture finder did not find a certificate")
            cls.certificates[house_of_graphs_id] = certificate

    def _prepare(self, temporary: str):  # type: ignore[no-untyped-def]
        root = Path(temporary)
        store = FilesystemContentAddressedStore(root / "cas")
        base_digest = store.put(build_cubic3dc_lean_base_archive(PACK))
        exploration_identity = cubic3dc_codex_implementation_identity(
            stage=STAGE_EXPLORATION,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
        )
        skeptic_identity = cubic3dc_codex_implementation_identity(
            stage=STAGE_SKEPTIC,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
        )
        plan = Cubic3DCCampaignPlan(
            classification="new-exact-cubic3dc",
            model=MODEL,
            repository_snapshot_digest=sha256_digest(b"fixture-repository"),
            codex_boundary_manifest_digest=BOUNDARY_DIGEST,
            exploration_implementation_digest=exploration_identity,
            finder_implementation_digest=(
                cubic3dc_finder_implementation_identity()
            ),
            lean_implementation_digest=cubic3dc_lean_executor_identity(),
            skeptic_implementation_digest=skeptic_identity,
        )
        seed = prepare_cubic3dc_seed(plan, store, max_steps=20, max_failures=4)
        adapter = Cubic3DCResearchCampaignAdapter(
            seed,
            store,
            base_project_payload_digest=base_digest,
            boundary_profile=BOUNDARY_PROFILE,
        )
        return root, store, seed, adapter

    def _run(self, temporary: str, *, fail_first: bool):  # type: ignore[no-untyped-def]
        # This is an adapter/state-machine test, so freeze the already tested
        # toolchain resolver instead of spawning `lake --version` repeatedly
        # during every canonical goal reconstruction.
        with mock.patch(
            "proofgraph_spider_research.end_to_end_lean.resolved_lean_toolchain_digest",
            return_value=FIXTURE_TOOLCHAIN_DIGEST,
        ):
            root, store, seed, adapter = self._prepare(temporary)
            with SQLiteLedger(root / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                result = ResearchCampaignRunner(
                    journal,
                    _DeterministicAttemptExecutor(
                        store,
                        self.certificates,
                        fail_first_live_exploration=fail_first,
                    ),
                ).run(seed.spec, seed.initial_graph, adapter)
                action_kinds = tuple(
                    journal.load_proposed_action(
                        item.action_digest
                    ).binding.action_kind
                    for item in result.journal_state.step_terminals
                )
        return result, action_kinds

    def test_exact_twelve_stage_campaign_reaches_formal_chain_audit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-adapter-") as tmp:
            result, action_kinds = self._run(tmp, fail_first=False)

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.completed_steps, 12)
        self.assertEqual(result.state.failed_steps, 0)
        self.assertEqual(
            action_kinds,
            (
                *(EXPLORE_ACTION_KIND for _ in EXACT_HOG_IDS),
                *(DISCOVER_ACTION_KIND for _ in EXACT_HOG_IDS),
                *(LEAN_LEAF_ACTION_KIND for _ in EXACT_HOG_IDS),
                LEAN_ASSEMBLY_ACTION_KIND,
                SKEPTIC_ACTION_KIND,
                FINAL_AUDIT_ACTION_KIND,
            ),
        )
        self.assertEqual(
            sum(
                item.kind == CUBIC3DC_LEAN_RECEIPT_ARTIFACT_KIND
                for item in result.state.artifacts
            ),
            3,
        )
        self.assertTrue(
            any(
                item.kind == CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND
                for item in result.state.artifacts
            )
        )
        self.assertTrue(
            any(
                item.kind.value == "ready_for_certification"
                and item.subject_claim_digest == result.state.root_question_digest
                for item in result.state.assessments
            )
        )

    def test_one_live_transport_failure_uses_one_static_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-fallback-") as tmp:
            result, action_kinds = self._run(tmp, fail_first=True)

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.completed_steps, 13)
        self.assertEqual(result.state.failed_steps, 1)
        self.assertEqual(action_kinds.count(EXPLORE_ACTION_KIND), 4)
        self.assertTrue(
            any(
                item.diagnostic.endswith(":exploration:hog-30869:live")
                for item in result.state.assessments
            )
        )
        self.assertTrue(
            any(
                item.kind == CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND
                for item in result.state.artifacts
            )
        )


if __name__ == "__main__":
    unittest.main()
