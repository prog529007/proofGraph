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
from proofgraph_research.strategy import (
    CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION,
    RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
    ResearchStrategySelection,
    closed_strategy_capsule_payloads,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
)

from proofgraph_cubic3dc.instances import graph_for_house_of_graphs_id
from proofgraph_cubic3dc.models import EXACT_HOG_IDS
from proofgraph_cubic3dc.search import find_three_decomposition
from proofgraph_cubic3dc_research.adapter import (
    CUBIC3DC_CERTIFICATE_ARTIFACT_KIND,
    CUBIC3DC_EXPLORATION_CANDIDATE_ARTIFACT_KIND,
    CUBIC3DC_EXPLORATION_ARTIFACT_KIND,
    CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND,
    CUBIC3DC_LEAN_RECEIPT_ARTIFACT_KIND,
    CUBIC3DC_REUSABLE_STRATEGY_ARTIFACT_KIND,
    CUBIC3DC_SKEPTIC_REPORT_ARTIFACT_KIND,
    STAGE_CHECKED_CERTIFICATE,
    Cubic3DCCampaignAdapterError,
    Cubic3DCResearchCampaignAdapter,
    cubic3dc_finder_implementation_identity,
)
from proofgraph_cubic3dc_research.codex import (
    build_cubic3dc_codex_stage_action,
    cubic3dc_codex_implementation_identity,
)
from proofgraph_cubic3dc_research.components import (
    CERTIFICATE_MEDIA_TYPE,
    EXPLORE_ACTION_KIND,
    FIND_FALLBACK_ACTION_KIND,
    FINAL_AUDIT_ACTION_KIND,
    FINAL_AUDIT_REPORT_MEDIA_TYPE,
    PROMOTE_ACTION_KIND,
    SKEPTIC_REPORT_MEDIA_TYPE,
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
from proofgraph_cubic3dc_research.problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
    load_cubic3dc_problem_package,
)
from proofgraph_cubic3dc_research.wire import (
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
    Cubic3DCFinalAuditReport,
    Cubic3DCFinalAuditRequest,
    Cubic3DCSkepticReport,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
)


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "cubic3dc_lean_pack"
MODEL = "gpt-5.6-cubic3dc-adapter-fixture"
BOUNDARY_DIGEST = sha256_digest(b"cubic3dc-adapter-fake-boundary")
BOUNDARY_PROFILE = (
    f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{BOUNDARY_DIGEST}"
)
FIXTURE_TOOLCHAIN_DIGEST = sha256_digest(b"cubic3dc-adapter-fixture-toolchain")


def _strategy_selection() -> ResearchStrategySelection:
    return ResearchStrategySelection(
        recipe_id=CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION
    )


class _DeterministicAttemptExecutor:
    def __init__(
        self,
        store,  # type: ignore[no-untyped-def]
        certificates,
        *,
        fail_first_live_exploration: bool = False,
        fail_first_promotion: bool = False,
        fail_live_skeptic: bool = False,
        live_skeptic_disposition: str = SKEPTIC_DISPOSITION_CLEAR,
        fallback_skeptic_disposition: str = SKEPTIC_DISPOSITION_BLOCKED,
    ):
        self.store = store
        self.certificates = certificates
        self.fail_first_live_exploration = fail_first_live_exploration
        self.failed_live_exploration = False
        self.fail_first_promotion = fail_first_promotion
        self.failed_promotion = False
        self.fail_live_skeptic = fail_live_skeptic
        self.failed_live_skeptic = False
        self.live_skeptic_disposition = live_skeptic_disposition
        self.fallback_skeptic_disposition = fallback_skeptic_disposition
        self.exploration_strategy_inputs: list[tuple[str, ...]] = []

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
            if request.stage == STAGE_EXPLORATION:
                self.exploration_strategy_inputs.append(
                    request.ordered_input_digests[2:]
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
            elif (
                self.fail_live_skeptic
                and not self.failed_live_skeptic
                and live
                and request.stage == STAGE_SKEPTIC
            ):
                self.failed_live_skeptic = True
                outputs = (
                    (
                        CODEX_RUN_OBSERVATION_MEDIA_TYPE,
                        b"deterministic failed live skeptic observation",
                    ),
                )
                verdict = ResearchCheckVerdict.INCONCLUSIVE
            elif request.stage == STAGE_SKEPTIC:
                disposition = (
                    self.live_skeptic_disposition
                    if live
                    else self.fallback_skeptic_disposition
                )
                report = Cubic3DCSkepticReport.for_request(
                    request,
                    disposition=disposition,
                    blocking_issues=(
                        ()
                        if disposition == SKEPTIC_DISPOSITION_CLEAR
                        else ("The structured skeptic did not clear the proof.",)
                    ),
                    body=(
                        "Deterministic fake-boundary structured skeptic report."
                    ),
                )
                outputs = ((SKEPTIC_REPORT_MEDIA_TYPE, report.to_bytes()),)
                if live:
                    outputs = (
                        *outputs,
                        (
                            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
                            b"deterministic successful live skeptic observation",
                        ),
                    )
            else:
                candidate = None
                if live:
                    house_of_graphs_id = int(
                        request.scope.removeprefix("hog-")
                    )
                    candidate = self.certificates[house_of_graphs_id]
                memo = Cubic3DCStageMemo.for_request(
                    request,
                    body=(
                        "Deterministic fake-boundary mathematical memo for "
                        f"{request.stage} over {request.scope}."
                    ),
                    candidate_certificate_payload_digest=(
                        None if candidate is None else candidate.payload_digest
                    ),
                )
                outputs = ((STAGE_MEMO_MEDIA_TYPE, memo.to_bytes()),)
                if candidate is not None:
                    outputs = (
                        *outputs,
                        (CERTIFICATE_MEDIA_TYPE, candidate.to_bytes()),
                        (
                            RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
                            _strategy_selection().to_bytes(),
                        ),
                    )
                if live:
                    outputs = (
                        *outputs,
                        (
                            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
                            b"deterministic successful live observation",
                        ),
                    )
        elif kind == PROMOTE_ACTION_KIND:
            request = Cubic3DCStageRequest.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            outputs = (
                (
                    CERTIFICATE_MEDIA_TYPE,
                    resolved_inputs[request.ordered_input_digests[3]],
                ),
            )
            if self.fail_first_promotion and not self.failed_promotion:
                self.failed_promotion = True
                verdict = ResearchCheckVerdict.INVALID_CANDIDATE
        elif kind == FIND_FALLBACK_ACTION_KIND:
            request = Cubic3DCStageRequest.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            house_of_graphs_id = int(request.scope.removeprefix("hog-"))
            outputs = (
                (
                    CERTIFICATE_MEDIA_TYPE,
                    self.certificates[house_of_graphs_id].to_bytes(),
                ),
            )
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
            skeptic = Cubic3DCSkepticReport.from_bytes(
                resolved_inputs[request.skeptic_report_payload_digest]
            )
            report = Cubic3DCFinalAuditReport(
                request_payload_digest=request.payload_digest,
                checked_input_digests=request.ordered_input_digests,
                skeptic_disposition=skeptic.disposition,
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

    def _prepare(
        self,
        temporary: str,
        *,
        problem_package: Cubic3DCProblemPackage | None = None,
    ):  # type: ignore[no-untyped-def]
        root = Path(temporary)
        store = FilesystemContentAddressedStore(root / "cas")
        base_digest = store.put(build_cubic3dc_lean_base_archive(PACK))
        package = (
            default_cubic3dc_problem_package()
            if problem_package is None
            else problem_package
        )
        exploration_identity = cubic3dc_codex_implementation_identity(
            stage=STAGE_EXPLORATION,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
            problem_package=package,
        )
        skeptic_identity = cubic3dc_codex_implementation_identity(
            stage=STAGE_SKEPTIC,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
            problem_package=package,
        )
        plan = Cubic3DCCampaignPlan(
            classification="new-exact-cubic3dc",
            model=MODEL,
            manifest_payload_digest=package.manifest_payload_digest,
            problem_package_identity_digest=package.package_identity_digest,
            repository_snapshot_digest=sha256_digest(b"fixture-repository"),
            codex_boundary_manifest_digest=BOUNDARY_DIGEST,
            exploration_implementation_digest=exploration_identity,
            finder_implementation_digest=(
                cubic3dc_finder_implementation_identity(package)
            ),
            lean_implementation_digest=cubic3dc_lean_executor_identity(package),
            skeptic_implementation_digest=skeptic_identity,
        )
        seed = prepare_cubic3dc_seed(
            plan,
            store,
            problem_package=package,
            max_steps=20,
            max_failures=4,
        )
        adapter = Cubic3DCResearchCampaignAdapter(
            seed,
            store,
            base_project_payload_digest=base_digest,
            boundary_profile=BOUNDARY_PROFILE,
        )
        return root, store, seed, adapter

    def test_nondefault_package_invalid_memo_route_reaches_worker_guard(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory(
                prefix="proofgraph-cubic3dc-nondefault-route-"
            ) as tmp,
            mock.patch(
                "proofgraph_spider_research.end_to_end_lean.resolved_lean_toolchain_digest",
                return_value=FIXTURE_TOOLCHAIN_DIGEST,
            ),
        ):
            package = load_cubic3dc_problem_package(
                ROOT,
                "problems/hoffmann_ostenhof_3dc_exact44_batch3",
            )
            _root, _store, seed, adapter = self._prepare(
                tmp,
                problem_package=package,
            )
            state = seed.initial_graph.materialize(
                campaign_digest=seed.spec.campaign_digest,
                frontier_digest=seed.spec.initial_frontier_digest,
            )
            request = adapter._exploration_request(
                package.house_of_graphs_ids[0]
            )
            unsupported = build_cubic3dc_codex_stage_action(
                adapter_id=adapter.adapter_id,
                frontier_digest=state.frontier_digest,
                request=request,
                model=f"{MODEL}-unsupported-route",
                boundary_manifest_digest=BOUNDARY_DIGEST,
                boundary_profile=BOUNDARY_PROFILE,
                max_wall_time_ms=adapter.max_codex_wall_time_ms,
                max_tool_calls=adapter.max_codex_tool_calls,
                max_network_requests=adapter.max_codex_network_requests,
                problem_package=package,
            )
            attempt = CheckedResearchAttempt(
                unsupported,
                None,
                ResearchNodeTelemetry(
                    unsupported.envelope.payload_digest,
                    unsupported.binding.worker_identity_digest,
                    "failed",
                    None,
                    "synthetic unsupported memo route",
                    "measured",
                    0,
                    0,
                    0,
                    0,
                ),
                None,
            )

            with self.assertRaisesRegex(
                Cubic3DCCampaignAdapterError,
                "memo worker identity is unsupported",
            ):
                adapter._memo_expected(state, attempt, request)

    def _run(
        self,
        temporary: str,
        *,
        fail_first: bool,
        fail_first_promotion: bool = False,
        fail_live_skeptic: bool = False,
        live_skeptic_disposition: str = SKEPTIC_DISPOSITION_CLEAR,
        fallback_skeptic_disposition: str = SKEPTIC_DISPOSITION_BLOCKED,
    ):  # type: ignore[no-untyped-def]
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
                executor = _DeterministicAttemptExecutor(
                    store,
                    self.certificates,
                    fail_first_live_exploration=fail_first,
                    fail_first_promotion=fail_first_promotion,
                    fail_live_skeptic=fail_live_skeptic,
                    live_skeptic_disposition=live_skeptic_disposition,
                    fallback_skeptic_disposition=(
                        fallback_skeptic_disposition
                    ),
                )
                result = ResearchCampaignRunner(journal, executor).run(
                    seed.spec, seed.initial_graph, adapter
                )
                action_kinds = tuple(
                    journal.load_proposed_action(
                        item.action_digest
                    ).binding.action_kind
                    for item in result.journal_state.step_terminals
                )
                self.assertIsNone(adapter._lookup_context.value)
        return result, action_kinds, tuple(executor.exploration_strategy_inputs)

    def test_exact_twelve_stage_campaign_reaches_formal_chain_audit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-adapter-") as tmp:
            result, action_kinds, strategy_inputs = self._run(
                tmp, fail_first=False
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.completed_steps, 12)
        self.assertEqual(result.state.failed_steps, 0)
        self.assertEqual(
            action_kinds,
            (
                *(EXPLORE_ACTION_KIND for _ in EXACT_HOG_IDS),
                *(PROMOTE_ACTION_KIND for _ in EXACT_HOG_IDS),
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
        candidates = tuple(
            item
            for item in result.state.artifacts
            if item.kind == CUBIC3DC_EXPLORATION_CANDIDATE_ARTIFACT_KIND
        )
        certificates = tuple(
            item
            for item in result.state.artifacts
            if item.kind == CUBIC3DC_CERTIFICATE_ARTIFACT_KIND
        )
        self.assertEqual(len(candidates), 3)
        self.assertEqual(len(certificates), 3)
        strategies = tuple(
            item
            for item in result.state.artifacts
            if item.kind == CUBIC3DC_REUSABLE_STRATEGY_ARTIFACT_KIND
        )
        self.assertEqual(len(strategies), 3)
        self.assertTrue(
            all(
                item.provenance["source"]
                == "coordinator-closed-recipe-capsule"
                and len(item.parent_artifact_digests) == 2
                for item in strategies
            )
        )
        expected_capsule_digests = {
            sha256_digest(payload) for payload in closed_strategy_capsule_payloads()
        }
        self.assertTrue(
            all(
                item.payload_digest in expected_capsule_digests
                for item in strategies
            )
        )
        # All fake workers choose the same recipe. Provenance artifacts remain
        # distinct, while the globally constant payload is reused by digest.
        self.assertEqual(len({item.payload_digest for item in strategies}), 1)
        selected_strategy_digest = strategies[0].payload_digest
        self.assertEqual(
            strategy_inputs,
            (
                (),
                (selected_strategy_digest,),
                (selected_strategy_digest,),
            ),
        )
        self.assertEqual(
            {item.payload_digest for item in candidates},
            {item.payload_digest for item in certificates},
        )
        artifacts_by_digest = {
            item.artifact_digest: item for item in result.state.artifacts
        }
        for candidate in candidates:
            self.assertEqual(len(candidate.parent_artifact_digests), 1)
            memo = artifacts_by_digest[candidate.parent_artifact_digests[0]]
            self.assertEqual(memo.kind, CUBIC3DC_EXPLORATION_ARTIFACT_KIND)
            self.assertEqual(len(memo.parent_artifact_digests), 1)
            graph = artifacts_by_digest[memo.parent_artifact_digests[0]]
            self.assertEqual(
                graph.payload_digest,
                graph_for_house_of_graphs_id(
                    candidate.provenance["house_of_graphs_id"]
                ).payload_digest,
            )
            promoted = next(
                item
                for item in certificates
                if item.payload_digest == candidate.payload_digest
            )
            self.assertEqual(
                promoted.parent_artifact_digests,
                (candidate.artifact_digest,),
            )
        self.assertTrue(
            all(
                item.provenance["stage"] == STAGE_CHECKED_CERTIFICATE
                and item.provenance["source"]
                == "live-exploration-candidate-byte-promotion"
                for item in certificates
            )
        )
        final_artifact = next(
            item
            for item in result.state.artifacts
            if item.kind == CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND
        )
        skeptic_reports = tuple(
            item
            for item in result.state.artifacts
            if item.kind == CUBIC3DC_SKEPTIC_REPORT_ARTIFACT_KIND
        )
        self.assertEqual(len(skeptic_reports), 1)
        self.assertEqual(skeptic_reports[0].provenance["role"], "report")
        ready = next(
            item
            for item in result.state.assessments
            if item.kind.value == "ready_for_certification"
            and item.subject_claim_digest == result.state.root_question_digest
        )
        self.assertEqual(
            ready.evidence_artifact_digests,
            (final_artifact.artifact_digest,),
        )
        self.assertTrue(
            any(
                edge.evidence_artifact_digests
                == (final_artifact.artifact_digest,)
                for edge in result.state.edges
            )
        )

    def test_adapter_rejects_fallback_before_recorded_live_failure(self) -> None:
        with (
            tempfile.TemporaryDirectory(
                prefix="proofgraph-cubic3dc-premature-fallback-"
            ) as tmp,
            mock.patch(
                "proofgraph_spider_research.end_to_end_lean.resolved_lean_toolchain_digest",
                return_value=FIXTURE_TOOLCHAIN_DIGEST,
            ),
        ):
            _root, store, seed, adapter = self._prepare(tmp)
            state = seed.initial_graph.materialize(
                campaign_digest=seed.spec.campaign_digest,
                frontier_digest=seed.spec.initial_frontier_digest,
            )
            request = adapter._exploration_request(EXACT_HOG_IDS[0])
            action = adapter._fallback_action(state, request)
            for blob in action.new_input_blobs:
                store.put(blob.payload, expected_id=blob.payload_digest)
            resolved = {
                digest: store.get(digest)
                for digest in {
                    action.envelope.target_digest,
                    *action.envelope.context_digests,
                }
            }
            attempt = _DeterministicAttemptExecutor(
                store, self.certificates
            ).execute(action, resolved)
            with self.assertRaisesRegex(
                ValueError, "precedes a live-route failure"
            ):
                adapter.derive_delta(state, attempt, resolved)

    def test_one_live_transport_failure_uses_one_static_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-fallback-") as tmp:
            result, action_kinds, _strategy_inputs = self._run(
                tmp, fail_first=True
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.completed_steps, 13)
        self.assertEqual(result.state.failed_steps, 1)
        self.assertEqual(action_kinds.count(EXPLORE_ACTION_KIND), 4)
        self.assertEqual(action_kinds.count(PROMOTE_ACTION_KIND), 2)
        self.assertEqual(action_kinds.count(FIND_FALLBACK_ACTION_KIND), 1)
        self.assertTrue(
            any(
                item.diagnostic.endswith(
                    f":exploration:hog-{EXACT_HOG_IDS[0]}:live"
                )
                for item in result.state.assessments
            )
        )
        self.assertTrue(
            any(
                item.kind == CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND
                for item in result.state.artifacts
            )
        )

    def test_rejected_bound_promotion_fails_closed_without_finder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-promotion-") as tmp:
            result, action_kinds, _strategy_inputs = self._run(
                tmp,
                fail_first=False,
                fail_first_promotion=True,
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.failed_steps, 1)
        self.assertEqual(action_kinds.count(PROMOTE_ACTION_KIND), 3)
        self.assertNotIn(FIND_FALLBACK_ACTION_KIND, action_kinds)
        self.assertFalse(
            any(
                item.kind == CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND
                for item in result.state.artifacts
            )
        )

    def test_valid_blocked_live_skeptic_does_not_fallback_or_certify(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-blocked-") as tmp:
            result, action_kinds, _strategy_inputs = self._run(
                tmp,
                fail_first=False,
                live_skeptic_disposition=SKEPTIC_DISPOSITION_BLOCKED,
            )

        self.assertEqual(result.state.completed_steps, 12)
        self.assertEqual(result.state.failed_steps, 0)
        self.assertEqual(action_kinds.count(SKEPTIC_ACTION_KIND), 1)
        self.assertEqual(action_kinds[-1], FINAL_AUDIT_ACTION_KIND)
        final = next(
            item
            for item in result.state.assessments
            if "skeptic report blocked certification readiness" in item.diagnostic
        )
        self.assertEqual(final.kind.value, "inconclusive")
        self.assertEqual(final.evidence_artifact_digests, ())
        self.assertFalse(
            any(
                item.kind.value == "ready_for_certification"
                and item.subject_claim_digest == result.state.root_question_digest
                for item in result.state.assessments
            )
        )

    def test_failed_live_skeptic_falls_back_blocked_and_still_audits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-skeptic-fallback-") as tmp:
            result, action_kinds, _strategy_inputs = self._run(
                tmp,
                fail_first=False,
                fail_live_skeptic=True,
            )

        self.assertEqual(result.state.completed_steps, 13)
        self.assertEqual(result.state.failed_steps, 1)
        self.assertEqual(action_kinds.count(SKEPTIC_ACTION_KIND), 2)
        self.assertEqual(action_kinds[-1], FINAL_AUDIT_ACTION_KIND)
        self.assertTrue(
            any(
                item.diagnostic.endswith(":skeptic:campaign:live")
                for item in result.state.assessments
            )
        )
        final = next(
            item
            for item in result.state.assessments
            if "skeptic report blocked certification readiness" in item.diagnostic
        )
        self.assertEqual(final.kind.value, "inconclusive")
        self.assertEqual(final.evidence_artifact_digests, ())

    def test_adapter_rejects_manufactured_clear_skeptic_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-false-clear-") as tmp:
            with self.assertRaisesRegex(
                Cubic3DCCampaignAdapterError,
                "skeptic fallback cannot clear certification",
            ):
                self._run(
                    tmp,
                    fail_first=False,
                    fail_live_skeptic=True,
                    fallback_skeptic_disposition=SKEPTIC_DISPOSITION_CLEAR,
                )


if __name__ == "__main__":
    unittest.main()
