from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.strategy import (
    CUBIC3DC_RECIPE_CYCLE_FIRST_RESIDUAL_SEARCH,
    RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
    ResearchStrategySelection,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
)

from proofgraph_cubic3dc.instances import FROZEN_INSTANCES
from proofgraph_cubic3dc.models import ExactInstanceManifest
from proofgraph_cubic3dc.search import find_three_decomposition
from proofgraph_cubic3dc_research.adapter import (
    CUBIC3DC_CERTIFICATE_ARTIFACT_KIND,
    CUBIC3DC_EXPLORATION_CANDIDATE_ARTIFACT_KIND,
    CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND,
    CUBIC3DC_SKEPTIC_REPORT_ARTIFACT_KIND,
    Cubic3DCResearchCampaignAdapter,
    cubic3dc_finder_implementation_identity,
)
from proofgraph_cubic3dc_research.codex import (
    CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH,
    CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE,
    CUBIC3DC_CODEX_OUTPUT_PATH,
    CUBIC3DC_CODEX_OUTPUT_ROLE,
    CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH,
    CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE,
    CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH,
    CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE,
    Cubic3DCCodexStageChecker,
    cubic3dc_codex_implementation_identity,
)
from proofgraph_cubic3dc_research.components import (
    CERTIFICATE_MEDIA_TYPE,
    EXPLORE_ACTION_KIND,
    FIND_FALLBACK_ACTION_KIND,
    FINAL_AUDIT_ACTION_KIND,
    PROMOTE_ACTION_KIND,
    SKEPTIC_ACTION_KIND,
    SKEPTIC_REPORT_MEDIA_TYPE,
    STAGE_MEMO_MEDIA_TYPE,
    Cubic3DCCertificateFallbackChecker,
    Cubic3DCCertificateFallbackWorker,
    Cubic3DCCertificatePromotionChecker,
    Cubic3DCCertificatePromotionWorker,
    Cubic3DCFinalAuditChecker,
    Cubic3DCFinalAuditWorker,
)
from proofgraph_cubic3dc_research.executor import (
    Cubic3DCHeterogeneousAttemptExecutor,
)
from proofgraph_cubic3dc_research.experiment import (
    Cubic3DCCampaignPlan,
    prepare_cubic3dc_seed,
)
from proofgraph_cubic3dc_research.lean import (
    CUBIC3DC_ALLOWED_AXIOMS,
    CUBIC3DC_ASSEMBLY_GOAL_KIND,
    CUBIC3DC_LEAF_GOAL_KIND,
    Cubic3DCLeanExecutor,
    Cubic3DCLeanGoal,
    Cubic3DCLeanObservation,
    build_cubic3dc_lean_base_archive,
    cubic3dc_lean_executor_identity,
)
from proofgraph_cubic3dc_research.lean_components import (
    LEAN_ASSEMBLY_ACTION_KIND,
    LEAN_LEAF_ACTION_KIND,
    Cubic3DCLeanResearchChecker,
    Cubic3DCLeanResearchWorker,
)
from proofgraph_cubic3dc_research.problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
    package_from_manifest,
)
from proofgraph_cubic3dc_research.wire import (
    SKEPTIC_DISPOSITION_CLEAR,
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
    Cubic3DCFinalAuditReport,
    Cubic3DCSkepticReport,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    hog_id_for_scope,
)


ROOT = Path(__file__).resolve().parents[1]
MODEL = "gpt-5.6-cubic3dc-composed-fixture"
BOUNDARY_DIGEST = sha256_digest(b"cubic3dc-composed-fake-boundary")
BOUNDARY_PROFILE = (
    f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{BOUNDARY_DIGEST}"
)
FIXTURE_TOOLCHAIN_DIGEST = sha256_digest(
    b"cubic3dc-composed-fixture-toolchain"
)
NONDEFAULT_HOG_IDS = (40001, 40003, 40005)


def _nondefault_problem_package() -> Cubic3DCProblemPackage:
    instances = tuple(
        replace(
            instance,
            house_of_graphs_id=house_of_graphs_id,
            source_url=(
                "https://houseofgraphs.org/api/graphs/"
                f"{house_of_graphs_id}"
            ),
        )
        for instance, house_of_graphs_id in zip(
            FROZEN_INSTANCES, NONDEFAULT_HOG_IDS, strict=True
        )
    )
    manifest = ExactInstanceManifest(
        instances=instances,
        problem_id="synthetic-cubic3dc-composed-package-v1",
        retrieved_on="2026-08-23",
    )
    return package_from_manifest(
        manifest,
        repository_relative_root=(
            "problems/synthetic-cubic3dc-composed-package"
        ),
    )


def _strategy_selection() -> ResearchStrategySelection:
    return ResearchStrategySelection(
        recipe_id=CUBIC3DC_RECIPE_CYCLE_FIRST_RESIDUAL_SEARCH
    )


def _telemetry(payloads: tuple[bytes, ...]) -> CodexWorkerTelemetry:
    return CodexWorkerTelemetry(
        status="succeeded",
        diagnostic="",
        exit_code=0,
        wall_time_ms=7,
        timed_out=False,
        limit_exceeded=None,
        stdout_bytes=0,
        stderr_bytes=0,
        event_count=1,
        tool_calls=1,
        network_requests=1,
        output_files=len(payloads),
        output_bytes=sum(len(payload) for payload in payloads),
        input_tokens=1,
        cached_input_tokens=0,
        output_tokens=1,
        reasoning_output_tokens=1,
    )


class _FakeCodexBoundary:
    def __init__(self, result: CodexWorkerResult) -> None:
        self.result = result

    def run(self, _envelope, _resolved_inputs):  # type: ignore[no-untyped-def]
        return self.result


class _CheckedFakeCodexFactory:
    """Replace only the external model call; retain the production checker."""

    def __init__(
        self, store, certificates, problem_package
    ):  # type: ignore[no-untyped-def]
        self.store = store
        self.certificates = certificates
        self.problem_package = problem_package
        self.live_candidate_payloads: dict[int, bytes] = {}

    @staticmethod
    def _retained(
        records: tuple[tuple[str, str, str, bytes], ...],
    ) -> tuple[CodexRetainedArtifact, ...]:
        return tuple(
            CodexRetainedArtifact.capture(
                f"outputs/{path}", role, media_type, payload
            )
            for path, role, media_type, payload in records
        )

    def _result(self, action) -> CodexWorkerResult:  # type: ignore[no-untyped-def]
        request = Cubic3DCStageRequest.from_bytes(
            self.store.get(action.envelope.target_digest)
        )
        if request.stage == STAGE_EXPLORATION:
            house_of_graphs_id = hog_id_for_scope(request.scope)
            candidate_payload = self.certificates[
                house_of_graphs_id
            ].to_bytes()
            memo_payload = Cubic3DCStageMemo.for_request(
                request,
                body=(
                    "Fake-boundary exploration output for the composed route "
                    "test; production checkers still validate these bytes."
                ),
                candidate_certificate_payload_digest=sha256_digest(
                    candidate_payload
                ),
            ).to_bytes()
            records = (
                (
                    CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_PATH,
                    CUBIC3DC_CODEX_CERTIFICATE_OUTPUT_ROLE,
                    CERTIFICATE_MEDIA_TYPE,
                    candidate_payload,
                ),
                (
                    CUBIC3DC_CODEX_OUTPUT_PATH,
                    CUBIC3DC_CODEX_OUTPUT_ROLE,
                    STAGE_MEMO_MEDIA_TYPE,
                    memo_payload,
                ),
                (
                    CUBIC3DC_CODEX_STRATEGY_OUTPUT_PATH,
                    CUBIC3DC_CODEX_STRATEGY_OUTPUT_ROLE,
                    RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE,
                    _strategy_selection().to_bytes(),
                ),
            )
            previous = self.live_candidate_payloads.setdefault(
                house_of_graphs_id, candidate_payload
            )
            if previous != candidate_payload:
                raise AssertionError("fake boundary changed candidate bytes")
        elif request.stage == STAGE_SKEPTIC:
            report_payload = Cubic3DCSkepticReport.for_request(
                request,
                disposition=SKEPTIC_DISPOSITION_CLEAR,
                blocking_issues=(),
                body=(
                    "Structured clear report over the exact composed campaign "
                    "inventory, emitted by the fake model boundary."
                ),
            ).to_bytes()
            records = (
                (
                    CUBIC3DC_CODEX_SKEPTIC_OUTPUT_PATH,
                    CUBIC3DC_CODEX_SKEPTIC_OUTPUT_ROLE,
                    SKEPTIC_REPORT_MEDIA_TYPE,
                    report_payload,
                ),
            )
        else:
            raise AssertionError(f"unexpected live stage {request.stage}")

        payloads = tuple(record[3] for record in records)
        return CodexWorkerResult(
            outputs=tuple((record[2], record[3]) for record in records),
            retained_artifacts=self._retained(records),
            telemetry=_telemetry(payloads),
            invocation_argv=("codex", "exec", "--model", MODEL, "-"),
        )

    def __call__(self, action, store):  # type: ignore[no-untyped-def]
        if store is not self.store:
            raise AssertionError("heterogeneous executor changed the CAS")
        checker = Cubic3DCCodexStageChecker(
            action,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
            problem_package=self.problem_package,
        )
        return CodexCliResearchExecutor(
            _FakeCodexBoundary(self._result(action)),
            worker_identity_digest=action.binding.worker_identity_digest,
            store=store,
            checkers={action.binding.checker_identity_digest: checker},
            peak_memory_resolver=lambda _result: 1024,
        )


def _deterministic_lean_execute(
    executor: Cubic3DCLeanExecutor,
    goal: Cubic3DCLeanGoal,
) -> Cubic3DCLeanObservation:
    """Stand in for Lake while preserving the exact goal/output contract."""

    empty_digest = executor.store.put(b"")
    observation = Cubic3DCLeanObservation(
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
        stdout_payload_digest=empty_digest,
        stdout_size_bytes=0,
        stderr_payload_digest=empty_digest,
        stderr_size_bytes=0,
        reported_axiom_surface=CUBIC3DC_ALLOWED_AXIOMS,
        escape_hatch_tokens=(),
    )
    observation.require_for(goal)
    executor.store.put(
        observation.to_bytes(), expected_id=observation.payload_digest
    )
    return observation


class Cubic3DCComposedCampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.problem_package = _nondefault_problem_package()
        cls.certificates = {}
        for house_of_graphs_id, graph in zip(
            cls.problem_package.house_of_graphs_ids,
            cls.problem_package.graphs,
            strict=True,
        ):
            certificate = find_three_decomposition(graph)
            if certificate is None:
                raise AssertionError("fixture certificate was not found")
            cls.certificates[house_of_graphs_id] = certificate

    @mock.patch(
        "proofgraph_spider_research.end_to_end_lean."
        "resolved_lean_toolchain_digest",
        return_value=FIXTURE_TOOLCHAIN_DIGEST,
    )
    def test_live_candidates_flow_through_real_checkers_to_ready(
        self, _toolchain_digest: mock.Mock
    ) -> None:
        problem_package = self.problem_package
        default_package = default_cubic3dc_problem_package()
        self.assertNotEqual(
            problem_package.manifest_payload_digest,
            default_package.manifest_payload_digest,
        )
        self.assertNotEqual(
            problem_package.package_identity_digest,
            default_package.package_identity_digest,
        )
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-cubic3dc-composed-"
        ) as temporary:
            root = Path(temporary)
            store = FilesystemContentAddressedStore(root / "cas")
            base_digest = store.put(
                build_cubic3dc_lean_base_archive(
                    ROOT / "cubic3dc_lean_pack"
                )
            )
            plan = Cubic3DCCampaignPlan(
                classification="composed-causal-route-test",
                model=MODEL,
                repository_snapshot_digest=sha256_digest(
                    b"composed fixture repository"
                ),
                manifest_payload_digest=(
                    problem_package.manifest_payload_digest
                ),
                problem_package_identity_digest=(
                    problem_package.package_identity_digest
                ),
                codex_boundary_manifest_digest=BOUNDARY_DIGEST,
                exploration_implementation_digest=(
                    cubic3dc_codex_implementation_identity(
                        stage=STAGE_EXPLORATION,
                        model=MODEL,
                        boundary_manifest_digest=BOUNDARY_DIGEST,
                        boundary_profile=BOUNDARY_PROFILE,
                        problem_package=problem_package,
                    )
                ),
                finder_implementation_digest=(
                    cubic3dc_finder_implementation_identity(problem_package)
                ),
                lean_implementation_digest=(
                    cubic3dc_lean_executor_identity(problem_package)
                ),
                skeptic_implementation_digest=(
                    cubic3dc_codex_implementation_identity(
                        stage=STAGE_SKEPTIC,
                        model=MODEL,
                        boundary_manifest_digest=BOUNDARY_DIGEST,
                        boundary_profile=BOUNDARY_PROFILE,
                        problem_package=problem_package,
                    )
                ),
            )
            seed = prepare_cubic3dc_seed(
                plan,
                store,
                problem_package=problem_package,
                max_steps=20,
                max_failures=4,
            )
            adapter = Cubic3DCResearchCampaignAdapter(
                seed,
                store,
                base_project_payload_digest=base_digest,
                boundary_profile=BOUNDARY_PROFILE,
            )

            workers: dict[str, object] = {}
            checkers: dict[str, object] = {}
            static_routes: dict[str, str] = {}

            def register(worker, checker, *, static):  # type: ignore[no-untyped-def]
                workers[worker.worker_identity_digest] = worker
                checkers[checker.checker_identity_digest] = checker
                if static:
                    static_routes[worker.worker_identity_digest] = (
                        checker.checker_identity_digest
                    )

            promotion_worker = Cubic3DCCertificatePromotionWorker(
                store, problem_package
            )
            promotion_checker = Cubic3DCCertificatePromotionChecker(
                problem_package
            )
            register(promotion_worker, promotion_checker, static=True)

            finder_calls: list[str] = []

            def fallback_finder(graph):  # type: ignore[no-untyped-def]
                finder_calls.append(graph.payload_digest)
                return find_three_decomposition(graph)

            fallback_worker = Cubic3DCCertificateFallbackWorker(
                store,
                fallback_finder,
                plan.finder_implementation_digest,
                problem_package,
            )
            fallback_checker = Cubic3DCCertificateFallbackChecker(
                plan.finder_implementation_digest, problem_package
            )
            register(fallback_worker, fallback_checker, static=True)

            for action_kind in (
                LEAN_LEAF_ACTION_KIND,
                LEAN_ASSEMBLY_ACTION_KIND,
            ):
                register(
                    Cubic3DCLeanResearchWorker(
                        action_kind, store, problem_package
                    ),
                    Cubic3DCLeanResearchChecker(
                        action_kind, store, problem_package
                    ),
                    static=False,
                )

            audit_worker = Cubic3DCFinalAuditWorker(store, problem_package)
            audit_checker = Cubic3DCFinalAuditChecker(problem_package)
            register(audit_worker, audit_checker, static=True)

            registry = ResearchComponentRegistry(
                workers=workers,  # type: ignore[arg-type]
                checkers=checkers,  # type: ignore[arg-type]
            )
            fake_codex = _CheckedFakeCodexFactory(
                store, self.certificates, problem_package
            )
            executor = Cubic3DCHeterogeneousAttemptExecutor(
                store=store,
                in_process_executor=InProcessResearchExecutor(registry),
                static_routes=static_routes,
                codex_executor_factory=fake_codex,
                problem_package=problem_package,
            )

            # This campaign-composition test keeps canonical Lean goal/action
            # reconstruction and the production research checker.  It replaces
            # only the expensive sealed Lake process; dedicated Lean tests run
            # that process for real.
            with (
                mock.patch.object(
                    Cubic3DCLeanExecutor,
                    "execute",
                    autospec=True,
                    side_effect=_deterministic_lean_execute,
                ) as lean_execute,
                SQLiteLedger(root / "ledger.sqlite3") as ledger,
            ):
                journal = ResearchJournal(ledger, store)
                result = ResearchCampaignRunner(journal, executor).run(
                    seed.spec, seed.initial_graph, adapter
                )
                action_kinds = tuple(
                    journal.load_proposed_action(
                        terminal.action_digest
                    ).binding.action_kind
                    for terminal in result.journal_state.step_terminals
                )

            self.assertEqual(result.terminal.stop_reason.value, "no_actions")
            self.assertEqual(result.state.completed_steps, 12)
            self.assertEqual(result.state.failed_steps, 0)
            self.assertEqual(lean_execute.call_count, 8)
            lean_goals = tuple(
                call.args[-1] for call in lean_execute.call_args_list
            )
            self.assertTrue(
                all(type(goal) is Cubic3DCLeanGoal for goal in lean_goals)
            )
            self.assertTrue(
                all(
                    goal.problem_package_identity_digest
                    == problem_package.package_identity_digest
                    for goal in lean_goals
                )
            )
            self.assertEqual(
                sum(
                    goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND
                    for goal in lean_goals
                ),
                6,
            )
            self.assertEqual(
                sum(
                    goal.goal_kind == CUBIC3DC_ASSEMBLY_GOAL_KIND
                    for goal in lean_goals
                ),
                2,
            )
            for house_of_graphs_id in problem_package.house_of_graphs_ids:
                self.assertEqual(
                    sum(
                        goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND
                        and goal.house_of_graphs_id == house_of_graphs_id
                        for goal in lean_goals
                    ),
                    2,
                )
            self.assertEqual(finder_calls, [])
            self.assertNotIn(FIND_FALLBACK_ACTION_KIND, action_kinds)
            self.assertEqual(
                action_kinds,
                (
                    *(
                        EXPLORE_ACTION_KIND
                        for _ in problem_package.house_of_graphs_ids
                    ),
                    *(
                        PROMOTE_ACTION_KIND
                        for _ in problem_package.house_of_graphs_ids
                    ),
                    *(
                        LEAN_LEAF_ACTION_KIND
                        for _ in problem_package.house_of_graphs_ids
                    ),
                    LEAN_ASSEMBLY_ACTION_KIND,
                    SKEPTIC_ACTION_KIND,
                    FINAL_AUDIT_ACTION_KIND,
                ),
            )

            candidates = {
                item.provenance["house_of_graphs_id"]: item
                for item in result.state.artifacts
                if item.kind
                == CUBIC3DC_EXPLORATION_CANDIDATE_ARTIFACT_KIND
            }
            certificates = {
                item.provenance["house_of_graphs_id"]: item
                for item in result.state.artifacts
                if item.kind == CUBIC3DC_CERTIFICATE_ARTIFACT_KIND
            }
            self.assertEqual(
                set(candidates), set(problem_package.house_of_graphs_ids)
            )
            self.assertEqual(
                set(certificates), set(problem_package.house_of_graphs_ids)
            )
            self.assertEqual(
                set(fake_codex.live_candidate_payloads),
                set(problem_package.house_of_graphs_ids),
            )
            for house_of_graphs_id in problem_package.house_of_graphs_ids:
                live_payload = fake_codex.live_candidate_payloads[
                    house_of_graphs_id
                ]
                candidate = candidates[house_of_graphs_id]
                certificate = certificates[house_of_graphs_id]
                self.assertEqual(store.get(candidate.payload_digest), live_payload)
                self.assertEqual(
                    store.get(certificate.payload_digest), live_payload
                )
                self.assertEqual(
                    certificate.parent_artifact_digests,
                    (candidate.artifact_digest,),
                )

            skeptic_artifact = next(
                item
                for item in result.state.artifacts
                if item.kind == CUBIC3DC_SKEPTIC_REPORT_ARTIFACT_KIND
            )
            skeptic = Cubic3DCSkepticReport.from_bytes(
                store.get(skeptic_artifact.payload_digest)
            )
            self.assertEqual(skeptic.disposition, SKEPTIC_DISPOSITION_CLEAR)
            self.assertEqual(skeptic.blocking_issues, ())

            audit_artifact = next(
                item
                for item in result.state.artifacts
                if item.kind == CUBIC3DC_FINAL_AUDIT_ARTIFACT_KIND
            )
            audit = Cubic3DCFinalAuditReport.from_bytes(
                store.get(audit_artifact.payload_digest)
            )
            self.assertEqual(
                audit.skeptic_disposition, SKEPTIC_DISPOSITION_CLEAR
            )
            ready = tuple(
                item
                for item in result.state.assessments
                if item.kind.value == "ready_for_certification"
                and item.subject_claim_digest
                == result.state.root_question_digest
            )
            self.assertEqual(len(ready), 1)
            self.assertEqual(
                ready[0].evidence_artifact_digests,
                (audit_artifact.artifact_digest,),
            )


if __name__ == "__main__":
    unittest.main()
