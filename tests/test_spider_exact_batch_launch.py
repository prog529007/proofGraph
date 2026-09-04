from __future__ import annotations

from dataclasses import replace
from io import BytesIO
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph.research import ResearchNodeTelemetry
from proofgraph_research.models import CheckedResearchAttempt
from tests._live_runtime_support import (
    minimal_python_runtime_roots,
    resolved_python_executable,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_AUTH_ENTRIES,
    SpiderLiveCodexBoundaryConfig,
)
from proofgraph_research.distributed_contract import (
    LocalResearchWorkExchange,
    work_order_for_open_decision,
)
from proofgraph_research.journal import ResearchStepDecision
from proofgraph_spider_exact_batch.adapter import (
    ExactSpiderBatchResearchCampaignAdapter,
)
from proofgraph_spider_exact_batch.codex import (
    ExactSpiderLiveCodexExecutorFactory,
)
from proofgraph_spider_exact_batch.components import (
    BOUNDED_DFS_ACTION_KIND,
    ExactSpiderBoundedDFSWorker,
)
import proofgraph_spider_exact_batch.components as exact_components
from proofgraph_spider_exact_batch.executor import (
    ExactSpiderBatchHeterogeneousAttemptExecutor,
)
from proofgraph_spider_exact_batch.experiment import (
    ExactSpiderBatchCampaignPlan,
)
from proofgraph_spider_exact_batch.launch import (
    DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS,
    DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY,
    ExactSpiderBatchLaunchError,
    PreparedExactSpiderBatchLaunch,
    build_exact_spider_batch_repository_snapshot,
    exact_spider_bounded_dfs_implementation_identity,
    open_exact_spider_batch_execution,
    open_exact_spider_batch_observation,
    prepare_exact_spider_batch_launch,
)
import proofgraph_spider_exact_batch.launch as exact_launch
from proofgraph_spider_exact_batch.lean import (
    DeterministicLeanAttemptExecutor,
    build_exact_spider_lean_action,
    prepare_exact_spider_leaf_lean_goal,
)
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.wire import (
    LEAF_ROUTE_PROMOTION,
    ExactSpiderBatchWorkflow,
    ExactSpiderCandidateRoute,
)
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import GracefulLabelingCertificate


ROOT = Path(__file__).resolve().parents[1]


class ExactSpiderBatchLaunchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        bubblewrap = shutil.which("bwrap")
        if bubblewrap is None:
            raise unittest.SkipTest("bubblewrap is required for the live fixture")
        cls.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-exact-spider-launch-"
        )
        cls.runtime_root = Path(cls.temporary.name).resolve(strict=True)
        binary_root = cls.runtime_root / "bin"
        scratch_root = cls.runtime_root / "scratch"
        codex_home = cls.runtime_root / "codex-home"
        binary_root.mkdir()
        scratch_root.mkdir()
        codex_home.mkdir(mode=0o700)
        fake_codex = binary_root / "codex"
        fake_codex.write_text(
            f"#!{resolved_python_executable().as_posix()}\nraise SystemExit(0)\n",
            encoding="utf-8",
        )
        fake_codex.chmod(
            fake_codex.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )
        auth = codex_home / SPIDER_LIVE_CODEX_AUTH_ENTRIES[0]
        auth.write_bytes(b'{"token":"offline-exact-spider-shell-fixture"}\n')
        auth.chmod(0o600)
        live_config = SpiderLiveCodexBoundaryConfig(
            model="gpt-5.6-sol",
            codex_executable=fake_codex,
            bubblewrap_executable=Path(bubblewrap).resolve(strict=True),
            ripgrep_executable=fake_codex,
            read_only_runtime_roots=minimal_python_runtime_roots(fake_codex),
            codex_home=codex_home,
            scratch_root=scratch_root,
        )
        cls.live_config = live_config

        forbidden = AssertionError("target-producing code ran during preparation")
        with (
            patch.object(ExactSpiderBoundedDFSWorker, "__call__", side_effect=forbidden),
            patch.object(
                ExactSpiderLiveCodexExecutorFactory,
                "__call__",
                side_effect=forbidden,
            ),
            patch.object(
                exact_components,
                "prepare_exact_spider_leaf_lean_goal",
                side_effect=forbidden,
            ),
            patch.object(
                exact_components,
                "prepare_exact_spider_assembly_lean_goal",
                side_effect=forbidden,
            ),
        ):
            cls.launch = prepare_exact_spider_batch_launch(
                ROOT,
                cls.runtime_root / "store",
                cls.runtime_root / "research.sqlite3",
                live_config,
                classification="target-free-shell-test",
                lean_build_step=lambda _staging: None,
                dfs_node_limit=10_000,
                max_steps=16,
                max_failures=8,
                max_codex_wall_time_ms=10_000,
                max_codex_tool_calls=8,
                max_codex_network_requests=8,
            )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_plan_seed_boundary_and_all_execution_routes_are_bound(self) -> None:
        launch = self.launch
        self.assertIsInstance(launch, PreparedExactSpiderBatchLaunch)
        self.assertIsInstance(launch.adapter, ExactSpiderBatchResearchCampaignAdapter)
        self.assertIsInstance(
            launch.attempt_executor,
            ExactSpiderBatchHeterogeneousAttemptExecutor,
        )
        self.assertIsInstance(launch.lean_executor, DeterministicLeanAttemptExecutor)
        self.assertEqual(
            len(launch.attempt_executor.static_worker_identity_digests),
            8,
        )
        self.assertEqual(
            set(launch.attempt_executor.static_worker_identity_digests),
            set(launch.adapter.static_worker_checker_identity_digests),
        )
        plan = launch.plan
        self.assertEqual(ExactSpiderBatchCampaignPlan.from_bytes(plan.to_bytes()), plan)
        self.assertEqual(
            plan.frozen_package_directory,
            DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY,
        )
        self.assertEqual(plan.workflow_payload_digest, launch.seed.workflow.payload_digest)
        self.assertEqual(
            plan.coordinator_derivation_identity_digest,
            launch.seed.workflow.coordinator_derivation_identity_digest,
        )
        self.assertEqual(
            launch.adapter.coordinator_derivation_identity_digest,
            launch.locator.coordinator_derivation_identity_digest,
        )
        self.assertEqual(plan.max_codex_wall_time_ms, 10_000)
        self.assertEqual(plan.max_codex_tool_calls, 8)
        self.assertEqual(plan.max_codex_network_requests, 8)
        self.assertEqual(
            plan.max_dfs_wall_time_ms,
            DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS,
        )
        self.assertEqual(launch.max_dfs_wall_time_ms, plan.max_dfs_wall_time_ms)
        self.assertIn(
            plan.payload_digest,
            launch.seed.initial_graph.opaque_observation_digests,
        )
        manifest_bytes = launch.codex_boundary_manifest.to_bytes()
        self.assertNotIn(b"offline-exact-spider-shell-fixture", manifest_bytes)
        self.assertEqual(
            launch.codex_executor_factory.config.worker_config_for_role(
                "constructor"
            ).internet_access,
            True,
        )

    def test_first_decision_publishes_with_one_coordinator_identity(self) -> None:
        with open_exact_spider_batch_execution(self.launch) as opened:
            decision = opened.runner.advance_to_open_decision(
                opened.seed.spec,
                opened.seed.initial_graph,
                opened.adapter,
            )
            self.assertIsInstance(decision, ResearchStepDecision)
            assert isinstance(decision, ResearchStepDecision)
            expected = self.launch.locator.coordinator_derivation_identity_digest
            self.assertEqual(opened.seed.workflow.coordinator_derivation_identity_digest, expected)
            self.assertEqual(opened.seed.plan.coordinator_derivation_identity_digest, expected)
            self.assertEqual(opened.adapter.coordinator_derivation_identity_digest, expected)
            self.assertEqual(decision.coordinator_derivation_identity_digest, expected)
            work, action = work_order_for_open_decision(
                opened.observation.journal,
                opened.seed.spec.campaign_digest,
                adapter=opened.adapter,
            )
            self.assertEqual(work.coordinator_derivation_identity_digest, expected)
            exchange = LocalResearchWorkExchange(opened.observation.store)
            self.assertEqual(exchange.publish(work, action), work)

    def test_heterogeneous_executor_routes_generic_exact_lean_action(self) -> None:
        pool = ExactSpiderSelectionPool.from_edge_count(16)
        selection = ExactSpiderHashSelection.from_pool(
            pool,
            selection_domain="synthetic-exact16-preflight-v1",
            source_commit="1" * 40,
        )
        manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-exact16-shell-router-v1",
            pool=pool,
            selection=selection,
        )
        workflow = ExactSpiderBatchWorkflow.from_manifest(
            manifest,
            dfs_node_limit=10_000,
            coordinator_derivation_identity_digest=sha256_digest(
                b"synthetic shell router coordinator"
            ),
        )
        instance = manifest.instances[0]
        certificate = GracefulLabelingCertificate(
            instance_payload_digest=instance.payload_digest,
            graph_payload_digest=spider_graph(instance).payload_digest,
            vertex_labels=(
                0,
                16,
                6,
                15,
                7,
                14,
                5,
                13,
                10,
                12,
                8,
                3,
                9,
                11,
                4,
                2,
                1,
            ),
        )
        route = ExactSpiderCandidateRoute(
            manifest_payload_digest=manifest.payload_digest,
            workflow_payload_digest=workflow.payload_digest,
            instance_payload_digest=instance.payload_digest,
            leaf_ordinal=0,
            exploration_memo_payload_digest=sha256_digest(b"synthetic memo"),
            route=LEAF_ROUTE_PROMOTION,
            candidate_payload_digest=certificate.payload_digest,
            route_receipt_payload_digest=sha256_digest(b"synthetic route receipt"),
            configured_dfs_node_limit=workflow.dfs_node_limit,
            dfs_nodes_visited=0,
        )
        goal = prepare_exact_spider_leaf_lean_goal(
            self.launch.store,
            manifest=manifest,
            workflow=workflow,
            leaf_ordinal=0,
            task_claim_digest=sha256_digest(b"synthetic leaf claim"),
            certificate=certificate,
            candidate_route=route,
            base_project_payload_digest=(
                self.launch.locator.lean_base_project_payload_digest
            ),
        )
        action = build_exact_spider_lean_action(
            adapter_id=self.launch.adapter.adapter_id,
            frontier_digest=self.launch.seed.initial_graph.initial_state_digest,
            goal=goal,
        )
        inputs = {
            digest: self.launch.store.get(digest)
            for digest in {
                action.envelope.target_digest,
                *action.envelope.context_digests,
            }
        }
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "failed",
            None,
            "synthetic routed failure",
            "measured",
            0,
            0,
            0,
            0,
        )
        expected = CheckedResearchAttempt(action, None, telemetry, None)
        with patch.object(
            DeterministicLeanAttemptExecutor,
            "execute",
            return_value=expected,
        ) as execute:
            observed = self.launch.attempt_executor.execute(action, inputs)
        self.assertEqual(observed, expected)
        execute.assert_called_once_with(action, inputs)

    def test_prepare_observe_and_reopen_remain_target_free(self) -> None:
        with open_exact_spider_batch_observation(self.launch) as opened:
            snapshot = opened.observer.snapshot()
            self.assertEqual(snapshot.campaign_digest, self.launch.locator.campaign_digest)
            self.assertEqual(snapshot.resources.completed_steps, 0)
            self.assertEqual(snapshot.resources.failed_steps, 0)
        with (
            patch.object(
                ExactSpiderBoundedDFSWorker,
                "__call__",
                side_effect=AssertionError("finder ran during reopen"),
            ),
            patch.object(
                ExactSpiderLiveCodexExecutorFactory,
                "__call__",
                side_effect=AssertionError("Codex ran during reopen"),
            ),
        ):
            with open_exact_spider_batch_execution(self.launch) as opened:
                self.assertEqual(opened.seed.spec, self.launch.seed.spec)
                self.assertEqual(
                    opened.seed.plan.max_dfs_wall_time_ms,
                    self.launch.max_dfs_wall_time_ms,
                )
                self.assertEqual(
                    opened.observation.journal.resume(
                        self.launch.locator.campaign_digest
                    ).completed_steps,
                    0,
                )

    def test_dfs_budget_is_visible_on_action_without_invoking_finder(self) -> None:
        dfs_wall_time_ms = 123_456
        forbidden = AssertionError("bounded DFS finder was invoked")
        with patch.object(
            ExactSpiderBoundedDFSWorker,
            "__call__",
            side_effect=forbidden,
        ):
            launch = prepare_exact_spider_batch_launch(
                ROOT,
                self.runtime_root / "dfs-budget-store",
                self.runtime_root / "dfs-budget.sqlite3",
                self.live_config,
                classification="bounded-dfs-budget-visibility-test",
                lean_build_step=lambda _staging: None,
                dfs_node_limit=10_000,
                max_steps=16,
                max_failures=8,
                max_dfs_wall_time_ms=dfs_wall_time_ms,
                max_codex_wall_time_ms=10_000,
                max_codex_tool_calls=8,
                max_codex_network_requests=8,
            )
            with open_exact_spider_batch_execution(launch) as opened:
                live_decision = opened.runner.advance_to_open_decision(
                    opened.seed.spec,
                    opened.seed.initial_graph,
                    opened.adapter,
                )
                self.assertIsInstance(live_decision, ResearchStepDecision)
                assert isinstance(live_decision, ResearchStepDecision)
                live_action = opened.observation.journal.load_proposed_action(
                    live_decision.selected_action_digest
                )
                failed_live = CheckedResearchAttempt(
                    live_action,
                    None,
                    ResearchNodeTelemetry(
                        live_action.envelope.payload_digest,
                        live_action.binding.worker_identity_digest,
                        "failed",
                        None,
                        "synthetic live failure before deterministic fallback",
                        "measured",
                        0,
                        0,
                        0,
                        0,
                    ),
                    None,
                )
                opened.runner.accept_checked_attempt(
                    opened.seed.spec.campaign_digest,
                    opened.adapter,
                    failed_live,
                )

                fallback_decision = opened.runner.advance_to_open_decision(
                    opened.seed.spec,
                    opened.seed.initial_graph,
                    opened.adapter,
                )
                self.assertIsInstance(fallback_decision, ResearchStepDecision)
                assert isinstance(fallback_decision, ResearchStepDecision)
                fallback_action = opened.observation.journal.load_proposed_action(
                    fallback_decision.selected_action_digest
                )
                fallback_inputs = {
                    digest: opened.observation.store.get(digest)
                    for digest in {
                        fallback_action.envelope.target_digest,
                        *fallback_action.envelope.context_digests,
                    }
                }
                fallback_attempt = opened.attempt_executor.execute(
                    fallback_action,
                    fallback_inputs,
                )
                opened.runner.accept_checked_attempt(
                    opened.seed.spec.campaign_digest,
                    opened.adapter,
                    fallback_attempt,
                )

                dfs_decision = opened.runner.advance_to_open_decision(
                    opened.seed.spec,
                    opened.seed.initial_graph,
                    opened.adapter,
                )
                self.assertIsInstance(dfs_decision, ResearchStepDecision)
                assert isinstance(dfs_decision, ResearchStepDecision)
                dfs_action = opened.observation.journal.load_proposed_action(
                    dfs_decision.selected_action_digest
                )
                self.assertEqual(
                    dfs_action.binding.action_kind,
                    BOUNDED_DFS_ACTION_KIND,
                )
                self.assertEqual(
                    dfs_action.envelope.budget.max_wall_time_ms,
                    dfs_wall_time_ms,
                )

    def test_dfs_budget_must_be_below_campaign_and_matches_at_reopen(self) -> None:
        with patch.object(
            exact_launch,
            "build_exact_spider_batch_repository_snapshot",
            side_effect=AssertionError("invalid budget reached snapshot preparation"),
        ):
            with self.assertRaisesRegex(
                ExactSpiderBatchLaunchError,
                "positive and below campaign wall time",
            ):
                prepare_exact_spider_batch_launch(
                    ROOT,
                    self.runtime_root / "invalid-dfs-budget-store",
                    self.runtime_root / "invalid-dfs-budget.sqlite3",
                    self.live_config,
                    lean_build_step=lambda _staging: None,
                    max_wall_time_ms=DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS,
                    max_dfs_wall_time_ms=DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS,
                )

        mismatched = replace(
            self.launch,
            max_dfs_wall_time_ms=self.launch.max_dfs_wall_time_ms - 1,
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchLaunchError,
            "action budgets differ",
        ):
            open_exact_spider_batch_execution(mismatched)

    def test_snapshot_is_selected_package_specific_and_source_only(self) -> None:
        first = build_exact_spider_batch_repository_snapshot(ROOT)
        second = build_exact_spider_batch_repository_snapshot(ROOT)
        self.assertEqual(first, second)
        with tarfile.open(fileobj=BytesIO(first), mode="r:") as archive:
            names = tuple(item.name for item in archive)
        self.assertIn(
            f"{DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY}/instances.json",
            names,
        )
        self.assertIn("src/proofgraph_spider_exact_batch/executor.py", names)
        self.assertIn("src/proofgraph_spider_exact_batch/guided_search.py", names)
        self.assertNotIn(
            "problems/hoffmann_ostenhof_3dc_exact44_batch3/instances.json",
            names,
        )
        self.assertFalse(any("/.lake/" in f"/{name}/" for name in names))

    def test_finder_identity_rejects_guided_or_legacy_callable_substitution(
        self,
    ) -> None:
        ordinary = exact_spider_bounded_dfs_implementation_identity(
            self.launch.frozen_package,
            self.launch.seed.workflow,
        )
        self.assertEqual(ordinary, self.launch.plan.finder_implementation_digest)
        with patch.object(
            exact_launch.guided_search_module,
            "search_graceful_spider_guided",
            object(),
        ):
            with self.assertRaisesRegex(
                ExactSpiderBatchLaunchError,
                "callable was substituted",
            ):
                exact_spider_bounded_dfs_implementation_identity(
                    self.launch.frozen_package,
                    self.launch.seed.workflow,
                )
        with patch.object(
            exact_launch.guided_search_module,
            "_legacy_search_graceful_spider",
            object(),
        ):
            with self.assertRaisesRegex(
                ExactSpiderBatchLaunchError,
                "callable was substituted",
            ):
                exact_spider_bounded_dfs_implementation_identity(
                    self.launch.frozen_package,
                    self.launch.seed.workflow,
                )

    def test_reopen_rejects_included_source_mutation_before_backends(self) -> None:
        isolated = self.runtime_root / "isolated-repository"
        for relative in (
            "src/proofgraph",
            "src/proofgraph_graphs",
            "src/proofgraph_research",
            "src/proofgraph_spider_exact_batch",
            "src/proofgraph_spider_research",
            "src/proofgraph_spiders",
            DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY,
        ):
            source = ROOT / relative
            target = isolated / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, target)
        isolated_launch = replace(self.launch, repository_root=isolated)
        with open_exact_spider_batch_execution(isolated_launch):
            pass
        changed = isolated / "src/proofgraph_spiders/models.py"
        changed.write_bytes(changed.read_bytes() + b"\n# mutation fixture\n")
        with patch.object(
            exact_launch,
            "_execution_stack",
            side_effect=AssertionError("backends constructed before snapshot check"),
        ):
            with self.assertRaisesRegex(
                ExactSpiderBatchLaunchError,
                "repository snapshot differs",
            ):
                open_exact_spider_batch_execution(isolated_launch)


if __name__ == "__main__":
    unittest.main()
