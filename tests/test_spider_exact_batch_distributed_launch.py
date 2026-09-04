from __future__ import annotations

from dataclasses import replace
import multiprocessing
import stat
import unittest
from unittest import mock

from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_spider_exact_batch.distributed_launch import (
    ExactSpiderDistributedLaunchConfig,
    ExactSpiderDistributedLaunchError,
    exact_spider_distributed_route_inventory,
    prepare_exact_spider_distributed_launch,
    run_exact_spider_distributed_launch,
)
from proofgraph_spider_exact_batch.launch import (
    build_exact_spider_batch_attempt_executor,
    open_exact_spider_batch_execution,
)
from proofgraph_spider_research.end_to_end_lean import (
    deterministic_lean_checker_identity,
    deterministic_lean_worker_identity,
)

from tests import test_spider_exact_batch_launch as launch_fixtures


class ExactSpiderDistributedLaunchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Reuse the target-free Exact-Spider shell fixture: its Codex executable
        # is a local no-output stub, and its Lean prebuild is also a no-op.
        launch_fixtures.ExactSpiderBatchLaunchTests.setUpClass()
        cls.fixture_class = launch_fixtures.ExactSpiderBatchLaunchTests
        cls.launch = cls.fixture_class.launch
        cls.root = cls.fixture_class.runtime_root

    @classmethod
    def tearDownClass(cls) -> None:
        cls.fixture_class.tearDownClass()

    def _prepare(self, name: str, *, worker_count: int = 2):
        return prepare_exact_spider_distributed_launch(
            self.launch,
            ExactSpiderDistributedLaunchConfig(
                distributed_root=(self.root / name).resolve(strict=False),
                worker_count=worker_count,
                lease_duration_ns=5_000_000_000,
                heartbeat_interval_seconds=0.1,
                worker_poll_interval_seconds=0.02,
                coordinator_poll_interval_seconds=0.02,
                client_timeout_seconds=10,
                run_timeout_seconds=180,
                shutdown_grace_seconds=5,
            ),
        )

    def test_manifest_topology_and_ui_pin_every_exact_route_and_path(self) -> None:
        prepared = self._prepare("distributed-topology")
        routes = exact_spider_distributed_route_inventory(self.launch)
        self.assertEqual(len(routes), 11)
        self.assertEqual(prepared.bootstrap_manifest.route_inventory, routes)
        self.assertIn(
            (
                deterministic_lean_worker_identity(),
                deterministic_lean_checker_identity(),
            ),
            routes,
        )
        self.assertEqual(
            prepared.bootstrap_manifest.payload_digest,
            prepared.worker_bootstrap.manifest.payload_digest,
        )
        manifest_bytes = prepared.bootstrap_manifest.to_bytes()
        self.assertNotIn(b"offline-exact-spider-shell-fixture", manifest_bytes)
        self.assertNotIn(self.launch.ledger_path.as_posix().encode(), manifest_bytes)
        self.assertNotIn(self.launch.store_root.as_posix().encode(), manifest_bytes)

        self.assertNotEqual(prepared.broker_database_path, self.launch.ledger_path)
        self.assertNotEqual(prepared.worker_cache_root(0), prepared.worker_cache_root(1))
        self.assertNotEqual(prepared.worker_spool_root(0), prepared.worker_spool_root(1))
        self.assertNotEqual(prepared.worker_cache_root(0), self.launch.store_root)
        self.assertIn("--distributed-state", prepared.web_ui_argv())
        self.assertIn("--distributed-activity", prepared.web_ui_argv())
        self.assertEqual(
            prepared.web_ui_kwargs()["distributed_state_path"],
            prepared.broker_database_path,
        )
        self.assertEqual(
            prepared.web_ui_kwargs()["distributed_activity_path"],
            prepared.activity_database_path,
        )
        self.assertIn(
            prepared.activity_database_path.as_posix().encode(),
            prepared.topology_payload,
        )
        self.assertIn(
            prepared.worker_activity_path(0).as_posix().encode(),
            prepared.topology_payload,
        )
        self.assertNotIn(b"offline-exact-spider-shell-fixture", prepared.topology_payload)

    def test_worker_executor_builds_on_an_empty_independent_cache(self) -> None:
        prepared = self._prepare("distributed-empty-worker-cache", worker_count=1)
        cache_root = prepared.worker_cache_root(0)
        self.assertEqual(tuple(path for path in cache_root.rglob("*") if path.is_file()), ())
        cache = FilesystemContentAddressedStore(cache_root)
        campaign_seed = prepared.worker_bootstrap.campaign_seed_for_store(cache)
        executor = build_exact_spider_batch_attempt_executor(
            store=cache,
            campaign_seed=campaign_seed,
            base_project_payload_digest=(
                prepared.bootstrap_manifest.lean_base_project_payload_digest
            ),
            live_codex_config=prepared.worker_bootstrap.live_codex_config,
            expected_manifest=prepared.worker_bootstrap.codex_boundary_manifest,
            runtime_activity_path=prepared.worker_activity_path(0),
            max_dfs_wall_time_ms=prepared.worker_bootstrap.max_dfs_wall_time_ms,
            max_codex_wall_time_ms=prepared.worker_bootstrap.max_codex_wall_time_ms,
            max_codex_tool_calls=prepared.worker_bootstrap.max_codex_tool_calls,
            max_codex_network_requests=(
                prepared.worker_bootstrap.max_codex_network_requests
            ),
        )
        self.assertIs(executor.store, cache)
        self.assertEqual(
            set(executor.static_worker_identity_digests),
            set(self.launch.attempt_executor.static_worker_identity_digests),
        )
        self.assertNotEqual(
            tuple(path for path in cache_root.rglob("*") if path.is_file()),
            (),
        )

    def test_preparation_rejects_coordinator_path_overlap(self) -> None:
        with self.assertRaises(ExactSpiderDistributedLaunchError):
            prepare_exact_spider_distributed_launch(
                self.launch,
                ExactSpiderDistributedLaunchConfig(
                    distributed_root=self.launch.store_root,
                ),
            )

    def test_config_rejects_nonfinite_timing_values(self) -> None:
        root = (self.root / "distributed-nonfinite-config").resolve(strict=False)
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaises(ExactSpiderDistributedLaunchError):
                    ExactSpiderDistributedLaunchConfig(
                        distributed_root=root,
                        run_timeout_seconds=value,
                    )

    def test_topology_is_durable_create_or_exact_match(self) -> None:
        prepared = self._prepare("distributed-durable-topology")
        self.assertEqual(
            prepared.topology_manifest_path.read_bytes(),
            prepared.topology_payload,
        )
        self.assertEqual(
            stat.S_IMODE(prepared.topology_manifest_path.stat().st_mode),
            0o600,
        )
        reopened = prepare_exact_spider_distributed_launch(
            self.launch,
            prepared.config,
        )
        self.assertEqual(reopened.topology_digest, prepared.topology_digest)
        with self.assertRaises(ExactSpiderDistributedLaunchError):
            prepare_exact_spider_distributed_launch(
                self.launch,
                replace(
                    prepared.config,
                    coordinator_poll_interval_seconds=0.03,
                ),
            )
        prepared.topology_manifest_path.chmod(0o644)
        with self.assertRaises(ExactSpiderDistributedLaunchError):
            prepare_exact_spider_distributed_launch(
                self.launch,
                prepared.config,
            )

    def test_partial_spawn_failure_reaps_already_started_worker(self) -> None:
        prepared = self._prepare("distributed-partial-spawn-failure")
        original_start = multiprocessing.context.SpawnProcess.start
        starts = 0

        def fail_second(process):  # type: ignore[no-untyped-def]
            nonlocal starts
            starts += 1
            if starts == 2:
                raise RuntimeError("injected second spawn failure")
            return original_start(process)

        with mock.patch.object(
            multiprocessing.context.SpawnProcess,
            "start",
            new=fail_second,
        ):
            with self.assertRaisesRegex(RuntimeError, "second spawn failure"):
                run_exact_spider_distributed_launch(prepared)
        self.assertFalse(
            any(
                child.name.startswith("exact-spider-worker-")
                for child in multiprocessing.active_children()
            )
        )

    def test_event_creation_failure_still_closes_server(self) -> None:
        prepared = self._prepare("distributed-event-creation-failure")
        fake_server = mock.Mock()
        fake_thread = mock.Mock()
        fake_thread.is_alive.return_value = False
        fake_context = mock.Mock()
        fake_context.Event.side_effect = RuntimeError("injected event failure")
        module = "proofgraph_spider_exact_batch.distributed_launch"
        with (
            mock.patch(f"{module}.create_distributed_server", return_value=fake_server),
            mock.patch(
                f"{module}.serve_in_thread",
                return_value=(fake_thread, "http://127.0.0.1:43210"),
            ),
            mock.patch(f"{module}.multiprocessing.get_context", return_value=fake_context),
        ):
            with self.assertRaisesRegex(RuntimeError, "event failure"):
                run_exact_spider_distributed_launch(prepared)
        fake_server.shutdown.assert_called_once_with()
        fake_server.server_close.assert_called_once_with()
        fake_thread.join.assert_called_once_with(timeout=5)

    def test_z_spawned_workers_poll_across_multiple_publish_cycles(self) -> None:
        prepared = self._prepare("distributed-no-external-run")

        # Leave the first completion in the hardest restart window: the
        # journal terminal is durable, but the broker acknowledgment is not.
        # The launcher must import/ack this outbox before publishing step 2.
        with CoordinatorFence.acquire(prepared.fence_directory) as fence:
            with open_exact_spider_batch_execution(self.launch) as opened:
                with ExperimentalSQLiteResearchBroker(
                    prepared.broker_database_path,
                    opened.observation.store,
                    lease_duration_ns=prepared.config.lease_duration_ns,
                    max_deliveries=prepared.config.max_deliveries,
                ) as broker:
                    coordinator = FencedDistributedResearchCoordinator(
                        ExperimentalDistributedResearchCoordinator(
                            opened.runner,
                            broker,
                        ),
                        fence,
                    )
                    work = coordinator.advance_and_reconcile(
                        opened.seed.spec,
                        opened.seed.initial_graph,
                        opened.adapter,
                        max_deliveries=prepared.config.max_deliveries,
                    )
                    self.assertIs(type(work), ResearchWorkOrder)
                    assert type(work) is ResearchWorkOrder
                    lease = broker.claim(
                        "prestart-agent",
                        work.worker_identity_digest,
                        work.checker_identity_digest,
                    )
                    self.assertIsNotNone(lease)
                    assert lease is not None
                    attempt = opened.attempt_executor.execute(
                        lease.action,
                        lease.resolved_inputs(),
                    )
                    completion = broker.complete(lease, attempt)
                    opened.runner.accept_work_completion(
                        opened.seed.spec.campaign_digest,
                        opened.adapter,
                        work,
                        completion,
                        attempt,
                    )
                    self.assertEqual(broker.state(work.work_digest).status, "completed")

        report = run_exact_spider_distributed_launch(prepared)
        self.assertTrue(prepared.activity_database_path.is_file())
        self.assertEqual(
            report.campaign_result.spec.campaign_digest,
            self.launch.locator.campaign_digest,
        )
        self.assertGreater(report.imported_completions, 1)
        self.assertEqual(report.imported_completions, len(report.deliveries))
        self.assertEqual(report.deliveries[0].consumer_id, "prestart-agent")
        spawned_consumers = {
            item.consumer_id for item in report.workers if item.completed_deliveries
        }
        self.assertTrue(
            {item.consumer_id for item in report.deliveries[1:]}.issubset(
                spawned_consumers
            )
        )
        self.assertEqual(
            sum(item.completed_deliveries for item in report.workers),
            report.imported_completions - 1,
        )
        self.assertTrue(all(item.clean_shutdown for item in report.workers))
        self.assertTrue(any(item.idle_polls > 0 for item in report.workers))
        for index, worker in enumerate(report.workers):
            self.assertEqual(
                worker.principal_id,
                f"exact-spider-worker-{index:03d}",
            )


if __name__ == "__main__":
    unittest.main()
