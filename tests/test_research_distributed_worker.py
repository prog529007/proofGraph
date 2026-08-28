from __future__ import annotations

from pathlib import Path
import unittest
from unittest import mock

from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedHTTPError,
    DistributedWorkerPrincipal,
    FencedBrokerService,
    create_distributed_server,
    serve_in_thread,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.distributed_worker import (
    DistributedWorkerAgent,
    DistributedWorkerError,
)

from tests import test_research_experimental_sqlite_broker as broker_fixtures


class FixtureExecutor:
    def __init__(
        self,
        fixture: broker_fixtures.ExperimentalSQLiteBrokerTests,
        *,
        vary_attempts: bool = False,
    ) -> None:
        self.fixture = fixture
        self.calls = 0
        self.vary_attempts = vary_attempts

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        self.calls += 1
        self.assert_inputs = resolved_inputs
        return self.fixture._attempt(
            action,
            diagnostic=(
                f"worker-attempt-{self.calls}"
                if self.vary_attempts
                else "durable-valid"
            ),
        )


class DistributedWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.fixture._publish()
        self.fence = CoordinatorFence.acquire(self.fixture.root / "runtime")
        self.addCleanup(self.fence.close)
        route = (
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        principal = DistributedWorkerPrincipal(
            "worker-principal",
            "W" * 64,
            broker_fixtures.digest("worker-bootstrap"),
            (route,),
        )
        server = create_distributed_server(
            "127.0.0.1",
            0,
            FencedBrokerService(self.fixture.broker, self.fence),
            (principal,),
        )
        thread, base_url = serve_in_thread(server)
        self.server = server
        self.thread = thread
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.executor = FixtureExecutor(self.fixture)
        self.cache = FilesystemContentAddressedStore(self.fixture.root / "worker-cache")
        self.spool = self.fixture.root / "worker-spool"
        self.agent = DistributedWorkerAgent(
            DistributedHTTPClient(base_url, principal.bearer_token),
            consumer_id="logical-worker-1",
            capabilities=(route,),
            attempt_executor=self.executor,
            cache=self.cache,
            spool_directory=self.spool,
            heartbeat_interval_seconds=0.01,
            retry_delay_seconds=0,
        )

    def test_worker_uses_separate_cache_spools_then_completes_once(self) -> None:
        result = self.agent.run_once()
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.work_digest, self.fixture.work.work_digest)
        self.assertEqual(self.executor.calls, 1)
        for digest_value in self.fixture.work.input_blob_digests:
            self.assertEqual(
                self.cache.get(digest_value),
                self.fixture.store.get(digest_value),
            )
        spooled = tuple(self.spool.glob("*.completion.json"))
        self.assertEqual(len(spooled), 1)
        self.assertGreater(Path(spooled[0]).stat().st_size, 0)
        self.assertEqual(self.agent.run_once().status, "idle")
        self.assertEqual(self.executor.calls, 1)
        broker_result = self.fixture.broker.result(self.fixture.work.work_digest)
        self.assertIsNotNone(broker_result)
        assert broker_result is not None
        self.assertEqual(
            result.completion_digest,
            broker_result.completion.completion_digest,
        )

    def test_redelivery_spools_a_new_generation_without_stale_conflict(self) -> None:
        changing = FixtureExecutor(self.fixture, vary_attempts=True)
        self.agent.attempt_executor = changing
        with mock.patch.object(
            self.agent.client,
            "complete",
            side_effect=DistributedHTTPError(503, "transport_unavailable"),
        ):
            with self.assertRaises(DistributedWorkerError):
                self.agent.run_once()
        first_spool = tuple(self.spool.glob("*.completion.json"))
        self.assertEqual(len(first_spool), 1)
        self.assertIn("generation-1", first_spool[0].name)

        # Expiry creates a new lease generation for the same immutable work.
        # A stochastic retry may have different completion bytes and therefore
        # must retain a distinct spool record instead of conflicting with the
        # failed generation.
        self.fixture.clock.value = 10_000
        result = self.agent.run_once()
        self.assertEqual(result.status, "completed")
        self.assertEqual(changing.calls, 2)
        spooled = tuple(sorted(self.spool.glob("*.completion.json")))
        self.assertEqual(len(spooled), 2)
        self.assertIn("generation-1", spooled[0].name)
        self.assertIn("generation-2", spooled[1].name)
        self.assertNotEqual(spooled[0].read_bytes(), spooled[1].read_bytes())


if __name__ == "__main__":
    unittest.main()
