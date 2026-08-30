from __future__ import annotations

from pathlib import Path
import stat
import unittest
from unittest import mock

from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.codex_worker import CodexWorkerProgress
from proofgraph_research.distributed_activity import (
    ExperimentalDistributedActivityStore,
)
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
    DistributedWorkerRetryableError,
)
from proofgraph_research.runtime_activity import ResearchRuntimeActivitySink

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
        self.activity_store = ExperimentalDistributedActivityStore(
            self.fixture.root / "distributed-activity.sqlite3"
        )
        server = create_distributed_server(
            "127.0.0.1",
            0,
            FencedBrokerService(
                self.fixture.broker,
                self.fence,
                activity_recorder=self.activity_store,
            ),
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
        self.base_url = base_url
        self.principal = principal
        self.route = route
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

    def _restarted_agent(
        self,
        executor: FixtureExecutor,
    ) -> DistributedWorkerAgent:
        return DistributedWorkerAgent(
            DistributedHTTPClient(self.base_url, self.principal.bearer_token),
            consumer_id="logical-worker-1",
            capabilities=(self.route,),
            attempt_executor=executor,
            cache=FilesystemContentAddressedStore(
                self.fixture.root / "worker-cache"
            ),
            spool_directory=self.spool,
            heartbeat_interval_seconds=0.01,
            completion_attempts=1,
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
        spooled = tuple(
            (self.spool / "acknowledged" / "durably_completed").glob(
                "*.completion-outbox.json"
            )
        )
        self.assertEqual(len(spooled), 1)
        self.assertGreater(Path(spooled[0]).stat().st_size, 0)
        self.assertEqual(stat.S_IMODE(self.spool.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(spooled[0].stat().st_mode), 0o600)
        self.assertEqual(self.agent.run_once().status, "idle")
        self.assertEqual(self.executor.calls, 1)
        broker_result = self.fixture.broker.result(self.fixture.work.work_digest)
        self.assertIsNotNone(broker_result)
        assert broker_result is not None
        self.assertEqual(
            result.completion_digest,
            broker_result.completion.completion_digest,
        )

    def test_worker_relays_existing_sidecar_without_activity_authority(self) -> None:
        activity_path = self.fixture.root / "worker-runtime-activity.json"
        ResearchRuntimeActivitySink(
            activity_path,
            campaign_digest=self.fixture.work.campaign_digest,
            action_digest=self.fixture.work.action_digest,
        )(
            CodexWorkerProgress(
                node_envelope_digest=self.fixture.work.node_envelope_digest,
                phase="model_running",
                sequence=3,
                elapsed_ms=20,
                event_count=2,
                tool_calls=1,
                network_requests=1,
                stdout_bytes=100,
                stderr_bytes=0,
            )
        )
        agent = DistributedWorkerAgent(
            DistributedHTTPClient(self.base_url, self.principal.bearer_token),
            consumer_id="logical-worker-1",
            capabilities=(self.route,),
            attempt_executor=self.executor,
            cache=self.cache,
            spool_directory=self.spool,
            heartbeat_interval_seconds=0.01,
            runtime_activity_path=activity_path,
            activity_report_interval_seconds=0.01,
            retry_delay_seconds=0,
        )

        result = agent.run_once()

        self.assertEqual(result.status, "completed")
        snapshot = self.activity_store.observe(
            campaign_digest=self.fixture.work.campaign_digest
        )
        self.assertEqual(snapshot.counts.total, 1)
        activity = snapshot.activity_rows[0]
        self.assertEqual(activity.action_digest, self.fixture.work.action_digest)
        self.assertEqual(activity.sequence, 3)
        self.assertEqual(activity.principal_id, self.principal.principal_id)
        self.assertEqual(activity.authority_effect, "none")
        self.assertFalse(activity.closure_created)

    def test_redelivery_spools_a_new_generation_without_stale_conflict(self) -> None:
        changing = FixtureExecutor(self.fixture, vary_attempts=True)
        self.agent.attempt_executor = changing
        self.agent.completion_attempts = 1
        with mock.patch.object(
            self.agent.client,
            "complete",
            side_effect=DistributedHTTPError(503, "transport_unavailable"),
        ):
            with self.assertRaises(DistributedWorkerRetryableError):
                self.agent.run_once()
        first_spool = tuple(
            (self.spool / "pending").glob("*.completion-outbox.json")
        )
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
        stale = tuple(
            (self.spool / "quarantine" / "stale_lease").glob(
                "*.completion-outbox.json"
            )
        )
        acknowledged = tuple(
            (self.spool / "acknowledged" / "durably_completed").glob(
                "*.completion-outbox.json"
            )
        )
        self.assertEqual(len(stale), 1)
        self.assertEqual(len(acknowledged), 1)
        self.assertIn("generation-1", stale[0].name)
        self.assertIn("generation-2", acknowledged[0].name)
        self.assertNotEqual(stale[0].read_bytes(), acknowledged[0].read_bytes())

    def test_restart_replays_current_lease_without_reexecution(self) -> None:
        self.agent.completion_attempts = 1
        with mock.patch.object(
            self.agent.client,
            "complete",
            side_effect=DistributedHTTPError(503, "transport_unavailable"),
        ):
            with self.assertRaises(DistributedWorkerRetryableError):
                self.agent.run_once()
        pending = tuple(
            (self.spool / "pending").glob("*.completion-outbox.json")
        )
        self.assertEqual(len(pending), 1)
        exact_outbox = pending[0].read_bytes()
        self.assertEqual(self.executor.calls, 1)

        restarted_executor = FixtureExecutor(self.fixture, vary_attempts=True)
        restarted = self._restarted_agent(restarted_executor)
        result = restarted.run_once()
        self.assertEqual(result.status, "completed")
        self.assertEqual(restarted_executor.calls, 0)
        acknowledged = tuple(
            (self.spool / "acknowledged" / "durably_completed").glob(
                "*.completion-outbox.json"
            )
        )
        self.assertEqual(len(acknowledged), 1)
        self.assertEqual(acknowledged[0].read_bytes(), exact_outbox)
        self.assertEqual(tuple((self.spool / "pending").iterdir()), ())

    def test_unknown_completion_conflict_is_not_retryable(self) -> None:
        self.agent.completion_attempts = 1
        with mock.patch.object(
            self.agent.client,
            "complete",
            side_effect=DistributedHTTPError(409, "unexpected_conflict"),
        ):
            with self.assertRaises(DistributedWorkerError) as caught:
                self.agent.run_once()
        self.assertNotIsInstance(
            caught.exception,
            DistributedWorkerRetryableError,
        )
        self.assertEqual(
            len(tuple((self.spool / "pending").glob("*.completion-outbox.json"))),
            1,
        )

    def test_restart_accepts_idempotent_receipt_after_response_loss(self) -> None:
        self.agent.completion_attempts = 1
        complete = self.agent.client.complete

        def complete_then_drop_response(grant, payload):  # type: ignore[no-untyped-def]
            complete(grant, payload)
            raise DistributedHTTPError(503, "transport_unavailable")

        with mock.patch.object(
            self.agent.client,
            "complete",
            side_effect=complete_then_drop_response,
        ):
            with self.assertRaises(DistributedWorkerRetryableError):
                self.agent.run_once()
        pending = tuple(
            (self.spool / "pending").glob("*.completion-outbox.json")
        )
        self.assertEqual(len(pending), 1)
        exact_outbox = pending[0].read_bytes()
        self.assertIsNotNone(
            self.fixture.broker.result(self.fixture.work.work_digest)
        )

        restarted_executor = FixtureExecutor(self.fixture, vary_attempts=True)
        restarted = self._restarted_agent(restarted_executor)
        result = restarted.run_once()
        self.assertEqual(result.status, "completed")
        self.assertEqual(restarted_executor.calls, 0)
        acknowledged = tuple(
            (self.spool / "acknowledged" / "durably_completed").glob(
                "*.completion-outbox.json"
            )
        )
        self.assertEqual(len(acknowledged), 1)
        self.assertEqual(acknowledged[0].read_bytes(), exact_outbox)
        self.assertEqual(restarted.run_once().status, "idle")

    def test_malformed_outbox_is_retained_before_new_work(self) -> None:
        malformed_payload = b'{"not":"a canonical completion outbox"}\n'
        malformed = self.spool / "pending" / "malformed.completion-outbox.json"
        malformed.write_bytes(malformed_payload)

        result = self.agent.run_once()
        self.assertEqual(result.status, "completed")
        retained = tuple((self.spool / "quarantine" / "malformed").iterdir())
        self.assertEqual(len(retained), 1)
        self.assertEqual(retained[0].read_bytes(), malformed_payload)
        self.assertEqual(self.executor.calls, 1)

    def test_other_coordinator_outbox_is_retained_and_scan_continues(self) -> None:
        self.agent.completion_attempts = 1
        with mock.patch.object(
            self.agent.client,
            "complete",
            side_effect=DistributedHTTPError(503, "transport_unavailable"),
        ):
            with self.assertRaises(DistributedWorkerRetryableError):
                self.agent.run_once()
        pending = tuple(
            (self.spool / "pending").glob("*.completion-outbox.json")
        )
        self.assertEqual(len(pending), 1)
        exact_outbox = pending[0].read_bytes()

        other_origin = self.base_url.replace("127.0.0.1", "localhost")
        self.assertNotEqual(other_origin, self.base_url)
        other_client = DistributedHTTPClient(
            other_origin,
            self.principal.bearer_token,
        )
        restarted_executor = FixtureExecutor(self.fixture, vary_attempts=True)
        restarted = DistributedWorkerAgent(
            other_client,
            consumer_id="logical-worker-1",
            capabilities=(self.route,),
            attempt_executor=restarted_executor,
            cache=FilesystemContentAddressedStore(
                self.fixture.root / "worker-cache"
            ),
            spool_directory=self.spool,
            heartbeat_interval_seconds=0.01,
            completion_attempts=1,
            retry_delay_seconds=0,
        )
        with mock.patch.object(other_client, "claim", return_value=None) as claim:
            self.assertEqual(restarted.run_once().status, "idle")
        claim.assert_called_once_with("logical-worker-1", *self.route)
        retained = tuple(
            (self.spool / "quarantine" / "coordinator_mismatch").iterdir()
        )
        self.assertEqual(len(retained), 1)
        self.assertEqual(retained[0].read_bytes(), exact_outbox)
        self.assertEqual(restarted_executor.calls, 0)

    def test_authorization_rejection_is_retained_and_scan_continues(self) -> None:
        self.agent.completion_attempts = 1
        with mock.patch.object(
            self.agent.client,
            "complete",
            side_effect=DistributedHTTPError(503, "transport_unavailable"),
        ):
            with self.assertRaises(DistributedWorkerRetryableError):
                self.agent.run_once()
        pending = tuple(
            (self.spool / "pending").glob("*.completion-outbox.json")
        )
        self.assertEqual(len(pending), 1)
        pending_path = pending[0]
        exact_outbox = pending_path.read_bytes()

        restarted_executor = FixtureExecutor(self.fixture, vary_attempts=True)
        restarted = self._restarted_agent(restarted_executor)
        for status in (401, 403):
            with self.subTest(status=status):
                if not pending_path.exists():
                    pending_path.write_bytes(exact_outbox)
                with (
                    mock.patch.object(
                        restarted.client,
                        "complete",
                        side_effect=DistributedHTTPError(
                            status,
                            "authorization_failed",
                        ),
                    ),
                    mock.patch.object(
                        restarted.client,
                        "claim",
                        return_value=None,
                    ) as claim,
                ):
                    self.assertEqual(restarted.run_once().status, "idle")
                claim.assert_called_once_with("logical-worker-1", *self.route)

        retained = tuple(
            (self.spool / "quarantine" / "authorization_rejected").iterdir()
        )
        self.assertEqual(len(retained), 2)
        self.assertEqual(
            {item.read_bytes() for item in retained},
            {exact_outbox},
        )
        self.assertEqual(restarted_executor.calls, 0)


if __name__ == "__main__":
    unittest.main()
