from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph_research.distributed_activity import (
    ExperimentalDistributedActivityStore,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedHTTPError,
    DistributedWorkerPrincipal,
    FencedBrokerService,
    MAX_CLAIM_RESPONSE_BYTES,
    create_distributed_server,
    serve_in_thread,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.distributed_wire import CompletionBundle
from proofgraph_research.network_http import _NetworkHandler
from proofgraph_research.runtime_activity import ResearchRuntimeActivityRecord

from tests import test_research_experimental_sqlite_broker as broker_fixtures


class _AdversarialPeer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        mode: str,
        *,
        redirect_url: str = "",
    ) -> None:
        self.mode = mode
        self.redirect_url = redirect_url
        self.authorization_headers: list[str] = []
        super().__init__(("127.0.0.1", 0), _AdversarialPeerHandler)


class _AdversarialPeerHandler(BaseHTTPRequestHandler):
    server: _AdversarialPeer

    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def do_POST(self) -> None:
        authorization = self.headers.get("Authorization")
        if authorization is not None:
            self.server.authorization_headers.append(authorization)
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            self.rfile.read(length)
        if self.server.mode == "redirect":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", self.server.redirect_url)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return
        if self.server.mode == "oversized":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(MAX_CLAIM_RESPONSE_BYTES + 1))
            self.send_header("Connection", "close")
            self.end_headers()
            return
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()


def _serve_peer(peer: _AdversarialPeer) -> tuple[threading.Thread, str]:
    thread = threading.Thread(target=peer.serve_forever, daemon=True)
    thread.start()
    host, port = peer.server_address[:2]
    return thread, f"http://{host}:{port}"


class DistributedHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.fixture._publish()

        self.fence = CoordinatorFence.acquire(self.fixture.root / "runtime")
        self.addCleanup(self.fence.close)
        self.principal = DistributedWorkerPrincipal(
            principal_id="worker-principal-1",
            bearer_token="A" * 64,
            bootstrap_manifest_digest=broker_fixtures.digest("worker-bootstrap"),
            capabilities=(
                (
                    self.fixture.action.binding.worker_identity_digest,
                    self.fixture.action.binding.checker_identity_digest,
                ),
            ),
        )
        self.activity_store = ExperimentalDistributedActivityStore(
            self.fixture.root / "distributed-activity.sqlite3"
        )
        service = FencedBrokerService(
            self.fixture.broker,
            self.fence,
            activity_recorder=self.activity_store,
        )
        self.server = create_distributed_server(
            "127.0.0.1",
            0,
            service,
            (self.principal,),
        )
        self.thread, base_url = serve_in_thread(self.server)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.client = DistributedHTTPClient(base_url, self.principal.bearer_token)

    def test_timed_out_queued_claim_does_not_consume_a_delivery(self):
        """A busy coordinator must not lease work to a departed HTTP caller."""
        client = DistributedHTTPClient(
            self.client.base_url, self.principal.bearer_token, timeout_seconds=0.1,
        )
        original = self.server.service.claim
        entered, settled = threading.Event(), threading.Event()

        def observed_claim(*args, **kwargs):
            entered.set()
            try:
                return original(*args, **kwargs)
            finally:
                settled.set()

        with patch.object(self.server.service, "claim", side_effect=observed_claim):
            with ThreadPoolExecutor(max_workers=1) as pool:
                with self.fence.guard():
                    pending = pool.submit(
                        client.claim, "queued-worker",
                        self.fixture.action.binding.worker_identity_digest,
                        self.fixture.action.binding.checker_identity_digest,
                    )
                    self.assertTrue(entered.wait(2), "claim did not reach the server")
                    with self.assertRaises(DistributedHTTPError) as failure:
                        pending.result(timeout=2)
                    self.assertEqual(failure.exception.reason_code, "transport_unavailable")
                self.assertTrue(settled.wait(2), "queued handler did not finish")
        state = self.fixture.broker.state(self.fixture.work.work_digest)
        self.assertEqual(state.status, "pending")
        self.assertEqual(state.delivery_count, 0)
        # The next live request still gets its first delivery, not a retry.
        grant = self.client.claim(
            "live-worker", self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        self.assertEqual(grant.credential.generation, 1)

    def test_claim_expiry_after_priority_resolution_preserves_pending_work(self):
        service = FencedBrokerService(
            self.fixture.broker, self.fence, claim_campaign_priorities=lambda: None,
        )
        with patch("proofgraph_research.distributed_http.time.monotonic",
                   side_effect=(0.0, 0.0, 2.0)):
            with self.assertRaises(DistributedHTTPError) as expired:
                service.claim(
                    self.principal, "late-policy",
                    self.fixture.action.binding.worker_identity_digest,
                    self.fixture.action.binding.checker_identity_digest,
                    request_deadline=1.0,
                )
        self.assertEqual((expired.exception.status, expired.exception.reason_code),
                         (503, "claim_request_expired"))
        state = self.fixture.broker.state(self.fixture.work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 0))

    def test_claim_budget_includes_network_transaction_wait(self):
        """Exercise the network handler without requiring a PostgreSQL server."""
        entered, release, settled = (threading.Event() for _ in range(3))

        @contextmanager
        def session():
            entered.set()
            try:
                if not release.wait(2):
                    raise AssertionError("test did not release transaction wait")
                yield SimpleNamespace(worker_service=lambda: self.server.service)
            finally:
                settled.set()

        self.server.RequestHandlerClass = _NetworkHandler
        self.server.operator_api = False
        self.server._local = threading.local()
        self.server.runtime = SimpleNamespace(session=session)
        client = DistributedHTTPClient(
            self.client.base_url, self.principal.bearer_token, timeout_seconds=0.1,
        )
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(
                client.claim, "queued-network-worker",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
            )
            try:
                self.assertTrue(entered.wait(2))
                with self.assertRaises(DistributedHTTPError):
                    pending.result(timeout=2)
            finally:
                release.set()
            self.assertTrue(settled.wait(2))
        state = self.fixture.broker.state(self.fixture.work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 0))

    def test_discovery_channel_is_lease_scoped_and_optional(self):
        grant = self.client.claim("updates", self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest)
        self.assertFalse(self.client.discovery_updates(grant, 0)["available"])
        calls = []
        def updates(envelope, after):
            calls.append((envelope, after))
            return {"profile": "proofgraph.discovery-update/1", "cursor": after + 1, "available": True}
        self.server.service._discovery_updates = updates
        self.assertEqual(self.client.discovery_updates(grant, 2)["cursor"], 3)
        self.assertEqual(calls, [(grant.work_bundle.action.envelope, 2)])
        with self.assertRaises(DistributedHTTPError) as bad_cursor:
            self.client.discovery_updates(grant, -1)
        self.assertEqual(bad_cursor.exception.status, 400)
        with self.assertRaises(DistributedHTTPError) as unauthorized:
            DistributedHTTPClient(self.client.base_url, "B" * 64).discovery_updates(grant, 0)
        self.assertEqual(unauthorized.exception.status, 401)
        with self.assertRaises(DistributedHTTPError) as wrong_owner:
            self.server.service.discovery_updates(replace(self.principal, principal_id="another-worker"),
                grant.credential, 0)
        self.assertEqual(wrong_owner.exception.status, 403)
        self.fixture.clock.value = grant.lease_expires_ns + 1
        with self.assertRaises(DistributedHTTPError) as expired:
            self.client.discovery_updates(grant, 0)
        self.assertEqual(expired.exception.status, 409)
        self.assertEqual(len(calls), 1)

    def test_claim_admission_is_rechecked_under_coordinator_fence(self) -> None:
        service = FencedBrokerService(
            self.fixture.broker,
            self.fence,
            claim_admission_open=lambda: False,
        )
        server = create_distributed_server(
            "127.0.0.1",
            0,
            service,
            (self.principal,),
        )
        thread, base_url = serve_in_thread(server)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = DistributedHTTPClient(base_url, self.principal.bearer_token)
        pending_before = self.fixture.broker.counts.pending

        with self.assertRaises(DistributedHTTPError) as closed:
            client.claim(
                "worker-deadline-race",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
            )

        self.assertEqual(closed.exception.status, 409)
        self.assertEqual(closed.exception.reason_code, "claim_admission_closed")
        self.assertEqual(self.fixture.broker.counts.pending, pending_before)
        self.assertEqual(self.fixture.broker.counts.leased, 0)

    def test_existing_lease_io_bypasses_slow_coordinator_reconciliation(self) -> None:
        grant = self.client.claim(
            "worker-slow-reconciliation",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None
        coordinator_entered = threading.Event()
        coordinator_release = threading.Event()

        def hold_coordinator_guard() -> None:
            with self.fence.guard():
                coordinator_entered.set()
                coordinator_release.wait(timeout=5)

        thread = threading.Thread(target=hold_coordinator_guard)
        thread.start()
        self.assertTrue(coordinator_entered.wait(timeout=2))
        try:
            self.fixture.clock.value = grant.lease_expires_ns - 1
            first_input = grant.work_bundle.input_manifest[0]
            payload = self.client.input_blob(grant, first_input.payload_digest)
            first_input.require_payload(payload)
            renewed = self.client.heartbeat(grant)
            self.assertGreater(
                renewed.lease_expires_ns,
                grant.lease_expires_ns,
            )
            # Cross the original deadline while the scheduler is still held.
            # The independently renewed generation must remain live.
            self.fixture.clock.value = grant.lease_expires_ns + 1
            state = self.fixture.broker.state(
                grant.work_bundle.work_order.work_digest
            )
            self.assertEqual(state.status, "leased")
            self.assertEqual(state.generation, 1)
            self.assertEqual(state.delivery_count, 1)
            self.assertEqual(self.fixture.broker.counts.dead_letter, 0)
        finally:
            coordinator_release.set()
            thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_slow_discovery_snapshot_does_not_block_live_heartbeats(self) -> None:
        """Advisory evidence packing must not hold the common lease lock."""
        from proofgraph_research.discovery_updates import UPDATE_PROFILE
        grant = self.client.claim(
            "worker-slow-evidence",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None
        entered, release = threading.Event(), threading.Event()

        def slow_update(envelope, after):
            self.assertEqual(envelope, grant.work_bundle.node_envelope)
            entered.set()
            self.assertTrue(release.wait(5), "snapshot test did not release builder")
            return {"profile": UPDATE_PROFILE, "cursor": after, "available": True}

        self.server.service._discovery_updates = slow_update
        with ThreadPoolExecutor(max_workers=2) as pool:
            update = pool.submit(self.client.discovery_updates, grant, 0)
            try:
                self.assertTrue(entered.wait(2))
                self.fixture.clock.value = grant.lease_expires_ns - 1
                heartbeat = pool.submit(self.client.heartbeat, grant)
                renewed = heartbeat.result(timeout=2)
                self.assertGreater(renewed.lease_expires_ns, grant.lease_expires_ns)
                # Keep the original generation alive past its initial expiry,
                # although the evidence builder is deliberately still blocked.
                self.fixture.clock.value = grant.lease_expires_ns + 1
                self.assertEqual(self.fixture.broker.state(self.fixture.work.work_digest).status, "leased")
            finally:
                release.set()
            self.assertTrue(update.result(timeout=2)["available"])
        self.assertEqual(self.fixture.broker.counts.dead_letter, 0)

    def test_discovery_snapshot_rechecks_lease_after_slow_build(self) -> None:
        """An advisory response cannot escape after its generation expires."""
        grant = self.client.claim(
            "worker-stale-evidence",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        assert grant is not None

        def expire_during_build(envelope, after):
            self.fixture.clock.value = grant.lease_expires_ns
            return {"profile": "proofgraph.discovery-update/1", "cursor": after, "available": True}

        self.server.service._discovery_updates = expire_during_build
        with self.assertRaises(DistributedHTTPError) as stale:
            self.client.discovery_updates(grant, 0)
        self.assertEqual(stale.exception.reason_code, "lease_lost")

    def test_heartbeat_does_not_read_research_payloads(self) -> None:
        grant = self.client.claim(
            "worker-large-corpus",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        assert grant is not None
        self.fixture.clock.value = grant.lease_expires_ns - 1
        with patch.object(self.fixture.broker, "_ordinary_inputs", side_effect=AssertionError("heartbeat reread the corpus")):
            renewed = self.client.heartbeat(grant)
        self.assertGreater(renewed.lease_expires_ns, grant.lease_expires_ns)

    def test_slow_completion_input_validation_does_not_block_heartbeat(self) -> None:
        grant = self.client.claim(
            "worker-slow-completion",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        assert grant is not None
        completion = CompletionBundle.bind(grant.work_bundle, self.fixture._attempt(grant.work_bundle.action))
        entered, release = threading.Event(), threading.Event()
        resolve = self.server.service._resolved_inputs

        def slow_inputs(lease):
            entered.set()
            self.assertTrue(release.wait(5))
            return resolve(lease)

        with patch.object(self.server.service, "_resolved_inputs", side_effect=slow_inputs):
            with ThreadPoolExecutor(max_workers=2) as pool:
                pending = pool.submit(self.client.complete, grant, completion)
                try:
                    self.assertTrue(entered.wait(2))
                    self.fixture.clock.value = grant.lease_expires_ns - 1
                    renewed = pool.submit(self.client.heartbeat, grant).result(timeout=2)
                    self.assertGreater(renewed.lease_expires_ns, grant.lease_expires_ns)
                    self.fixture.clock.value = grant.lease_expires_ns + 1
                finally:
                    release.set()
                self.assertEqual(pending.result(timeout=2), completion.completion.completion_digest)

    def test_authenticated_claim_inputs_heartbeat_and_idempotent_completion(self) -> None:
        with self.assertRaises(DistributedHTTPError) as unauthorized:
            DistributedHTTPClient(self.client.base_url, "B" * 64).claim(
                "worker-1",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
            )
        self.assertEqual(unauthorized.exception.status, 401)

        with self.assertRaises(DistributedHTTPError) as forbidden:
            self.client.claim(
                "worker-1",
                broker_fixtures.digest("unregistered-worker"),
                self.fixture.action.binding.checker_identity_digest,
            )
        self.assertEqual(forbidden.exception.status, 403)

        grant = self.client.claim(
            "worker-1",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None
        self.assertEqual(grant.credential.coordinator_epoch, self.fence.epoch.epoch)
        self.assertEqual(
            grant.work_bundle.work_order.work_digest,
            self.fixture.work.work_digest,
        )

        inputs = {
            item.payload_digest: self.client.input_blob(grant, item.payload_digest)
            for item in grant.work_bundle.input_manifest
        }
        self.assertEqual(grant.work_bundle.require_input_payloads(inputs), inputs)
        extended = self.client.heartbeat(grant)
        self.assertGreaterEqual(extended.lease_expires_ns, grant.lease_expires_ns)

        work = extended.work_bundle.work_order
        activity = ResearchRuntimeActivityRecord(
            campaign_digest=work.campaign_digest,
            action_digest=work.action_digest,
            node_envelope_digest=work.node_envelope_digest,
            phase="model_running",
            sequence=1,
            started_at_unix_ms=1,
            updated_at_unix_ms=2,
            elapsed_ms=1,
            event_count=1,
            tool_calls=0,
            network_requests=0,
            stdout_bytes=0,
            stderr_bytes=0,
            active_tool_types=(),
            last_event_type=None,
            last_item_type=None,
        )
        self.assertEqual(self.client.report_activity(extended, activity), "recorded")
        self.assertEqual(self.client.report_activity(extended, activity), "duplicate")
        activity_snapshot = self.activity_store.observe(
            campaign_digest=work.campaign_digest,
        )
        self.assertEqual(activity_snapshot.counts.total, 1)
        self.assertEqual(
            activity_snapshot.activity_rows[0].principal_id,
            self.principal.principal_id,
        )
        self.assertEqual(
            activity_snapshot.activity_rows[0].consumer_id,
            extended.credential.consumer_id,
        )
        with self.assertRaises(DistributedHTTPError) as activity_conflict:
            self.client.report_activity(
                extended,
                replace(activity, event_count=2),
            )
        self.assertEqual(
            (
                activity_conflict.exception.status,
                activity_conflict.exception.reason_code,
            ),
            (409, "activity_conflict"),
        )

        attempt = self.fixture._attempt(extended.work_bundle.action)
        bundle = CompletionBundle.bind(extended.work_bundle, attempt)
        completion_digest = self.client.complete(extended, bundle)
        self.assertEqual(completion_digest, bundle.completion.completion_digest)
        self.assertEqual(self.client.complete(extended, bundle.to_bytes()), completion_digest)
        conflicting = CompletionBundle.bind(
            extended.work_bundle,
            self.fixture._attempt(
                extended.work_bundle.action,
                diagnostic="conflicting-retry",
            ),
        )
        with self.assertRaises(DistributedHTTPError) as conflict:
            self.client.complete(extended, conflicting)
        self.assertEqual(
            (conflict.exception.status, conflict.exception.reason_code),
            (409, "completion_conflict"),
        )
        result = self.fixture.broker.result(self.fixture.work.work_digest)
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result.attempt, attempt)

    def test_empty_queue_epoch_rejection_and_non_loopback_requires_tls(self) -> None:
        with self.assertRaises(DistributedHTTPError) as ambiguous_principal:
            DistributedWorkerPrincipal(
                principal_id="ambiguous:principal",
                bearer_token="C" * 64,
                bootstrap_manifest_digest=broker_fixtures.digest(
                    "ambiguous-bootstrap"
                ),
                capabilities=self.principal.capabilities,
            )
        self.assertEqual(
            ambiguous_principal.exception.reason_code,
            "invalid_principal_id",
        )
        with self.assertRaises(DistributedHTTPError) as ambiguous_consumer:
            self.client.claim(
                "ambiguous:consumer",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
            )
        self.assertEqual(
            ambiguous_consumer.exception.reason_code,
            "invalid_consumer_id",
        )

        grant = self.client.claim(
            "worker-1",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        self.assertIsNone(
            self.client.claim(
                "worker-2",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
            )
        )
        assert grant is not None
        stale = type(grant.credential)(
            coordinator_epoch=grant.credential.coordinator_epoch + 1,
            consumer_id=grant.credential.consumer_id,
            generation=grant.credential.generation,
            lease_token=grant.credential.lease_token,
            work_digest=grant.credential.work_digest,
        )
        stale_grant = type(grant)(stale, grant.lease_expires_ns, grant.work_bundle)
        with self.assertRaises(DistributedHTTPError) as lost:
            self.client.heartbeat(stale_grant)
        self.assertEqual((lost.exception.status, lost.exception.reason_code), (409, "lease_lost"))

        with self.assertRaises(DistributedHTTPError) as insecure:
            create_distributed_server(
                "0.0.0.0",
                0,
                FencedBrokerService(self.fixture.broker, self.fence),
                (self.principal,),
            )
        self.assertEqual(insecure.exception.reason_code, "tls_required_for_non_loopback")

    def test_expired_lease_redelivers_and_stale_remote_capability_is_rejected(self) -> None:
        first = self.client.claim(
            "worker-1",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(first)
        assert first is not None
        self.fixture.clock.value = first.lease_expires_ns
        second = self.client.claim(
            "worker-2",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(second)
        assert second is not None
        self.assertEqual(second.credential.generation, first.credential.generation + 1)
        with self.assertRaises(DistributedHTTPError) as stale:
            self.client.input_blob(first, first.work_bundle.input_manifest[0].payload_digest)
        self.assertEqual(
            (stale.exception.status, stale.exception.reason_code),
            (409, "lease_lost"),
        )
        bundle = CompletionBundle.bind(
            second.work_bundle,
            self.fixture._attempt(second.work_bundle.action),
        )
        self.assertEqual(
            self.client.complete(second, bundle),
            bundle.completion.completion_digest,
        )

    def test_client_rejects_remote_plaintext_redirects_and_oversized_bodies(
        self,
    ) -> None:
        with self.assertRaises(DistributedHTTPError) as plaintext:
            DistributedHTTPClient("http://192.0.2.1:8080", "D" * 64)
        self.assertEqual(
            plaintext.exception.reason_code,
            "plaintext_requires_loopback",
        )

        sink = _AdversarialPeer("sink")
        sink_thread, sink_url = _serve_peer(sink)
        redirect = _AdversarialPeer(
            "redirect",
            redirect_url=f"{sink_url}/credential-sink",
        )
        redirect_thread, redirect_url = _serve_peer(redirect)
        try:
            redirect_client = DistributedHTTPClient(redirect_url, "R" * 64)
            with self.assertRaises(DistributedHTTPError) as redirected:
                redirect_client.claim(
                    "worker-redirect-test",
                    self.fixture.action.binding.worker_identity_digest,
                    self.fixture.action.binding.checker_identity_digest,
                )
            self.assertEqual(redirected.exception.status, HTTPStatus.FOUND)
            self.assertEqual(
                redirect.authorization_headers,
                ["Bearer " + "R" * 64],
            )
            self.assertEqual(sink.authorization_headers, [])
        finally:
            redirect.shutdown()
            redirect.server_close()
            redirect_thread.join(timeout=5)
            sink.shutdown()
            sink.server_close()
            sink_thread.join(timeout=5)

        oversized = _AdversarialPeer("oversized")
        oversized_thread, oversized_url = _serve_peer(oversized)
        try:
            oversized_client = DistributedHTTPClient(oversized_url, "O" * 64)
            with self.assertRaises(DistributedHTTPError) as too_large:
                oversized_client.claim(
                    "worker-response-cap-test",
                    self.fixture.action.binding.worker_identity_digest,
                    self.fixture.action.binding.checker_identity_digest,
                )
            self.assertEqual(
                (too_large.exception.status, too_large.exception.reason_code),
                (502, "response_too_large"),
            )
        finally:
            oversized.shutdown()
            oversized.server_close()
            oversized_thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
