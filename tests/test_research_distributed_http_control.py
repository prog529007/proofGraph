from __future__ import annotations

from pathlib import Path
import shutil
import ssl
import subprocess
import time
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.distributed_backends import (
    MAX_CONTROLLED_CLAIM_CAMPAIGNS,
)
from proofgraph_research.distributed_control import (
    CONTROL_SCOPES,
    ControlWorkerCapability,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    DistributedControlRequest,
    DistributedWorkerActivationRequest,
    DistributedWorkerDrainAcknowledgement,
    DrainWorkerCommand,
    ExperimentalDistributedControlPlane,
    JoinWorkerCommand,
    PauseCampaignCommand,
    PrioritizeCampaignCommand,
    ResumeCampaignCommand,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedHTTPError,
    FencedBrokerService,
    WORKER_CONTROL_RECEIPT_PROFILE,
    create_distributed_server,
    create_mtls_client_context,
    create_mtls_server_context,
    serve_in_thread,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.distributed_static import StaticCoordinatorEndpoint
from proofgraph_research.distributed_wire import CompletionBundle
from proofgraph_research.distributed_worker import DistributedWorkerAgent

from tests import test_research_experimental_sqlite_broker as broker_fixtures


class _FixtureExecutor:
    def __init__(self, fixture) -> None:  # type: ignore[no-untyped-def]
        self.fixture = fixture
        self.calls = 0

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        self.calls += 1
        return self.fixture._attempt(action)


def _der_digest(path: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))
    if type(der) is str:  # pragma: no cover - older Python compatibility
        der = der.encode("latin1")
    return sha256_digest(der)


def _create_mtls_material(root: Path) -> None:
    def openssl(*arguments: str) -> None:
        subprocess.run(
            (shutil.which("openssl") or "openssl", *arguments),
            cwd=root,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )

    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
        "-days", "1", "-subj", "/CN=ProofGraph Control Test CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem",
    )
    for identity, common_name, purpose in (
        ("server", "127.0.0.1", "serverAuth"),
        ("client", "dynamic-worker", "clientAuth"),
    ):
        openssl(
            "req", "-newkey", "rsa:2048", "-sha256", "-nodes",
            "-subj", f"/CN={common_name}",
            "-keyout", f"{identity}.key", "-out", f"{identity}.csr",
        )
        extension = root / f"{identity}.ext"
        lines = (
            "basicConstraints=CA:FALSE",
            "keyUsage=digitalSignature,keyEncipherment",
            f"extendedKeyUsage={purpose}",
            *(('subjectAltName=IP:127.0.0.1',) if identity == "server" else ()),
        )
        extension.write_text("\n".join(lines) + "\n", encoding="ascii")
        openssl(
            "x509", "-req", "-sha256", "-days", "1",
            "-in", f"{identity}.csr", "-CA", "ca.pem",
            "-CAkey", "ca.key", "-CAcreateserial",
            "-out", f"{identity}.pem", "-extfile", f"{identity}.ext",
        )


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is unavailable")
class DistributedHTTPControlTests(unittest.TestCase):
    OPERATOR_TOKEN = "O" * 64
    WORKER_TOKEN = "W" * 64

    def setUp(self) -> None:
        self.fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.fixture._publish()
        self.tls_root = self.fixture.root / "control-mtls"
        self.tls_root.mkdir(mode=0o700)
        _create_mtls_material(self.tls_root)
        self.fence = CoordinatorFence.acquire(self.fixture.root / "control-runtime")
        self.addCleanup(self.fence.close)
        operator = DistributedControlOperator(
            principal_id="operator",
            scopes=tuple(sorted(CONTROL_SCOPES)),
        )
        self.control = ExperimentalDistributedControlPlane(
            coordinator_id="coordinator-control",
            fence=self.fence,
            operator_credentials=(
                DistributedControlOperatorCredential(
                    operator,
                    self.OPERATOR_TOKEN,
                ),
            ),
            campaign_digests=(self.fixture.work.campaign_digest,),
        )
        capability = ControlWorkerCapability(
            worker_identity_digest=(
                self.fixture.action.binding.worker_identity_digest
            ),
            checker_identity_digest=(
                self.fixture.action.binding.checker_identity_digest
            ),
        )
        join = self._operator_request(
            JoinWorkerCommand(
                principal_id="dynamic-worker",
                bootstrap_manifest_digest=broker_fixtures.digest(
                    "dynamic-bootstrap"
                ),
                client_certificate_digest=_der_digest(
                    self.tls_root / "client.pem"
                ),
                capabilities=(capability,),
            ),
            key="join-dynamic-worker",
        )
        self.control.apply_operator_request(
            join,
            bearer_token=self.OPERATOR_TOKEN,
            worker_credential_token=self.WORKER_TOKEN,
        )
        self.enrollment_digest = join.command.enrollment_digest

        context = create_mtls_server_context(
            certificate_file=str(self.tls_root / "server.pem"),
            private_key_file=str(self.tls_root / "server.key"),
            client_ca_file=str(self.tls_root / "ca.pem"),
        )
        self.server = create_distributed_server(
            "127.0.0.1",
            0,
            FencedBrokerService(
                self.fixture.broker,
                self.fence,
                control_plane=self.control,
            ),
            (),
            tls_context=context,
        )
        self.thread, base_url = serve_in_thread(self.server)
        self.addCleanup(self._close_server)
        endpoint = StaticCoordinatorEndpoint(
            coordinator_id="coordinator-control",
            base_url=base_url,
            coordinator_identity_digest=broker_fixtures.digest(
                "coordinator-control-identity"
            ),
            server_certificate_digest=_der_digest(
                self.tls_root / "server.pem"
            ),
        )
        client_context = create_mtls_client_context(
            server_ca_file=str(self.tls_root / "ca.pem"),
            certificate_file=str(self.tls_root / "client.pem"),
            private_key_file=str(self.tls_root / "client.key"),
        )
        self.client = DistributedHTTPClient(
            endpoint,
            self.WORKER_TOKEN,
            tls_context=client_context,
        )

    def _close_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _operator_request(self, command, *, key: str):  # type: ignore[no-untyped-def]
        now = time.time_ns() // 1_000_000
        return DistributedControlRequest.bind(
            coordinator_id="coordinator-control",
            coordinator_epoch=self.fence.epoch.epoch,
            operator_principal_id="operator",
            idempotency_key=key,
            expected_revision=self.control.revision,
            issued_at_unix_ms=now,
            expires_at_unix_ms=now + 60_000,
            command=command,
        )

    def _apply(self, command, *, key: str):  # type: ignore[no-untyped-def]
        return self.control.apply_operator_request(
            self._operator_request(command, key=key),
            bearer_token=self.OPERATOR_TOKEN,
        )

    def _agent(self, suffix: str = "worker") -> tuple[DistributedWorkerAgent, _FixtureExecutor]:
        route = (
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        executor = _FixtureExecutor(self.fixture)
        return (
            DistributedWorkerAgent(
                self.client,
                consumer_id=f"dynamic-agent-{suffix}",
                capabilities=(route,),
                attempt_executor=executor,
                cache=FilesystemContentAddressedStore(
                    self.fixture.root / f"dynamic-worker-cache-{suffix}"
                ),
                spool_directory=(
                    self.fixture.root / f"dynamic-worker-spool-{suffix}"
                ),
                heartbeat_interval_seconds=0.01,
                control_principal_id="dynamic-worker",
                control_enrollment_digest=self.enrollment_digest,
                retry_delay_seconds=0,
            ),
            executor,
        )

    def test_service_rejects_control_from_another_coordinator_lifetime(self) -> None:
        other_fence = CoordinatorFence.acquire(
            self.fixture.root / "other-control-runtime"
        )
        self.addCleanup(other_fence.close)
        other_control = ExperimentalDistributedControlPlane(
            coordinator_id="coordinator-control",
            fence=other_fence,
            operator_credentials=(
                DistributedControlOperatorCredential(
                    DistributedControlOperator(
                        principal_id="operator",
                        scopes=tuple(sorted(CONTROL_SCOPES)),
                    ),
                    self.OPERATOR_TOKEN,
                ),
            ),
            campaign_digests=(self.fixture.work.campaign_digest,),
        )
        with self.assertRaises(DistributedHTTPError) as mismatch:
            FencedBrokerService(
                self.fixture.broker,
                self.fence,
                control_plane=other_control,
            )
        self.assertEqual(mismatch.exception.reason_code, "control_fence_mismatch")

    def test_non_durable_claim_pages_historical_campaign_registrations(self) -> None:
        for index in range(MAX_CONTROLLED_CLAIM_CAMPAIGNS):
            self.control.register_campaign(
                broker_fixtures.digest(f"historical-campaign-{index}"),
                priority=1_000,
            )
        policy = self.control.active_campaign_priority_view()
        self.assertEqual(
            len(policy.active_campaigns),
            MAX_CONTROLLED_CLAIM_CAMPAIGNS + 1,
        )
        self.assertEqual(policy.active_campaigns[-1].priority, 0)

        now = time.time_ns() // 1_000_000
        activation = DistributedWorkerActivationRequest.bind(
            coordinator_id="coordinator-control",
            coordinator_epoch=self.fence.epoch.epoch,
            worker_principal_id="dynamic-worker",
            enrollment_digest=self.enrollment_digest,
            idempotency_key="activate-paged-worker",
            expected_revision=self.control.revision,
            issued_at_unix_ms=now,
            expires_at_unix_ms=now + 60_000,
        )
        self.client.activate_worker(activation)

        grant = self.client.claim(
            "paged-process",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None
        self.assertEqual(
            grant.work_bundle.work_order.work_digest,
            self.fixture.work.work_digest,
        )

    def test_dynamic_activation_scheduling_drain_and_idempotent_ack(self) -> None:
        pending_status = self.client.worker_control_status(
            worker_principal_id="dynamic-worker",
            enrollment_digest=self.enrollment_digest,
        )
        self.assertEqual(pending_status.worker.state, "pending")
        self.assertEqual(pending_status.authority_effect, "none")
        now = time.time_ns() // 1_000_000
        activation = DistributedWorkerActivationRequest.bind(
            coordinator_id="coordinator-control",
            coordinator_epoch=self.fence.epoch.epoch,
            worker_principal_id="dynamic-worker",
            enrollment_digest=self.enrollment_digest,
            idempotency_key="activate-dynamic-worker",
            expected_revision=self.control.revision,
            issued_at_unix_ms=now,
            expires_at_unix_ms=now + 60_000,
        )
        activated = self.client.activate_worker(activation)
        self.assertFalse(activated.replayed)
        self.assertTrue(self.client.activate_worker(activation).replayed)
        self.assertTrue(self.control.worker_may_claim("dynamic-worker"))

        self._apply(
            PauseCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest
            ),
            key="pause-campaign",
        )
        self.assertIsNone(
            self.client.claim(
                "remote-process",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
            )
        )
        self.assertEqual(
            self.fixture.broker.state(self.fixture.work.work_digest).status,
            "pending",
        )
        self._apply(
            ResumeCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest
            ),
            key="resume-campaign",
        )
        self._apply(
            PrioritizeCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest,
                priority=25,
            ),
            key="prioritize-campaign",
        )
        grant = self.client.claim(
            "remote-process",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None

        self._apply(
            DrainWorkerCommand(principal_id="dynamic-worker"),
            key="drain-dynamic-worker",
        )
        # Lost activation responses remain replayable even after a later
        # operator command has advanced both revision and lifecycle state.
        self.assertTrue(self.client.activate_worker(activation).replayed)
        self.assertFalse(self.control.worker_may_claim("dynamic-worker"))
        now = time.time_ns() // 1_000_000
        acknowledgement = DistributedWorkerDrainAcknowledgement.bind(
            coordinator_id="coordinator-control",
            coordinator_epoch=self.fence.epoch.epoch,
            worker_principal_id="dynamic-worker",
            enrollment_digest=self.enrollment_digest,
            idempotency_key="ack-dynamic-drained",
            expected_revision=self.control.revision,
            issued_at_unix_ms=now,
            expires_at_unix_ms=now + 60_000,
        )
        with self.assertRaises(DistributedHTTPError) as premature:
            self.client.acknowledge_drained(acknowledgement)
        self.assertEqual(
            (premature.exception.status, premature.exception.reason_code),
            (409, "worker_has_active_lease"),
        )

        extended = self.client.heartbeat(grant)
        attempt = self.fixture._attempt(extended.work_bundle.action)
        completion = CompletionBundle.bind(extended.work_bundle, attempt)
        self.client.complete(extended, completion)

        drained = self.client.acknowledge_drained(acknowledgement)
        self.assertFalse(drained.replayed)
        self.assertTrue(self.client.acknowledge_drained(acknowledgement).replayed)
        worker = self.control.snapshot().workers[0]
        self.assertEqual(worker.state, "drained")

        swapped_response = canonical_json_bytes(
            {
                "profile": WORKER_CONTROL_RECEIPT_PROFILE,
                "receipt": drained.receipt.to_dict(),
                "replayed": False,
            }
        )
        with mock.patch.object(
            self.client,
            "_request_bytes",
            return_value=swapped_response,
        ):
            with self.assertRaises(DistributedHTTPError) as swapped:
                self.client.activate_worker(activation)
        self.assertEqual(
            swapped.exception.reason_code,
            "worker_control_receipt_mismatch",
        )
        with mock.patch.object(self.client, "_request_bytes", return_value=None):
            with self.assertRaises(DistributedHTTPError) as missing:
                self.client.activate_worker(activation)
        self.assertEqual(
            missing.exception.reason_code,
            "worker_control_response_missing",
        )

    def test_dynamic_worker_agent_activates_runs_and_acknowledges_drain(self) -> None:
        agent, executor = self._agent()

        completed = agent.run_once()

        self.assertEqual(completed.status, "completed")
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            self.control.snapshot(audit_limit=0).workers[0].state,
            "active",
        )
        self._apply(
            DrainWorkerCommand(principal_id="dynamic-worker"),
            key="drain-dynamic-agent",
        )

        stopped = agent.run_once()

        self.assertEqual(stopped.status, "idle")
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            self.control.snapshot(audit_limit=0).workers[0].state,
            "drained",
        )

    def test_worker_refreshes_after_unrelated_activation_revision_race(self) -> None:
        agent, executor = self._agent("activation-race")
        original_activate = self.client.activate_worker
        raced = False

        def activate_with_race(request):  # type: ignore[no-untyped-def]
            nonlocal raced
            if not raced:
                raced = True
                self._apply(
                    PrioritizeCampaignCommand(
                        campaign_digest=self.fixture.work.campaign_digest,
                        priority=1,
                    ),
                    key="race-before-worker-activation",
                )
            return original_activate(request)

        with mock.patch.object(
            self.client,
            "activate_worker",
            side_effect=activate_with_race,
        ):
            completed = agent.run_once()

        self.assertTrue(raced)
        self.assertEqual(completed.status, "completed")
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            self.control.snapshot(audit_limit=0).workers[0].state,
            "active",
        )

    def test_worker_reconciles_drain_that_races_claim(self) -> None:
        agent, executor = self._agent("claim-race")
        self.assertTrue(agent._control_may_claim())
        original_claim = self.client.claim
        raced = False

        def claim_with_race(*args, **kwargs):  # type: ignore[no-untyped-def]
            nonlocal raced
            if not raced:
                raced = True
                self._apply(
                    DrainWorkerCommand(principal_id="dynamic-worker"),
                    key="race-before-worker-claim",
                )
            return original_claim(*args, **kwargs)

        with mock.patch.object(
            self.client,
            "claim",
            side_effect=claim_with_race,
        ):
            stopped = agent.run_once()

        self.assertTrue(raced)
        self.assertEqual(stopped.status, "idle")
        self.assertEqual(executor.calls, 0)
        self.assertEqual(
            self.control.snapshot(audit_limit=0).workers[0].state,
            "drained",
        )
        self.assertEqual(
            self.fixture.broker.state(self.fixture.work.work_digest).status,
            "pending",
        )

    def test_worker_yields_while_drain_waits_for_another_live_lease(self) -> None:
        agent, executor = self._agent("drain-live-lease")
        self.assertTrue(agent._control_may_claim())
        grant = self.client.claim(
            "other-process",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        self._apply(
            DrainWorkerCommand(principal_id="dynamic-worker"),
            key="drain-with-other-live-lease",
        )

        stopped = agent.run_once()

        self.assertEqual(stopped.status, "idle")
        self.assertEqual(executor.calls, 0)
        self.assertEqual(
            self.control.snapshot(audit_limit=0).workers[0].state,
            "drain_requested",
        )


if __name__ == "__main__":
    unittest.main()
