from __future__ import annotations

import base64
from dataclasses import replace
import http.client
import json
import ssl
import threading
import time
import unittest
import urllib.request
from unittest.mock import MagicMock, patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_network import AdaptiveNetworkDeployment, AdaptiveNetworkHost, AdaptiveNetworkWorkerBootstrap
from proofgraph_research.distributed_control import ControlWorkerCapability, DistributedControlRequest, DistributedWorkerActivationRequest, DrainWorkerCommand
from proofgraph_research.distributed_enrollment import DistributedWorkerEnrollmentInvitation, DistributedWorkerEnrollmentRequest, DistributedWorkerEnrollmentReceipt
from proofgraph_research.distributed_http import DistributedHTTPClient, DistributedHTTPError, create_mtls_client_context, create_mtls_server_context
from proofgraph_research.network_http import NetworkHTTPServer, NetworkOperatorClient
from proofgraph_research.network_pki import public_key_digest
from proofgraph_research.network_store import NetworkStateTransaction, NetworkStoreError
from tests import test_research_network_runtime as runtime_tests


@unittest.skipUnless(runtime_tests.DEPENDENCIES and runtime_tests.DSN_FILE, "real PostgreSQL and network optional dependencies required")
class NetworkHTTPTests(unittest.TestCase):
    setUp = runtime_tests.NetworkRuntimeTests.setUp
    open_store = runtime_tests.NetworkRuntimeTests.open_store
    runtime = runtime_tests.NetworkRuntimeTests.runtime
    cleanup_database = runtime_tests.NetworkRuntimeTests.cleanup_database

    def server(self, runtime, *, operator):
        if operator:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(self.root / "pki/server.pem"), str(self.root / "pki/server.key"))
        else:
            context = create_mtls_server_context(certificate_file=str(self.root / "pki/server.pem"),
                private_key_file=str(self.root / "pki/server.key"), client_ca_file=str(self.root / "pki/ca.pem"))
        server = NetworkHTTPServer(("127.0.0.1", 0), runtime, context, operator_api=operator)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        def stop():
            server.shutdown()
            server.server_close()
            thread.join(5)
        self.addCleanup(stop)
        endpoint = replace(self.config.coordinator, base_url="https://localhost:" + str(server.server_port))
        return server, endpoint

    def client(self, endpoint, token=None, **kwargs):
        return NetworkOperatorClient(endpoint, self.token if token is None else token,
            server_ca_file=self.root / "pki/ca.pem", **kwargs)

    def invitation(self, client, suffix="one", *, execution=None):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.x509.oid import NameOID
        deployment = AdaptiveNetworkDeployment.from_bytes(canonical_json_bytes(
            client.call("/network/status", {})["deployment"]))
        worker_identity, checker_identity = deployment.route if execution is None else execution.route
        host = AdaptiveNetworkHost(deployment_digest=deployment.deployment_digest, host_id="host-" + suffix,
            host_identity_digest=sha256_digest(("host-" + suffix).encode()), runtime_identity_digest=sha256_digest(b"runtime"))
        bootstrap = AdaptiveNetworkWorkerBootstrap(deployment_digest=deployment.deployment_digest, host_digest=host.host_digest,
            host_id=host.host_id, worker_principal_id="worker-" + suffix, consumer_id="consumer-" + suffix,
            worker_identity_digest=worker_identity, checker_identity_digest=checker_identity)
        capability = ControlWorkerCapability(worker_identity_digest=worker_identity, checker_identity_digest=checker_identity)
        secret = "invitation-" + suffix + "x" * 48
        now = time.time_ns() // 1_000_000
        invitation = DistributedWorkerEnrollmentInvitation.bind(coordinator_id=self.config.coordinator.coordinator_id,
            invitation_id="invite-" + suffix, issuer_principal_id=self.config.operator_id, worker_principal_id=bootstrap.worker_principal_id,
            host_id=host.host_id, bootstrap_manifest_digest=bootstrap.bootstrap_manifest_digest, capability_ceiling=(capability,),
            invitation_secret=secret, issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000)
        body = {"invitation": invitation.to_dict(), "host": host.to_dict(), "bootstrap": bootstrap.to_dict(), "label": "VM " + suffix, "capacity": 1}
        self.assertTrue(client.call("/network/invite", body)["registered"])
        key = Ed25519PrivateKey.generate()
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted-name")])).sign(
            key, algorithm=None).public_bytes(serialization.Encoding.DER)
        request = DistributedWorkerEnrollmentRequest.bind(coordinator_id=self.config.coordinator.coordinator_id,
            invitation_id=invitation.invitation_id, invitation_digest=invitation.invitation_digest, worker_principal_id=bootstrap.worker_principal_id,
            host_id=host.host_id, bootstrap_manifest_digest=bootstrap.bootstrap_manifest_digest, requested_capabilities=(capability,),
            certificate_signing_request_der=csr, subject_public_key_digest=public_key_digest(key.public_key()),
            idempotency_key="enroll-" + suffix, issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000)
        return secret, request, csr, key

    def enroll(self, endpoint, invitation):
        secret, request, csr, _key = invitation
        return self.client(endpoint, secret).call("/network/enroll", {"request": request.to_dict(), "csr_base64": base64.b64encode(csr).decode()})

    def worker_client(self, endpoint, enrollment, key, *, alternate_endpoints=()):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        receipt = DistributedWorkerEnrollmentReceipt.from_dict(enrollment["receipt"])
        cert_path = self.root / (receipt.worker_principal_id + ".pem")
        key_path = self.root / (receipt.worker_principal_id + ".key")
        cert_path.write_bytes(x509.load_der_x509_certificate(base64.b64decode(enrollment["certificate_base64"])).public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        key_path.chmod(0o600)
        context = create_mtls_client_context(server_ca_file=str(self.root / "pki/ca.pem"), certificate_file=str(cert_path), private_key_file=str(key_path))
        return DistributedHTTPClient(endpoint, enrollment["bearer_token"], tls_context=context, alternate_endpoints=alternate_endpoints)

    def activate(self, worker, receipt):
        join = receipt.control_join_command
        status = worker.worker_control_status(worker_principal_id=join.principal_id, enrollment_digest=join.enrollment_digest)
        now = time.time_ns() // 1_000_000
        request = DistributedWorkerActivationRequest.bind(coordinator_id=self.config.coordinator.coordinator_id,
            coordinator_epoch=status.coordinator_epoch, worker_principal_id=join.principal_id, enrollment_digest=join.enrollment_digest,
            idempotency_key="activate-" + join.principal_id, expected_revision=status.revision, issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000)
        return worker.activate_worker(request)

    def test_https_enrollment_replay_activation_and_revocation_survive_replacement(self):
        first = self.runtime()
        first.step()
        _admin, admin_endpoint = self.server(first, operator=True)
        _workers, worker_endpoint = self.server(first, operator=False)
        client = self.client(admin_endpoint)
        invitation = self.invitation(client)
        enrolled = self.enroll(admin_endpoint, invitation)
        replayed = self.enroll(admin_endpoint, invitation)
        self.assertFalse(enrolled["replayed"])
        self.assertTrue(replayed["replayed"])
        self.assertEqual({**enrolled, "replayed": True}, replayed)
        receipt = DistributedWorkerEnrollmentReceipt.from_dict(enrolled["receipt"])
        worker = self.worker_client(worker_endpoint, enrolled, invitation[3])
        self.activate(worker, receipt)
        self.assertEqual(client.call("/network/status", {})["control"]["worker_count"], 1)
        first.close()
        second = self.runtime()
        second.step()
        _new_admin, new_admin_endpoint = self.server(second, operator=True)
        _new_workers, new_worker_endpoint = self.server(second, operator=False)
        client = self.client(new_admin_endpoint)
        self.assertEqual(self.enroll(new_admin_endpoint, invitation), replayed)
        status = client.call("/network/status", {})
        self.assertEqual(status["host_bindings"][0]["host_id"], "host-one")
        now = time.time_ns() // 1_000_000
        request = DistributedControlRequest.bind(coordinator_id=self.config.coordinator.coordinator_id, coordinator_epoch=2,
            operator_principal_id=self.config.operator_id, idempotency_key="revoke-one", expected_revision=status["control"]["revision"],
            issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000, command=DrainWorkerCommand(principal_id="worker-one"))
        client.call("/network/revoke", request.to_dict())
        worker = self.worker_client(new_worker_endpoint, enrolled, invitation[3])
        with self.assertRaises(DistributedHTTPError) as failure:
            worker.worker_control_status(worker_principal_id="worker-one", enrollment_digest=receipt.control_join_command.enrollment_digest)
        self.assertEqual(failure.exception.status, 401)
        with self.assertRaises(DistributedHTTPError):
            self.enroll(new_admin_endpoint, invitation)

    def test_failed_commit_never_acknowledges_or_consumes_an_invitation(self):
        runtime = self.runtime()
        runtime.step()
        _server, endpoint = self.server(runtime, operator=True)
        invitation = self.invitation(self.client(endpoint))
        with patch.object(NetworkStateTransaction, "commit", side_effect=NetworkStoreError("injected commit failure")):
            with self.assertRaises(DistributedHTTPError) as failure:
                self.enroll(endpoint, invitation)
            self.assertEqual(failure.exception.status, 503)
        enrolled = self.enroll(endpoint, invitation)
        self.assertFalse(enrolled["replayed"])

    def test_endpoint_failover_keeps_pins_and_does_not_replay_post_implicitly(self):
        first, second = self.runtime(), self.runtime()
        first.step()
        _server, primary = self.server(first, operator=True)
        _other, alternate = self.server(second, operator=True)
        client = self.client(primary, alternate_endpoints=(alternate,))
        origin = client.transport.coordinator_origin
        first.close()
        second.step()
        with self.assertRaises(DistributedHTTPError) as failure:
            client.call("/network/status", {})
        self.assertEqual(failure.exception.status, 503)
        self.assertTrue(client.call("/network/status", {})["ready"])
        self.assertEqual(client.transport.coordinator_origin, origin)
        with self.assertRaises(DistributedHTTPError):
            self.client(primary, alternate_endpoints=(replace(alternate, server_certificate_digest=sha256_digest(b"other")),))

    def test_operator_authentication_and_csr_substitution_are_rejected(self):
        runtime = self.runtime()
        runtime.step()
        _server, endpoint = self.server(runtime, operator=True)
        with self.assertRaises(DistributedHTTPError) as failure:
            self.client(endpoint, "wrong-" + "z" * 48).call("/network/status", {})
        self.assertEqual(failure.exception.status, 401)
        invitation = self.invitation(self.client(endpoint))
        with self.assertRaises(DistributedHTTPError):
            self.enroll(endpoint, (invitation[0], invitation[1], b"substituted-csr", invitation[3]))
        self.assertFalse(self.enroll(endpoint, invitation)["replayed"])

    def test_timeout_disconnect_and_truncated_response_rotate_without_replaying(self):
        runtime = self.runtime()
        runtime.step()
        _server, primary = self.server(runtime, operator=True)
        _standby, alternate = self.server(runtime, operator=True)
        for error in (TimeoutError("injected"), http.client.RemoteDisconnected("injected")):
            with self.subTest(error=type(error).__name__):
                client = self.client(primary, alternate_endpoints=(alternate,))
                with patch.object(client.transport._opener, "open", side_effect=error) as opening:
                    with self.assertRaises(DistributedHTTPError) as failure:
                        client.call("/network/status", {})
                    self.assertEqual(failure.exception.status, 503)
                    self.assertEqual(opening.call_count, 1)
                self.assertEqual(client.transport._origins[client.transport._origin_index], alternate.base_url)
                self.assertTrue(client.call("/network/status", {})["ready"])
                self.assertEqual(client.transport.coordinator_origin, primary.endpoint_digest)
        for read_error in (TimeoutError("injected"), http.client.IncompleteRead(b"{", 10)):
            with self.subTest(read_error=type(read_error).__name__):
                client = self.client(primary, alternate_endpoints=(alternate,))
                response = MagicMock()
                response.__enter__.return_value = response
                response.status = 200
                response.headers = {"Content-Length": "11"}
                response.read.side_effect = read_error
                with patch.object(client.transport._opener, "open", return_value=response) as opening:
                    with self.assertRaises(DistributedHTTPError) as failure:
                        client.call("/network/status", {})
                    self.assertEqual(failure.exception.reason_code, "response_read_failed")
                    self.assertEqual(opening.call_count, 1)
                self.assertEqual(client.transport._origins[client.transport._origin_index], alternate.base_url)
                self.assertTrue(client.call("/network/status", {})["ready"])

    def test_existing_ui_reads_shared_host_bindings_and_retains_steering_audit(self):
        from proofgraph_research.network_ui import NetworkUIServer
        from proofgraph_research.web_ui import WEB_UI_STEERING_REQUEST_PROFILE
        runtime = self.runtime()
        runtime.step()
        _admin, endpoint = self.server(runtime, operator=True)
        self.enroll(endpoint, self.invitation(self.client(endpoint)))
        ui = NetworkUIServer(0, runtime)
        thread = threading.Thread(target=ui.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(lambda: (ui.shutdown(), ui.server_close(), thread.join(5)))
        origin = "http://127.0.0.1:" + str(ui.server_port)
        with urllib.request.urlopen(origin + "/api/v1/collaboration", timeout=5) as response:
            collaboration = json.load(response)
        self.assertEqual(collaboration["state"], "available")
        self.assertIn("host-one", json.dumps(collaboration))
        with runtime.session() as composition:
            node = composition.manifest.root_node_digest
        now = time.time_ns() // 1_000_000
        body = {"schema_version": 1, "profile": WEB_UI_STEERING_REQUEST_PROFILE,
            "action": "set_priority", "priority": 500, "node_digest": node, "expected_revision": 0,
            "issued_at_unix_ms": now, "expires_at_unix_ms": now + 60_000, "idempotency_key": "ui-priority",
            "operator_principal_id": self.config.operator_id, "rationale": "Exercise durable steering through the existing UI."}
        def submit():
            request = urllib.request.Request(origin + "/api/v1/steering", data=canonical_json_bytes(body),
                headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.token})
            with urllib.request.urlopen(request, timeout=5) as response:
                return json.load(response)
        first = submit()
        self.assertFalse(first["application"]["replayed"])
        self.assertTrue(submit()["application"]["replayed"])
        runtime.close()
        successor = self.runtime()
        successor.step()
        with successor.session() as composition:
            steering = composition.status()["steering"]
            self.assertEqual(steering["proposal_count"], 1)
            self.assertEqual(steering["recent_proposals"][0]["rationale"], body["rationale"])

    def test_recovered_lease_requires_exact_generation_token_and_nonfuture_term(self):
        first = self.runtime()
        first.step()
        _admin, endpoint = self.server(first, operator=True)
        _worker, worker_endpoint = self.server(first, operator=False)
        invitation = self.invitation(self.client(endpoint))
        enrolled = self.enroll(endpoint, invitation)
        receipt = DistributedWorkerEnrollmentReceipt.from_dict(enrolled["receipt"])
        client = self.worker_client(worker_endpoint, enrolled, invitation[3])
        self.activate(client, receipt)
        profile = self.config.execution
        grant = client.claim("consumer-one", profile.worker_identity_digest, profile.checker_identity_digest)
        self.assertIsNotNone(grant)
        first.close()
        successor = self.runtime()
        successor.step()
        _server, successor_endpoint = self.server(successor, operator=False)
        client = self.worker_client(successor_endpoint, enrolled, invitation[3])
        self.assertGreater(client.heartbeat(grant).lease_expires_ns, 0)
        for credential in (replace(grant.credential, coordinator_epoch=99),
                           replace(grant.credential, generation=grant.credential.generation + 1),
                           replace(grant.credential, lease_token="f" * 64)):
            with self.assertRaises(DistributedHTTPError):
                client.heartbeat(replace(grant, credential=credential))
        with successor.session() as composition:
            future = composition.now_ms() * 1_000_000 + 121_000_000_000
            composition.broker._clock_ns = lambda: future
            self.assertEqual(composition.broker.counts.leased, 0)
        with self.assertRaises(DistributedHTTPError):
            client.heartbeat(grant)

    def test_owner_invitation_and_worker_enrollment_commands_retain_exact_replay_material(self):
        from proofgraph_research.network_cli import parser, invite, enroll
        from proofgraph_research.network_pki import write_private_new
        runtime = self.runtime()
        runtime.step()
        _server, endpoint = self.server(runtime, operator=True)
        owner = self.root / "owner-cli"
        owner.mkdir(mode=0o700)
        write_private_new(owner / "configuration.json", self.config.to_bytes())
        write_private_new(owner / "operator-token", self.token.encode())
        write_private_new(owner / "ca.pem", (self.root / "pki/ca.pem").read_bytes())
        write_private_new(owner / "operator-endpoint.json", canonical_json_bytes(endpoint.to_dict()))
        profile_path = self.root / "public-worker-profile.json"
        write_private_new(profile_path, canonical_json_bytes({"execution": self.config.execution.to_dict(),
            "host_identity_digest": sha256_digest(b"host"), "runtime_identity_digest": sha256_digest(b"runtime")}))
        bundle = self.root / "bundle-cli"
        args = parser().parse_args(["invite", "--owner-root", str(owner), "--bundle", str(bundle),
            "--worker-profile", str(profile_path), "--host-id", "cli-host", "--host-label", "CLI host", "--principal-id", "cli-worker"])
        invite(args)
        worker_state = self.root / "worker-cli"
        args = parser().parse_args(["enroll", "--bundle", str(bundle), "--state-root", str(worker_state)])
        self.assertFalse(enroll(args)["replayed"])
        retained = {path.name: path.read_bytes() for path in worker_state.iterdir()}
        self.assertTrue(enroll(args)["replayed"])
        self.assertEqual({path.name: path.read_bytes() for path in worker_state.iterdir()}, retained)
        self.assertTrue(all(path.stat().st_mode & 0o077 == 0 for path in worker_state.iterdir()))
        self.assertFalse((worker_state / "postgres-dsn").exists())
        self.assertFalse((bundle / "ca.key").exists())
