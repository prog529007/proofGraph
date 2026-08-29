from __future__ import annotations

from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_control import (
    CONTROL_SCOPES,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    ExperimentalDistributedControlPlane,
)
from proofgraph_research.distributed_backends import (
    DistributedCoordinatorBrokerBackend,
    DistributedLeaseBrokerBackend,
    DistributedObjectService,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedHTTPError,
    FencedBrokerService,
    _PinnedHTTPSConnection,
    create_distributed_server,
    serve_in_thread,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.distributed_static import (
    StaticCoordinatorEndpoint,
    StaticDistributedConfigurationError,
    StaticDistributedTopology,
    StaticWorkerEnrollment,
)
from proofgraph_research.distributed_static_runtime import (
    StaticDistributedRuntimeError,
    build_static_worker_client,
    create_static_coordinator_server,
)

from tests import test_research_experimental_sqlite_broker as broker_fixtures


class _LeaseBrokerProxy:
    """Explicit structural proxy proving the HTTP seam is not SQLite-typed."""

    interface_version = "test.transactional-broker/1"

    def __init__(self, target) -> None:  # type: ignore[no-untyped-def]
        self.target = target

    def claim(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.claim(*args, **kwargs)

    def resume_lease(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.resume_lease(*args, **kwargs)

    def heartbeat(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.heartbeat(*args, **kwargs)

    def complete(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.complete(*args, **kwargs)


class _CoordinatorBrokerProxy(_LeaseBrokerProxy):
    def publish(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.publish(*args, **kwargs)

    def result(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.result(*args, **kwargs)

    def acknowledge(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.acknowledge(*args, **kwargs)

    def completed_work_digests(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.completed_work_digests(*args, **kwargs)

    def state(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return self.target.state(*args, **kwargs)


class _ObjectServiceProxy:
    protocol_version = 1
    interface_version = "test.digest-object-service/1"

    def __init__(self, target) -> None:  # type: ignore[no-untyped-def]
        self.target = target
        self.reads: list[str] = []

    def get(self, content_id: str) -> bytes:
        self.reads.append(content_id)
        return self.target.get(content_id)


class StaticDistributedFoundationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.worker_identity = broker_fixtures.digest("static-worker")
        self.checker_identity = broker_fixtures.digest("static-checker")
        self.certificate = b"test client certificate DER"
        self.endpoint = StaticCoordinatorEndpoint(
            coordinator_id="proofgraph-coordinator-a",
            base_url="https://coordinator.internal:8443",
            coordinator_identity_digest=broker_fixtures.digest(
                "coordinator-build-and-authority"
            ),
            server_certificate_digest=broker_fixtures.digest(
                "server-certificate-der"
            ),
        )
        self.enrollment = StaticWorkerEnrollment(
            principal_id="proofgraph-worker-a",
            bootstrap_manifest_digest=broker_fixtures.digest("worker-bootstrap"),
            client_certificate_digest=sha256_digest(self.certificate),
            capabilities=((self.worker_identity, self.checker_identity),),
        )

    def test_static_topology_is_canonical_secret_free_and_identity_bound(self) -> None:
        topology = StaticDistributedTopology(
            coordinator=self.endpoint,
            broker_backend_identity_digest=broker_fixtures.digest(
                "postgres-schema-and-config"
            ),
            object_service_identity_digest=broker_fixtures.digest(
                "object-service-config"
            ),
            campaign_digests=(broker_fixtures.digest("campaign-a"),),
            workers=(self.enrollment,),
        )
        payload = topology.to_bytes()
        self.assertEqual(topology.to_bytes(), payload)
        self.assertEqual(topology.topology_digest, sha256_digest(payload))
        self.assertEqual(StaticDistributedTopology.from_bytes(payload), topology)
        self.assertEqual(
            self.endpoint.endpoint_digest,
            sha256_digest(canonical_json_bytes(self.endpoint.to_dict())),
        )
        self.assertNotIn(b"Bearer", payload)
        self.assertNotIn(b"private_key", payload)

        principal = self.enrollment.authorize("S" * 64)
        principal.authenticate_client_certificate(self.certificate)
        with self.assertRaises(DistributedHTTPError) as wrong_certificate:
            principal.authenticate_client_certificate(b"another certificate")
        self.assertEqual(
            wrong_certificate.exception.reason_code,
            "workload_identity_failed",
        )

        context = ssl.create_default_context()
        client = DistributedHTTPClient(
            self.endpoint,
            principal.bearer_token,
            tls_context=context,
        )
        self.assertEqual(client.base_url, self.endpoint.base_url)
        self.assertEqual(client.coordinator_origin, self.endpoint.endpoint_digest)
        rotated_endpoint = StaticCoordinatorEndpoint(
            coordinator_id=self.endpoint.coordinator_id,
            base_url=self.endpoint.base_url,
            coordinator_identity_digest=self.endpoint.coordinator_identity_digest,
            server_certificate_digest=broker_fixtures.digest(
                "rotated-server-certificate-der"
            ),
        )
        rotated_client = DistributedHTTPClient(
            rotated_endpoint,
            principal.bearer_token,
            tls_context=context,
        )
        self.assertNotEqual(
            client.coordinator_origin,
            rotated_client.coordinator_origin,
        )

    def test_static_records_fail_closed_on_ambiguous_membership_or_transport(self) -> None:
        with self.assertRaises(StaticDistributedConfigurationError):
            StaticCoordinatorEndpoint(
                coordinator_id="coordinator-a",
                base_url="http://coordinator.internal:8080",
                coordinator_identity_digest=broker_fixtures.digest("coordinator"),
                server_certificate_digest=broker_fixtures.digest("certificate"),
            )
        with self.assertRaises(DistributedHTTPError) as no_mtls_context:
            DistributedHTTPClient(self.endpoint, "T" * 64)
        self.assertEqual(
            no_mtls_context.exception.reason_code,
            "mtls_context_required",
        )
        insecure_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure_context.check_hostname = False
        insecure_context.verify_mode = ssl.CERT_NONE
        with self.assertRaises(DistributedHTTPError) as unverified_server:
            DistributedHTTPClient(
                self.endpoint,
                "T" * 64,
                tls_context=insecure_context,
            )
        self.assertEqual(
            unverified_server.exception.reason_code,
            "server_verification_required",
        )
        duplicate = StaticWorkerEnrollment(
            principal_id="proofgraph-worker-b",
            bootstrap_manifest_digest=self.enrollment.bootstrap_manifest_digest,
            client_certificate_digest=self.enrollment.client_certificate_digest,
            capabilities=self.enrollment.capabilities,
        )
        with self.assertRaises(StaticDistributedConfigurationError):
            StaticDistributedTopology(
                coordinator=self.endpoint,
                broker_backend_identity_digest=broker_fixtures.digest("broker"),
                object_service_identity_digest=broker_fixtures.digest("objects"),
                campaign_digests=(broker_fixtures.digest("campaign"),),
                workers=(self.enrollment, duplicate),
            )

    def test_certificate_bound_principal_requires_verifying_tls_server(self) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        fence = CoordinatorFence.acquire(fixture.root / "runtime-static")
        self.addCleanup(fence.close)
        principal = StaticWorkerEnrollment(
            principal_id="proofgraph-worker-a",
            bootstrap_manifest_digest=self.enrollment.bootstrap_manifest_digest,
            client_certificate_digest=self.enrollment.client_certificate_digest,
            capabilities=((
                fixture.action.binding.worker_identity_digest,
                fixture.action.binding.checker_identity_digest,
            ),),
        ).authorize("U" * 64)
        service = FencedBrokerService(fixture.broker, fence)
        with self.assertRaises(DistributedHTTPError) as plaintext:
            create_distributed_server(
                "127.0.0.1",
                0,
                service,
                (principal,),
            )
        self.assertEqual(
            plaintext.exception.reason_code,
            "tls_required_for_workload_identity",
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with self.assertRaises(DistributedHTTPError) as unverified:
            create_distributed_server(
                "127.0.0.1",
                0,
                service,
                (principal,),
                tls_context=context,
            )
        self.assertEqual(
            unverified.exception.reason_code,
            "client_certificate_verification_required",
        )

    def test_https_connection_requires_the_exact_pinned_server_certificate(self) -> None:
        class Peer:
            def __init__(self, certificate: bytes) -> None:
                self.certificate = certificate

            def getpeercert(self, *, binary_form: bool = False):  # type: ignore[no-untyped-def]
                self.assert_binary(binary_form)
                return self.certificate

            def close(self) -> None:
                return

            @staticmethod
            def assert_binary(binary_form: bool) -> None:
                if not binary_form:
                    raise AssertionError("certificate pin must use exact DER bytes")

        expected = b"pinned server certificate DER"

        def connect_with(certificate: bytes):  # type: ignore[no-untyped-def]
            def connect(connection) -> None:  # type: ignore[no-untyped-def]
                connection.sock = Peer(certificate)

            return connect

        accepted = _PinnedHTTPSConnection(
            "coordinator.internal",
            expected_certificate_digest=sha256_digest(expected),
        )
        with mock.patch(
            "http.client.HTTPSConnection.connect",
            new=connect_with(expected),
        ):
            accepted.connect()
        rejected = _PinnedHTTPSConnection(
            "coordinator.internal",
            expected_certificate_digest=sha256_digest(expected),
        )
        with mock.patch(
            "http.client.HTTPSConnection.connect",
            new=connect_with(b"substituted certificate"),
        ):
            with self.assertRaises(ssl.SSLCertVerificationError):
                rejected.connect()

    def test_broker_and_object_service_are_structural_injected_backends(self) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        fixture._publish()
        lease_proxy = _LeaseBrokerProxy(fixture.broker)
        coordinator_proxy = _CoordinatorBrokerProxy(fixture.broker)
        objects = _ObjectServiceProxy(fixture.store)
        self.assertIsInstance(lease_proxy, DistributedLeaseBrokerBackend)
        self.assertIsInstance(
            coordinator_proxy,
            DistributedCoordinatorBrokerBackend,
        )
        self.assertIsInstance(objects, DistributedObjectService)
        coordinator = ExperimentalDistributedResearchCoordinator(
            object.__new__(ResearchCampaignRunner),
            coordinator_proxy,
        )
        self.assertIs(coordinator.broker, coordinator_proxy)

        fence = CoordinatorFence.acquire(fixture.root / "runtime-backends")
        self.addCleanup(fence.close)
        service = FencedBrokerService(
            lease_proxy,
            fence,
            object_service=objects,
        )
        principal = StaticWorkerEnrollment(
            principal_id="proofgraph-worker-a",
            bootstrap_manifest_digest=self.enrollment.bootstrap_manifest_digest,
            client_certificate_digest=self.enrollment.client_certificate_digest,
            capabilities=((
                fixture.action.binding.worker_identity_digest,
                fixture.action.binding.checker_identity_digest,
            ),),
        ).authorize("V" * 64)
        # This direct service call intentionally tests the backend composition;
        # TLS certificate authentication belongs to the HTTP request handler.
        grant = service.claim(
            principal,
            "static-worker-process",
            fixture.action.binding.worker_identity_digest,
            fixture.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None
        self.assertEqual(
            set(objects.reads),
            set(fixture.work.input_blob_digests),
        )

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is unavailable")
    def test_real_mtls_static_worker_claim(self) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        fixture._publish()
        tls_root = fixture.root / "ephemeral-mtls"
        tls_root.mkdir(mode=0o700)

        def openssl(*arguments: str) -> None:
            subprocess.run(
                (shutil.which("openssl") or "openssl", *arguments),
                cwd=tls_root,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )

        openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
            "-days", "1", "-subj", "/CN=ProofGraph Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.pem",
        )
        for identity, common_name, purpose in (
            ("server", "127.0.0.1", "serverAuth"),
            ("client", "proofgraph-worker-a", "clientAuth"),
        ):
            openssl(
                "req", "-newkey", "rsa:2048", "-sha256", "-nodes",
                "-subj", f"/CN={common_name}",
                "-keyout", f"{identity}.key", "-out", f"{identity}.csr",
            )
            extension = tls_root / f"{identity}.ext"
            lines = [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                f"extendedKeyUsage={purpose}",
            ]
            if identity == "server":
                lines.append("subjectAltName=IP:127.0.0.1")
            extension.write_text("\n".join(lines) + "\n", encoding="ascii")
            openssl(
                "x509", "-req", "-sha256", "-days", "1",
                "-in", f"{identity}.csr", "-CA", "ca.pem",
                "-CAkey", "ca.key", "-CAcreateserial",
                "-out", f"{identity}.pem", "-extfile", f"{identity}.ext",
            )

        def der_digest(path: Path) -> str:
            der = ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))
            if type(der) is str:  # pragma: no cover - older Python compatibility
                der = der.encode("latin1")
            return sha256_digest(der)

        fence = CoordinatorFence.acquire(fixture.root / "runtime-real-mtls")
        self.addCleanup(fence.close)
        enrollment = StaticWorkerEnrollment(
            principal_id="proofgraph-worker-a",
            bootstrap_manifest_digest=broker_fixtures.digest("worker-bootstrap"),
            client_certificate_digest=der_digest(tls_root / "client.pem"),
            capabilities=((
                fixture.action.binding.worker_identity_digest,
                fixture.action.binding.checker_identity_digest,
            ),),
        )
        bearer_token = "M" * 64
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port_probe:
            port_probe.bind(("127.0.0.1", 0))
            port = port_probe.getsockname()[1]
        endpoint = StaticCoordinatorEndpoint(
            coordinator_id="proofgraph-coordinator-a",
            base_url=f"https://127.0.0.1:{port}",
            coordinator_identity_digest=broker_fixtures.digest(
                "coordinator-build-and-authority"
            ),
            server_certificate_digest=der_digest(tls_root / "server.pem"),
        )
        topology = StaticDistributedTopology(
            coordinator=endpoint,
            broker_backend_identity_digest=broker_fixtures.digest(
                "installed-broker-backend"
            ),
            object_service_identity_digest=broker_fixtures.digest(
                "installed-object-service"
            ),
            campaign_digests=(fixture.work.campaign_digest,),
            workers=(enrollment,),
        )
        operator_credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="static-operator",
                scopes=tuple(sorted(CONTROL_SCOPES)),
            ),
            "O" * 64,
        )
        control = ExperimentalDistributedControlPlane(
            coordinator_id=topology.coordinator.coordinator_id,
            fence=fence,
            operator_credentials=(operator_credential,),
            static_enrollments=topology.workers,
            static_worker_credentials={enrollment.principal_id: bearer_token},
            campaign_digests=topology.campaign_digests,
        )
        wrong_control = ExperimentalDistributedControlPlane(
            coordinator_id="another-coordinator",
            fence=fence,
            operator_credentials=(operator_credential,),
            static_enrollments=topology.workers,
            static_worker_credentials={enrollment.principal_id: bearer_token},
            campaign_digests=topology.campaign_digests,
        )
        extra_enrollment = StaticWorkerEnrollment(
            principal_id="proofgraph-worker-b",
            bootstrap_manifest_digest=broker_fixtures.digest(
                "extra-worker-bootstrap"
            ),
            client_certificate_digest=broker_fixtures.digest(
                "extra-worker-certificate"
            ),
            capabilities=enrollment.capabilities,
        )
        extra_static_control = ExperimentalDistributedControlPlane(
            coordinator_id=topology.coordinator.coordinator_id,
            fence=fence,
            operator_credentials=(operator_credential,),
            static_enrollments=(enrollment, extra_enrollment),
            static_worker_credentials={
                enrollment.principal_id: bearer_token,
                extra_enrollment.principal_id: "P" * 64,
            },
            campaign_digests=topology.campaign_digests,
        )
        with self.assertRaisesRegex(
            StaticDistributedRuntimeError,
            "control coordinator or campaign scope differs",
        ):
            create_static_coordinator_server(
                topology,
                bind_host="127.0.0.1",
                broker=fixture.broker,
                fence=fence,
                object_service=None,
                broker_backend_identity_digest=(
                    topology.broker_backend_identity_digest
                ),
                object_service_identity_digest=(
                    topology.object_service_identity_digest
                ),
                campaign_digests=topology.campaign_digests,
                bearer_tokens=((enrollment.principal_id, bearer_token),),
                certificate_file=tls_root / "server.pem",
                private_key_file=tls_root / "server.key",
                client_ca_file=tls_root / "ca.pem",
                control_plane=wrong_control,
            )
        with self.assertRaisesRegex(
            StaticDistributedRuntimeError,
            "control worker credential or active state differs",
        ):
            create_static_coordinator_server(
                topology,
                bind_host="127.0.0.1",
                broker=fixture.broker,
                fence=fence,
                object_service=None,
                broker_backend_identity_digest=(
                    topology.broker_backend_identity_digest
                ),
                object_service_identity_digest=(
                    topology.object_service_identity_digest
                ),
                campaign_digests=topology.campaign_digests,
                bearer_tokens=((enrollment.principal_id, "N" * 64),),
                certificate_file=tls_root / "server.pem",
                private_key_file=tls_root / "server.key",
                client_ca_file=tls_root / "ca.pem",
                control_plane=control,
            )
        with self.assertRaisesRegex(
            StaticDistributedRuntimeError,
            "control static worker set differs",
        ):
            create_static_coordinator_server(
                topology,
                bind_host="127.0.0.1",
                broker=fixture.broker,
                fence=fence,
                object_service=None,
                broker_backend_identity_digest=(
                    topology.broker_backend_identity_digest
                ),
                object_service_identity_digest=(
                    topology.object_service_identity_digest
                ),
                campaign_digests=topology.campaign_digests,
                bearer_tokens=((enrollment.principal_id, bearer_token),),
                certificate_file=tls_root / "server.pem",
                private_key_file=tls_root / "server.key",
                client_ca_file=tls_root / "ca.pem",
                control_plane=extra_static_control,
            )
        server = create_static_coordinator_server(
            topology,
            bind_host="127.0.0.1",
            broker=fixture.broker,
            fence=fence,
            object_service=None,
            broker_backend_identity_digest=topology.broker_backend_identity_digest,
            object_service_identity_digest=topology.object_service_identity_digest,
            campaign_digests=topology.campaign_digests,
            bearer_tokens=((enrollment.principal_id, bearer_token),),
            certificate_file=tls_root / "server.pem",
            private_key_file=tls_root / "server.key",
            client_ca_file=tls_root / "ca.pem",
            control_plane=control,
        )
        thread, base_url = serve_in_thread(server)
        try:
            self.assertEqual(base_url, topology.coordinator.base_url)
            client = build_static_worker_client(
                topology,
                principal_id=enrollment.principal_id,
                bearer_token=bearer_token,
                bootstrap_manifest_digest=enrollment.bootstrap_manifest_digest,
                server_ca_file=str(tls_root / "ca.pem"),
                certificate_file=str(tls_root / "client.pem"),
                private_key_file=str(tls_root / "client.key"),
            )
            grant = client.claim(
                "remote-process",
                fixture.action.binding.worker_identity_digest,
                fixture.action.binding.checker_identity_digest,
            )
            self.assertIsNotNone(grant)
            assert grant is not None
            self.assertEqual(grant.work_bundle.work_order, fixture.work)
            with self.assertRaises(StaticDistributedRuntimeError):
                build_static_worker_client(
                    topology,
                    principal_id=enrollment.principal_id,
                    bearer_token=bearer_token,
                    bootstrap_manifest_digest=broker_fixtures.digest(
                        "substituted-bootstrap"
                    ),
                    server_ca_file=tls_root / "ca.pem",
                    certificate_file=tls_root / "client.pem",
                    private_key_file=tls_root / "client.key",
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
