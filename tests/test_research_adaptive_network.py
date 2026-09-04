from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive_network import (
    AdaptiveNetworkConfigurationError,
    AdaptiveNetworkDeployment,
    AdaptiveNetworkHost,
    AdaptiveNetworkWorker,
    AdaptiveNetworkWorkerBootstrap,
    AdaptiveNetworkWorkerFactory,
    build_adaptive_network_worker,
    validate_adaptive_network_worker_binding,
)
from proofgraph_research.distributed_control import (
    ControlWorkerCapability,
    JoinWorkerCommand,
)
from proofgraph_research.distributed_http import DistributedHTTPClient
from proofgraph_research.distributed_static import StaticCoordinatorEndpoint
from proofgraph_research.distributed_worker import (
    DistributedWorkerAgent,
    DistributedWorkerRun,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _UnusedAttemptExecutor:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del action, resolved_inputs
        raise AssertionError("construction must not execute research")


class AdaptiveNetworkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.created_at = 2_000_000_000_000
        self.deadline = self.created_at + 3_600_000
        self.worker_identity = digest("adaptive-network-worker")
        self.checker_identity = digest("adaptive-network-checker")
        self.host_identity = digest("managed-host-image-and-attestation")
        self.runtime_identity = digest("external-worker-runtime")
        self.endpoint = StaticCoordinatorEndpoint(
            coordinator_id="adaptive-coordinator",
            base_url="https://coordinator.internal:8443",
            coordinator_identity_digest=digest("coordinator-runtime-and-authority"),
            server_certificate_digest=digest("coordinator-leaf-der"),
        )
        self.deployment = AdaptiveNetworkDeployment(
            coordinator=self.endpoint,
            exploration_digest=digest("adaptive-exploration"),
            coordinator_policy_digest=digest("adaptive-coordinator-policy"),
            worker_identity_digest=self.worker_identity,
            checker_identity_digest=self.checker_identity,
            broker_backend_identity_digest=digest("durable-broker-backend"),
            object_service_identity_digest=digest("shared-object-backend"),
            created_at_unix_ms=self.created_at,
            deadline_unix_ms=self.deadline,
        )
        self.host = AdaptiveNetworkHost(
            deployment_digest=self.deployment.deployment_digest,
            host_id="research-host-a",
            host_identity_digest=self.host_identity,
            runtime_identity_digest=self.runtime_identity,
        )
        self.bootstrap = AdaptiveNetworkWorkerBootstrap(
            deployment_digest=self.deployment.deployment_digest,
            host_digest=self.host.host_digest,
            host_id=self.host.host_id,
            worker_principal_id="adaptive-worker-a",
            consumer_id="adaptive-worker-a-01",
            worker_identity_digest=self.worker_identity,
            checker_identity_digest=self.checker_identity,
        )
        self.enrollment = JoinWorkerCommand(
            principal_id=self.bootstrap.worker_principal_id,
            bootstrap_manifest_digest=self.bootstrap.bootstrap_manifest_digest,
            client_certificate_digest=digest("adaptive-worker-leaf-der"),
            capabilities=(
                ControlWorkerCapability(
                    worker_identity_digest=self.worker_identity,
                    checker_identity_digest=self.checker_identity,
                ),
            ),
        )

    def test_records_round_trip_canonically_and_form_one_digest_chain(self) -> None:
        records = (
            (
                self.deployment,
                AdaptiveNetworkDeployment,
                "deployment_digest",
            ),
            (self.host, AdaptiveNetworkHost, "host_digest"),
            (
                self.bootstrap,
                AdaptiveNetworkWorkerBootstrap,
                "bootstrap_manifest_digest",
            ),
        )
        for record, record_type, identity_field in records:
            with self.subTest(record=record_type.__name__):
                payload = record.to_bytes()
                self.assertEqual(payload, canonical_json_bytes(record.to_dict()))
                self.assertEqual(record_type.from_bytes(payload), record)
                self.assertEqual(getattr(record, identity_field), sha256_digest(payload))

        self.assertEqual(self.host.deployment_digest, self.deployment.deployment_digest)
        self.assertEqual(self.bootstrap.host_digest, self.host.host_digest)
        self.assertEqual(
            self.enrollment.bootstrap_manifest_digest,
            self.bootstrap.bootstrap_manifest_digest,
        )
        self.assertEqual(self.deployment.route, self.bootstrap.route)
        self.assertEqual(self.bootstrap.capabilities, (self.deployment.route,))

    def test_deployment_pins_endpoint_leaf_policy_route_deadline_and_backends(self) -> None:
        payload = self.deployment.to_dict()
        self.assertEqual(payload["coordinator"], self.endpoint.to_dict())
        self.assertEqual(
            payload["coordinator"]["server_certificate_digest"],  # type: ignore[index]
            self.endpoint.server_certificate_digest,
        )
        self.assertEqual(payload["exploration_digest"], self.deployment.exploration_digest)
        self.assertEqual(
            payload["coordinator_policy_digest"],
            self.deployment.coordinator_policy_digest,
        )
        self.assertEqual(payload["deadline_unix_ms"], self.deadline)
        self.assertEqual(
            payload["broker_backend_identity_digest"],
            self.deployment.broker_backend_identity_digest,
        )
        self.assertEqual(
            payload["object_service_identity_digest"],
            self.deployment.object_service_identity_digest,
        )
        self.assertNotIn("campaign_digests", payload)
        self.assertNotIn("workers", payload)

        rotated_endpoint = replace(
            self.endpoint,
            server_certificate_digest=digest("rotated-coordinator-leaf"),
        )
        rotated = replace(self.deployment, coordinator=rotated_endpoint)
        self.assertNotEqual(rotated.deployment_digest, self.deployment.deployment_digest)
        self.assertNotEqual(rotated_endpoint.endpoint_digest, self.endpoint.endpoint_digest)

    def test_records_reject_noncanonical_extra_and_authority_tampering(self) -> None:
        for record, record_type in (
            (self.deployment, AdaptiveNetworkDeployment),
            (self.host, AdaptiveNetworkHost),
            (self.bootstrap, AdaptiveNetworkWorkerBootstrap),
        ):
            with self.subTest(record=record_type.__name__):
                payload = record.to_bytes()
                with self.assertRaises(AdaptiveNetworkConfigurationError):
                    record_type.from_bytes(b" " + payload)
                raw = json.loads(payload)
                raw["bearer_token"] = "S" * 64
                with self.assertRaises(AdaptiveNetworkConfigurationError):
                    record_type.from_bytes(canonical_json_bytes(raw))
                raw = json.loads(payload)
                raw["closure_created"] = True
                with self.assertRaises(AdaptiveNetworkConfigurationError):
                    record_type.from_bytes(canonical_json_bytes(raw))

    def test_canonical_records_and_identities_never_retain_runtime_secrets(self) -> None:
        secret = b"owner-bearer-secret-that-must-never-be-canonical"
        private_path = b"/owner/secrets/adaptive-worker.key"
        combined = b"\n".join(
            (
                self.deployment.to_bytes(),
                self.host.to_bytes(),
                self.bootstrap.to_bytes(),
            )
        )
        self.assertNotIn(secret, combined)
        self.assertNotIn(private_path, combined)
        self.assertNotIn(b"bearer", combined.lower())
        self.assertNotIn(b"private_key", combined.lower())
        self.assertNotIn(b"spool", combined.lower())
        self.assertNotIn(b"campaign_digests", combined)
        self.assertNotIn(b"credential", combined.lower())

    def test_binding_validation_rejects_every_crosswire(self) -> None:
        self.assertEqual(
            validate_adaptive_network_worker_binding(
                self.deployment,
                self.host,
                self.bootstrap,
                self.enrollment,
                installed_host_identity_digest=self.host_identity,
                installed_runtime_identity_digest=self.runtime_identity,
            ),
            self.enrollment.enrollment_digest,
        )

        another_deployment = replace(
            self.deployment,
            object_service_identity_digest=digest("another-object-service"),
        )
        another_host = replace(
            self.host,
            runtime_identity_digest=digest("another-runtime"),
        )
        another_route = replace(
            self.bootstrap,
            worker_identity_digest=digest("another-worker-route"),
        )
        another_manifest_enrollment = replace(
            self.enrollment,
            bootstrap_manifest_digest=digest("another-bootstrap"),
        )
        cases = (
            (
                another_deployment,
                self.host,
                self.bootstrap,
                self.enrollment,
                self.host_identity,
                self.runtime_identity,
            ),
            (
                self.deployment,
                another_host,
                self.bootstrap,
                self.enrollment,
                self.host_identity,
                another_host.runtime_identity_digest,
            ),
            (
                self.deployment,
                self.host,
                another_route,
                self.enrollment,
                self.host_identity,
                self.runtime_identity,
            ),
            (
                self.deployment,
                self.host,
                self.bootstrap,
                another_manifest_enrollment,
                self.host_identity,
                self.runtime_identity,
            ),
            (
                self.deployment,
                self.host,
                self.bootstrap,
                self.enrollment,
                digest("substituted-host"),
                self.runtime_identity,
            ),
            (
                self.deployment,
                self.host,
                self.bootstrap,
                self.enrollment,
                self.host_identity,
                digest("substituted-runtime"),
            ),
        )
        for index, case in enumerate(cases):
            with self.subTest(case=index):
                with self.assertRaises(AdaptiveNetworkConfigurationError):
                    validate_adaptive_network_worker_binding(
                        case[0],
                        case[1],
                        case[2],
                        case[3],
                        installed_host_identity_digest=case[4],
                        installed_runtime_identity_digest=case[5],
                    )

    def test_factory_builds_only_pinned_activation_and_drain_aware_worker(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for name in ("ca.pem", "worker.pem", "worker.key"):
                (root / name).write_bytes(b"owner-held runtime material")
            spool = root / "spool"
            spool.mkdir(mode=0o700)
            cache = FilesystemContentAddressedStore(root / "cache")
            executor = _UnusedAttemptExecutor()
            secure_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            secure_context.check_hostname = True
            secure_context.verify_mode = ssl.CERT_REQUIRED

            factory = AdaptiveNetworkWorkerFactory(
                self.deployment,
                self.host,
                self.bootstrap,
                self.enrollment,
                installed_host_identity_digest=self.host_identity,
                installed_runtime_identity_digest=self.runtime_identity,
            )
            with (
                mock.patch(
                    "proofgraph_research.adaptive_network._certificate_digest",
                    return_value=self.enrollment.client_certificate_digest,
                ) as certificate_digest,
                mock.patch(
                    "proofgraph_research.adaptive_network.create_mtls_client_context",
                    return_value=secure_context,
                ) as create_context,
            ):
                worker = factory.build(
                    bearer_token="B" * 64,
                    server_ca_file=root / "ca.pem",
                    certificate_file=root / "worker.pem",
                    private_key_file=root / "worker.key",
                    attempt_executor=executor,
                    cache=cache,
                    spool_directory=spool,
                    wall_clock_ms=lambda: self.deadline + 1,
                    monotonic_ns=lambda: 1_000,
                )

            self.assertIsInstance(worker, AdaptiveNetworkWorker)
            self.assertIs(type(worker.client), DistributedHTTPClient)
            self.assertIs(type(worker.agent), DistributedWorkerAgent)
            self.assertIs(worker.agent.attempt_executor, executor)
            self.assertIs(worker.agent.cache, cache)
            self.assertIs(worker.client.endpoint, self.endpoint)
            self.assertEqual(worker.client.coordinator_origin, self.endpoint.endpoint_digest)
            self.assertEqual(worker.agent.capabilities, self.bootstrap.capabilities)
            self.assertEqual(
                worker.agent.control_principal_id,
                self.bootstrap.worker_principal_id,
            )
            self.assertEqual(
                worker.agent.control_enrollment_digest,
                self.enrollment.enrollment_digest,
            )
            self.assertTrue(worker.agent.pending_spool_directory.is_dir())
            self.assertTrue(worker.deadline_expired)
            certificate_digest.assert_called_once_with((root / "worker.pem").resolve())
            create_context.assert_called_once_with(
                server_ca_file=str((root / "ca.pem").resolve()),
                certificate_file=str((root / "worker.pem").resolve()),
                private_key_file=str((root / "worker.key").resolve()),
            )

            with mock.patch.object(
                worker.agent,
                "run_once",
                return_value=DistributedWorkerRun(status="idle"),
            ) as run_once:
                self.assertEqual(worker.run_once().status, "idle")
                governed = run_once.call_args.kwargs["admission_open"]
                self.assertFalse(governed())

    def test_factory_fails_closed_on_certificate_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            for name in ("ca.pem", "worker.pem", "worker.key"):
                (root / name).write_bytes(b"runtime-only")
            with (
                mock.patch(
                    "proofgraph_research.adaptive_network._certificate_digest",
                    return_value=digest("substituted-worker-certificate"),
                ),
                mock.patch(
                    "proofgraph_research.adaptive_network.create_mtls_client_context"
                ) as create_context,
            ):
                with self.assertRaises(AdaptiveNetworkConfigurationError):
                    build_adaptive_network_worker(
                        self.deployment,
                        self.host,
                        self.bootstrap,
                        self.enrollment,
                        installed_host_identity_digest=self.host_identity,
                        installed_runtime_identity_digest=self.runtime_identity,
                        bearer_token="B" * 64,
                        server_ca_file=root / "ca.pem",
                        certificate_file=root / "worker.pem",
                        private_key_file=root / "worker.key",
                        attempt_executor=_UnusedAttemptExecutor(),
                        cache=FilesystemContentAddressedStore(root / "cache"),
                        spool_directory=root / "spool",
                    )
            create_context.assert_not_called()


if __name__ == "__main__":
    unittest.main()
