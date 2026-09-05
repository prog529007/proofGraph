from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

import proofgraph.bundle as bundle_models
import proofgraph.campaign as campaign_models
import proofgraph.graph as graph_models
import proofgraph.manifest as manifest_models
import proofgraph.models as core_models
import proofgraph.observation as core_observation
import proofgraph.report as report_models
from proofgraph.models import StrictModel
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import S3ContentAddressedStore
import proofgraph_research._experimental_fleet_projection as fleet_projection
import proofgraph_research.adaptive as adaptive_models
import proofgraph_research.adaptive_steering as steering_models
import proofgraph_research.distributed_activity as activity_models
import proofgraph_research.distributed_collaboration as collaboration_models
import proofgraph_research.distributed_control as control_models
import proofgraph_research.distributed_contract as contract_models
import proofgraph_research.distributed_enrollment as enrollment_models
import proofgraph_research.distributed_recovery as recovery_models
import proofgraph_research.journal as journal_models
import proofgraph_research.models as research_models
import proofgraph_research.adaptive_observer as adaptive_observation_models
from proofgraph_research.adaptive_network import (
    AdaptiveNetworkConfigurationError,
    AdaptiveNetworkDeployment,
    AdaptiveNetworkHost,
    AdaptiveNetworkWorkerBootstrap,
    AdaptiveNetworkWorkerFactory,
)
from proofgraph_research.distributed_control import ControlWorkerCapability
from proofgraph_research.distributed_enrollment import (
    DistributedWorkerEnrollmentInvitation,
    DistributedWorkerEnrollmentRequest,
    SQLiteDistributedEnrollmentRegistry,
)
from proofgraph_research.distributed_static import StaticCoordinatorEndpoint
from tests.test_research_distributed_enrollment import _Clock, _Issuer
from tests.test_s3_storage import FakeS3Client, make_store


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class NetworkedElasticBoundaryIntegrationTests(unittest.TestCase):
    INVITATION_SECRET = "network-bootstrap-secret-" + "I" * 40
    BEARER_TOKEN = "owner-only-worker-bearer-" + "B" * 40
    SERVER_CA_PATH = "/owner/tls/coordinator-ca.pem"
    PRIVATE_KEY_PATH = "/owner/tls/adaptive-worker.key"
    SPOOL_PATH = "/owner/state/adaptive-worker-spool"
    CSR = b"\x30\x82public-csr-for-networked-adaptive-worker"

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

        self.object_client = FakeS3Client()
        self.object_client.secret_access_key = "owner-only-s3-access-secret"
        self.object_store = make_store(self.object_client)
        self.assertIsInstance(self.object_store, S3ContentAddressedStore)

        self.worker_identity = digest("networked-adaptive-worker")
        self.checker_identity = digest("networked-adaptive-checker")
        self.capability = ControlWorkerCapability(
            worker_identity_digest=self.worker_identity,
            checker_identity_digest=self.checker_identity,
        )
        self.endpoint = StaticCoordinatorEndpoint(
            coordinator_id="networked-adaptive-coordinator",
            base_url="https://coordinator.example.test:8443",
            coordinator_identity_digest=digest("coordinator-public-identity"),
            server_certificate_digest=digest("coordinator-server-leaf"),
        )
        self.deployment = AdaptiveNetworkDeployment(
            coordinator=self.endpoint,
            exploration_digest=digest("networked-adaptive-exploration"),
            coordinator_policy_digest=digest("networked-adaptive-policy"),
            worker_identity_digest=self.worker_identity,
            checker_identity_digest=self.checker_identity,
            broker_backend_identity_digest=digest("durable-broker-backend"),
            object_service_identity_digest=(
                self.object_store.backend_identity_digest
            ),
            created_at_unix_ms=9_000,
            deadline_unix_ms=20_000,
        )
        self.host = AdaptiveNetworkHost(
            deployment_digest=self.deployment.deployment_digest,
            host_id="network-worker-host-a",
            host_identity_digest=digest("network-worker-host-image"),
            runtime_identity_digest=digest("network-worker-runtime"),
        )
        self.bootstrap = AdaptiveNetworkWorkerBootstrap(
            deployment_digest=self.deployment.deployment_digest,
            host_digest=self.host.host_digest,
            host_id=self.host.host_id,
            worker_principal_id="network-worker-a",
            consumer_id="network-worker-a-01",
            worker_identity_digest=self.worker_identity,
            checker_identity_digest=self.checker_identity,
        )

        self.invitation = DistributedWorkerEnrollmentInvitation.bind(
            coordinator_id=self.endpoint.coordinator_id,
            invitation_id="network-worker-a-invitation",
            issuer_principal_id="network-operator",
            worker_principal_id=self.bootstrap.worker_principal_id,
            host_id=self.bootstrap.host_id,
            bootstrap_manifest_digest=self.bootstrap.bootstrap_manifest_digest,
            capability_ceiling=(self.capability,),
            invitation_secret=self.INVITATION_SECRET,
            issued_at_unix_ms=9_000,
            expires_at_unix_ms=20_000,
        )
        self.request = DistributedWorkerEnrollmentRequest.bind(
            coordinator_id=self.invitation.coordinator_id,
            invitation_id=self.invitation.invitation_id,
            invitation_digest=self.invitation.invitation_digest,
            worker_principal_id=self.bootstrap.worker_principal_id,
            host_id=self.bootstrap.host_id,
            bootstrap_manifest_digest=self.bootstrap.bootstrap_manifest_digest,
            requested_capabilities=(self.capability,),
            certificate_signing_request_der=self.CSR,
            subject_public_key_digest=digest("network-worker-public-key"),
            idempotency_key="network-worker-a-enrollment",
            issued_at_unix_ms=10_000,
            expires_at_unix_ms=11_000,
        )

        clock = _Clock(milliseconds=10_000)
        self.issuer = _Issuer(clock)
        self.registry = SQLiteDistributedEnrollmentRegistry(
            self.root / "enrollment.sqlite3",
            certificate_issuer=self.issuer,
            clock_ns=clock,
        )
        self.addCleanup(self.registry.close)
        self.assertTrue(self.registry.register_invitation(self.invitation))
        self.application = self.registry.enroll(
            self.request,
            invitation_secret=self.INVITATION_SECRET,
            certificate_signing_request_der=self.CSR,
        )

    def test_reachable_slotted_models_avoid_zero_argument_super(self) -> None:
        """Keep Python 3.11/3.12-compatible ``slots=True`` model methods."""

        modules = (
            bundle_models,
            campaign_models,
            graph_models,
            manifest_models,
            core_models,
            core_observation,
            report_models,
            fleet_projection,
            adaptive_models,
            adaptive_observation_models,
            steering_models,
            activity_models,
            collaboration_models,
            control_models,
            contract_models,
            enrollment_models,
            recovery_models,
            journal_models,
            research_models,
        )
        checked: list[str] = []
        for module in modules:
            for name, model_type in vars(module).items():
                if (
                    type(model_type) is not type
                    or model_type.__module__ != module.__name__
                    or not issubclass(model_type, StrictModel)
                    or "__slots__" not in model_type.__dict__
                ):
                    continue
                checked.append(f"{module.__name__}.{name}")
                post_init = model_type.__dict__.get("__post_init__")
                self.assertIsNotNone(post_init)
                self.assertNotIn(
                    "__class__",
                    post_init.__code__.co_freevars,
                    f"{module.__name__}.{name} uses zero-argument super()",
                )
        self.assertGreaterEqual(len(checked), 100)

    def test_consumed_receipt_binds_s3_pinned_deployment_to_worker_factory(
        self,
    ) -> None:
        receipt = self.application.receipt
        join = receipt.control_join_command

        self.assertFalse(self.application.replayed)
        self.assertEqual(self.registry.check_integrity(), 1)
        replay = self.registry.enroll(
            self.request,
            invitation_secret=self.INVITATION_SECRET,
            certificate_signing_request_der=self.CSR,
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.receipt, receipt)
        self.assertEqual(len(self.issuer.calls), 1)

        self.assertEqual(
            self.deployment.object_service_identity_digest,
            self.object_store.backend_identity_digest,
        )
        self.assertEqual(receipt.host_id, self.host.host_id)
        self.assertEqual(
            receipt.bootstrap_manifest_digest,
            self.bootstrap.bootstrap_manifest_digest,
        )
        self.assertEqual(join.enrollment_digest, receipt.control_enrollment_digest)

        factory = AdaptiveNetworkWorkerFactory(
            self.deployment,
            self.host,
            self.bootstrap,
            join,
            installed_host_identity_digest=self.host.host_identity_digest,
            installed_runtime_identity_digest=self.host.runtime_identity_digest,
        )
        self.assertEqual(factory.enrollment_digest, receipt.control_enrollment_digest)
        self.assertIs(factory.enrollment, join)

    def test_crosswires_fail_closed_and_canonical_bytes_exclude_owner_material(
        self,
    ) -> None:
        join = self.application.receipt.control_join_command
        installed = {
            "installed_host_identity_digest": self.host.host_identity_digest,
            "installed_runtime_identity_digest": self.host.runtime_identity_digest,
        }

        alternate_store = make_store(FakeS3Client(), max_object_bytes=63)
        self.assertNotEqual(
            alternate_store.backend_identity_digest,
            self.object_store.backend_identity_digest,
        )
        alternate_deployment = replace(
            self.deployment,
            object_service_identity_digest=alternate_store.backend_identity_digest,
        )
        with self.assertRaisesRegex(
            AdaptiveNetworkConfigurationError,
            "host names another deployment",
        ):
            AdaptiveNetworkWorkerFactory(
                alternate_deployment,
                self.host,
                self.bootstrap,
                join,
                **installed,
            )

        alternate_host = replace(self.host, host_id="network-worker-host-b")
        with self.assertRaisesRegex(
            AdaptiveNetworkConfigurationError,
            "bootstrap names another host",
        ):
            AdaptiveNetworkWorkerFactory(
                self.deployment,
                alternate_host,
                self.bootstrap,
                join,
                **installed,
            )

        alternate_bootstrap = replace(
            self.bootstrap,
            checker_identity_digest=digest("unapproved-checker-route"),
        )
        with self.assertRaisesRegex(
            AdaptiveNetworkConfigurationError,
            "bootstrap route differs",
        ):
            AdaptiveNetworkWorkerFactory(
                self.deployment,
                self.host,
                alternate_bootstrap,
                join,
                **installed,
            )

        canonical_boundary = b"\n".join(
            (
                canonical_json_bytes(self.object_store.backend_identity_fields),
                self.deployment.to_bytes(),
                self.host.to_bytes(),
                self.bootstrap.to_bytes(),
                self.invitation.to_bytes(),
                self.request.to_bytes(),
                self.application.receipt.to_bytes(),
                canonical_json_bytes(join.to_dict()),
            )
        )
        for private_value in (
            self.object_client.secret_access_key,
            self.INVITATION_SECRET,
            self.BEARER_TOKEN,
            self.SERVER_CA_PATH,
            self.PRIVATE_KEY_PATH,
            self.SPOOL_PATH,
        ):
            with self.subTest(private_value=private_value):
                self.assertNotIn(private_value.encode("utf-8"), canonical_boundary)
        for forbidden_field in (
            b"secret_access_key",
            b"bearer_token",
            b"server_ca_file",
            b"private_key_file",
            b"spool_directory",
            b"database_path",
        ):
            with self.subTest(forbidden_field=forbidden_field):
                self.assertNotIn(forbidden_field, canonical_boundary)


if __name__ == "__main__":
    unittest.main()
