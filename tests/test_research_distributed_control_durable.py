from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalBrokerAdmissionDenied,
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.distributed_backends import (
    DistributedDurableControlBrokerBackend,
)
from proofgraph_research.distributed_control import (
    CONTROL_SCOPES,
    ControlWorkerCapability,
    DistributedControlError,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    DistributedControlRequest,
    DistributedWorkerActivationRequest,
    DrainWorkerCommand,
    ExperimentalDistributedControlPlane,
    JoinWorkerCommand,
    PauseCampaignCommand,
    ResumeCampaignCommand,
    _legacy_operator_configuration_digest,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.distributed_http import (
    DistributedHTTPError,
    DistributedWorkerPrincipal,
    FencedBrokerService,
)
from proofgraph_research.distributed_static import StaticWorkerEnrollment

from tests import test_research_experimental_sqlite_broker as broker_fixtures


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _Clock:
    def __init__(self, milliseconds: int = 10_000) -> None:
        self.milliseconds = milliseconds

    def __call__(self) -> int:
        return self.milliseconds * 1_000_000


class DurableDistributedControlTests(unittest.TestCase):
    OPERATOR_TOKEN = "O" * 64
    STATIC_TOKEN = "S" * 64
    DYNAMIC_TOKEN = "D" * 64

    def setUp(self) -> None:
        self.fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        self.fixture.setUp()
        self.root = self.fixture.root
        self.database = self.fixture.database
        self.clock = _Clock()
        self.fences: list[CoordinatorFence] = []
        self.controls: list[ExperimentalDistributedControlPlane] = []
        self.fence = self._acquire_fence()
        self.capability = ControlWorkerCapability(
            worker_identity_digest=(
                self.fixture.action.binding.worker_identity_digest
            ),
            checker_identity_digest=(
                self.fixture.action.binding.checker_identity_digest
            ),
        )
        self.enrollment = StaticWorkerEnrollment(
            principal_id="static-worker",
            bootstrap_manifest_digest=digest("static-bootstrap"),
            client_certificate_digest=digest("static-certificate"),
            capabilities=(
                (
                    self.capability.worker_identity_digest,
                    self.capability.checker_identity_digest,
                ),
            ),
        )
        self.operator_credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="operator",
                scopes=tuple(sorted(CONTROL_SCOPES)),
            ),
            self.OPERATOR_TOKEN,
        )

    def tearDown(self) -> None:
        for control in reversed(self.controls):
            control.close()
        for fence in reversed(self.fences):
            fence.close()
        self.fixture.tearDown()

    def _acquire_fence(self) -> CoordinatorFence:
        fence = CoordinatorFence.acquire(self.root / "coordinator")
        self.fences.append(fence)
        return fence

    def _control(
        self,
        *,
        fence: CoordinatorFence | None = None,
        database: Path | None = None,
        operator_token: str | None = None,
        campaign_digests: tuple[str, ...] | None = None,
    ) -> ExperimentalDistributedControlPlane:
        credential = (
            self.operator_credential
            if operator_token is None
            else DistributedControlOperatorCredential(
                self.operator_credential.principal,
                operator_token,
            )
        )
        control = ExperimentalDistributedControlPlane(
            coordinator_id="coordinator",
            fence=self.fence if fence is None else fence,
            operator_credentials=(credential,),
            static_enrollments=(self.enrollment,),
            static_worker_credentials={"static-worker": self.STATIC_TOKEN},
            campaign_digests=(
                (self.fixture.work.campaign_digest,)
                if campaign_digests is None
                else campaign_digests
            ),
            clock_ns=self.clock,
            database_path=self.database if database is None else database,
        )
        self.controls.append(control)
        return control

    def _operator_request(
        self,
        control: ExperimentalDistributedControlPlane,
        command,
        *,
        key: str,
    ) -> DistributedControlRequest:
        return DistributedControlRequest.bind(
            coordinator_id="coordinator",
            coordinator_epoch=control.fence.epoch.epoch,
            operator_principal_id="operator",
            idempotency_key=key,
            expected_revision=control.revision,
            issued_at_unix_ms=self.clock.milliseconds,
            expires_at_unix_ms=self.clock.milliseconds + 1_000,
            command=command,
        )

    def test_restart_restores_dynamic_state_audits_and_exact_replay(self) -> None:
        control = self._control()
        join = self._operator_request(
            control,
            JoinWorkerCommand(
                principal_id="dynamic-worker",
                bootstrap_manifest_digest=digest("dynamic-bootstrap"),
                client_certificate_digest=digest("dynamic-certificate"),
                capabilities=(self.capability,),
            ),
            key="join-dynamic",
        )
        control.apply_operator_request(
            join,
            bearer_token=self.OPERATOR_TOKEN,
            worker_credential_token=self.DYNAMIC_TOKEN,
        )
        activation = DistributedWorkerActivationRequest.bind(
            coordinator_id="coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
            worker_principal_id="dynamic-worker",
            enrollment_digest=join.command.enrollment_digest,
            idempotency_key="activate-dynamic",
            expected_revision=control.revision,
            issued_at_unix_ms=self.clock.milliseconds,
            expires_at_unix_ms=self.clock.milliseconds + 1_000,
        )
        activation_application = control.activate_worker(
            activation,
            worker_credential_token=self.DYNAMIC_TOKEN,
        )
        pause = self._operator_request(
            control,
            PauseCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest
            ),
            key="pause-campaign",
        )
        control.apply_operator_request(
            pause,
            bearer_token=self.OPERATOR_TOKEN,
        )
        drain = self._operator_request(
            control,
            DrainWorkerCommand(principal_id="static-worker"),
            key="drain-static-before-restart",
        )
        control.apply_operator_request(
            drain,
            bearer_token=self.OPERATOR_TOKEN,
        )
        before = control.snapshot()
        control.close()
        self.fence.close()

        self.fence = self._acquire_fence()
        restored = self._control(fence=self.fence)
        after = restored.snapshot()
        self.assertEqual(after.revision, 4)
        self.assertEqual(after.campaigns[0].state, "paused")
        self.assertEqual(
            {worker.principal_id: worker.state for worker in after.workers},
            {"dynamic-worker": "active", "static-worker": "drain_requested"},
        )
        self.assertEqual(after.recent_audits, before.recent_audits)
        self.assertEqual(
            restored.resolve_active_worker(self.DYNAMIC_TOKEN).principal_id,
            "dynamic-worker",
        )

        self.clock.milliseconds += 20_000
        replay = restored.activate_worker(
            activation,
            worker_credential_token=self.DYNAMIC_TOKEN,
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.receipt, activation_application.receipt)
        self.assertEqual(restored.revision, 4)

        resume = self._operator_request(
            restored,
            ResumeCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest
            ),
            key="resume-after-restart",
        )
        resumed = restored.apply_operator_request(
            resume,
            bearer_token=self.OPERATOR_TOKEN,
        )
        self.assertEqual(resumed.receipt.coordinator_epoch, self.fence.epoch.epoch)
        self.assertEqual(restored.revision, 5)
        restored.check_durable_integrity()

    def test_registered_campaign_survives_restart_and_is_claim_eligible(self) -> None:
        dynamic_campaign = digest("adaptive-child-campaign")
        control = self._control()
        registered = control.register_campaign(dynamic_campaign)
        dynamic_work = replace(
            self.fixture.work,
            work_digest="",
            campaign_digest=dynamic_campaign,
        ).with_digest()
        self.fixture.broker.publish(dynamic_work, self.fixture.action)
        self.assertEqual(control.revision, 0)
        self.assertEqual(control.audit_records(), ())
        control.check_durable_integrity()
        control.close()
        self.fence.close()

        self.clock.milliseconds += 500
        self.fence = self._acquire_fence()
        restored = self._control(fence=self.fence)
        self.assertEqual(
            restored.register_campaign(dynamic_campaign),
            registered,
        )
        policy = restored.active_campaign_priority_view()
        self.assertEqual(policy.registered_campaign_count, 2)
        self.assertIn(
            dynamic_campaign,
            tuple(entry.campaign_digest for entry in policy.active_campaigns),
        )
        lease = self.fixture.broker.claim_durable_controlled(
            "static-worker",
            "static-worker:dynamic-campaign-consumer",
            self.capability.worker_identity_digest,
            self.capability.checker_identity_digest,
            coordinator_id="coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
        )
        self.assertIsNotNone(lease)
        assert lease is not None
        self.assertEqual(lease.work, dynamic_work)
        restored.check_durable_integrity()

    def test_reopen_rejects_changed_operator_or_campaign_configuration(self) -> None:
        control = self._control()
        control.close()
        with self.assertRaisesRegex(
            DistributedControlError,
            "configuration differs",
        ):
            self._control(operator_token="X" * 64)
        with self.assertRaisesRegex(
            DistributedControlError,
            "campaign configuration differs",
        ):
            self._control(campaign_digests=(digest("another-campaign"),))

    def test_legacy_registry_migrates_after_exact_campaign_reconciliation(self) -> None:
        control = self._control()
        control.close()
        with closing(sqlite3.connect(self.database)) as connection:
            current_digest = connection.execute(
                "SELECT operator_configuration_digest FROM "
                "distributed_control_metadata WHERE singleton = 1"
            ).fetchone()[0]
            legacy_digest = _legacy_operator_configuration_digest(
                {"operator": self.operator_credential}
            )
            self.assertNotEqual(current_digest, legacy_digest)
            connection.execute(
                "UPDATE distributed_control_metadata SET "
                "operator_configuration_digest = ? WHERE singleton = 1",
                (legacy_digest,),
            )
            connection.commit()

        with self.assertRaisesRegex(
            DistributedControlError,
            "campaign configuration differs",
        ):
            self._control(campaign_digests=(digest("another-campaign"),))
        restored = self._control()
        restored.check_durable_integrity()
        with closing(sqlite3.connect(self.database)) as connection:
            migrated_digest = connection.execute(
                "SELECT operator_configuration_digest FROM "
                "distributed_control_metadata WHERE singleton = 1"
            ).fetchone()[0]
        self.assertEqual(migrated_digest, current_digest)

    def test_reopen_detects_tampered_canonical_audit(self) -> None:
        control = self._control()
        pause = self._operator_request(
            control,
            PauseCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest
            ),
            key="pause-before-tamper",
        )
        control.apply_operator_request(pause, bearer_token=self.OPERATOR_TOKEN)
        control.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE distributed_control_audits SET audit_payload = ? "
                "WHERE new_revision = 1",
                (b"{}",),
            )
            connection.commit()
        with self.assertRaises(DistributedControlError):
            self._control()

    def test_durable_claim_reads_completed_pause_and_priority_in_lease_tx(self) -> None:
        control = self._control()
        self.fixture.broker.publish(self.fixture.work, self.fixture.action)
        self.assertIsInstance(
            self.fixture.broker,
            DistributedDurableControlBrokerBackend,
        )
        stale_policy = control.active_campaign_priority_view()
        self.assertEqual(len(stale_policy.active_campaigns), 1)
        pause = self._operator_request(
            control,
            PauseCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest
            ),
            key="pause-before-claim",
        )
        control.apply_operator_request(pause, bearer_token=self.OPERATOR_TOKEN)

        lease = self.fixture.broker.claim_durable_controlled(
            "static-worker",
            "static-worker:consumer",
            self.capability.worker_identity_digest,
            self.capability.checker_identity_digest,
            coordinator_id="coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
        )
        self.assertIsNone(lease)
        state = self.fixture.broker.state(self.fixture.work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 0))

        resume = self._operator_request(
            control,
            ResumeCampaignCommand(
                campaign_digest=self.fixture.work.campaign_digest
            ),
            key="resume-before-claim",
        )
        control.apply_operator_request(resume, bearer_token=self.OPERATOR_TOKEN)
        lease = self.fixture.broker.claim_durable_controlled(
            "static-worker",
            "static-worker:consumer",
            self.capability.worker_identity_digest,
            self.capability.checker_identity_digest,
            coordinator_id="coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
        )
        self.assertIsNotNone(lease)

    def test_durable_claim_rechecks_worker_after_completed_drain(self) -> None:
        control = self._control()
        self.fixture.broker.publish(self.fixture.work, self.fixture.action)
        drain = self._operator_request(
            control,
            DrainWorkerCommand(principal_id="static-worker"),
            key="drain-before-claim",
        )
        control.apply_operator_request(drain, bearer_token=self.OPERATOR_TOKEN)
        with self.assertRaises(ExperimentalBrokerAdmissionDenied):
            self.fixture.broker.claim_durable_controlled(
                "static-worker",
                "static-worker:consumer",
                self.capability.worker_identity_digest,
                self.capability.checker_identity_digest,
                coordinator_id="coordinator",
                coordinator_epoch=self.fence.epoch.epoch,
            )
        state = self.fixture.broker.state(self.fixture.work.work_digest)
        self.assertEqual((state.status, state.delivery_count), ("pending", 0))

    def test_fenced_service_uses_shared_registry_and_rejects_another_db(self) -> None:
        control = self._control()
        self.fixture.broker.publish(self.fixture.work, self.fixture.action)
        service = FencedBrokerService(
            self.fixture.broker,
            self.fence,
            control_plane=control,
        )
        principal = DistributedWorkerPrincipal(
            principal_id="static-worker",
            bearer_token=self.STATIC_TOKEN,
            bootstrap_manifest_digest=self.enrollment.bootstrap_manifest_digest,
            capabilities=self.enrollment.capabilities,
        )
        grant = service.claim(
            principal,
            "consumer",
            self.capability.worker_identity_digest,
            self.capability.checker_identity_digest,
        )
        self.assertIsNotNone(grant)

        alternate = self.root / "another-broker.sqlite3"
        other = ExperimentalSQLiteResearchBroker(alternate, self.fixture.store)
        self.addCleanup(other.close)
        with self.assertRaisesRegex(
            DistributedHTTPError,
            "durable_control_database_mismatch",
        ):
            FencedBrokerService(other, self.fence, control_plane=control)

    def test_control_first_then_broker_reopen_share_one_schema(self) -> None:
        alternate = self.root / "control-first.sqlite3"
        control = self._control(database=alternate)
        alternate_store = FilesystemContentAddressedStore(
            self.root / "alternate-objects"
        )
        broker = ExperimentalSQLiteResearchBroker(alternate, alternate_store)
        self.addCleanup(broker.close)
        self.assertEqual(
            broker.durable_control_database_path,
            str(control.durable_database_path),
        )
        broker.check_integrity()
        broker.close()
        reopened = ExperimentalSQLiteResearchBroker(alternate, alternate_store)
        self.addCleanup(reopened.close)
        reopened.check_integrity()


if __name__ == "__main__":
    unittest.main()
