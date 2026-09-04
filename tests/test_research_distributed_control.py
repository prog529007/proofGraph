from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.research import NO_AUTHORITY
from proofgraph_research.distributed_control import (
    CONTROL_SCOPES,
    CONTROL_SCOPE_CAMPAIGNS_PAUSE,
    CONTROL_SCOPE_CAMPAIGNS_PRIORITIZE,
    CONTROL_SCOPE_CAMPAIGNS_RESUME,
    CONTROL_SCOPE_WORKERS_DRAIN,
    CONTROL_SCOPE_WORKERS_JOIN,
    MAX_CONTROL_CAMPAIGNS,
    OPERATIONAL_CONTROL_AUTHORITY,
    ControlWorkerCapability,
    DistributedActiveCampaignPriorityView,
    DistributedControlAudit,
    DistributedControlConflict,
    DistributedControlError,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    DistributedControlReplayRejected,
    DistributedControlReceipt,
    DistributedControlRequest,
    DistributedControlSnapshot,
    DistributedControlUnauthorized,
    DistributedWorkerActivationRequest,
    DistributedWorkerDrainAcknowledgement,
    DrainWorkerCommand,
    ExperimentalDistributedControlPlane,
    JoinWorkerCommand,
    PauseCampaignCommand,
    PrioritizeCampaignCommand,
    ResumeCampaignCommand,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    CoordinatorFenceLost,
)
from proofgraph_research.distributed_static import StaticWorkerEnrollment


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _Clock:
    def __init__(self, milliseconds: int = 10_000) -> None:
        self.milliseconds = milliseconds

    def __call__(self) -> int:
        return self.milliseconds * 1_000_000


class DistributedControlTests(unittest.TestCase):
    OPERATOR_TOKEN = "O" * 64
    PAUSE_ONLY_TOKEN = "P" * 64
    STATIC_WORKER_TOKEN = "S" * 64
    DYNAMIC_WORKER_TOKEN = "D" * 64

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fence = CoordinatorFence.acquire(self.root / "coordinator")
        self.addCleanup(self.fence.close)
        self.clock = _Clock()
        self.campaign_digest = digest("campaign")
        self.worker_identity_digest = digest("worker-implementation")
        self.checker_identity_digest = digest("checker-implementation")
        self.capability = ControlWorkerCapability(
            worker_identity_digest=self.worker_identity_digest,
            checker_identity_digest=self.checker_identity_digest,
        )
        self.static_enrollment = StaticWorkerEnrollment(
            principal_id="static-worker",
            bootstrap_manifest_digest=digest("static-bootstrap"),
            client_certificate_digest=digest("static-certificate"),
            capabilities=((self.worker_identity_digest, self.checker_identity_digest),),
        )
        full_operator = DistributedControlOperator(
            principal_id="operator-full",
            scopes=tuple(sorted(CONTROL_SCOPES)),
        )
        pause_only = DistributedControlOperator(
            principal_id="operator-pause",
            scopes=(CONTROL_SCOPE_CAMPAIGNS_PAUSE,),
        )
        self.full_credential = DistributedControlOperatorCredential(
            full_operator,
            self.OPERATOR_TOKEN,
        )
        self.pause_credential = DistributedControlOperatorCredential(
            pause_only,
            self.PAUSE_ONLY_TOKEN,
        )
        self.control = ExperimentalDistributedControlPlane(
            coordinator_id="coordinator-1",
            fence=self.fence,
            operator_credentials=(self.full_credential, self.pause_credential),
            static_enrollments=(self.static_enrollment,),
            static_worker_credentials={
                self.static_enrollment.principal_id: self.STATIC_WORKER_TOKEN,
            },
            campaign_digests=(self.campaign_digest,),
            clock_ns=self.clock,
        )

    def _operator_request(
        self,
        command: (
            JoinWorkerCommand
            | DrainWorkerCommand
            | PauseCampaignCommand
            | ResumeCampaignCommand
            | PrioritizeCampaignCommand
        ),
        *,
        key: str,
        expected_revision: int | None = None,
        principal_id: str = "operator-full",
        issued_at_unix_ms: int | None = None,
        expires_at_unix_ms: int | None = None,
    ) -> DistributedControlRequest:
        issued = self.clock.milliseconds if issued_at_unix_ms is None else issued_at_unix_ms
        expires = issued + 1_000 if expires_at_unix_ms is None else expires_at_unix_ms
        return DistributedControlRequest.bind(
            coordinator_id="coordinator-1",
            coordinator_epoch=self.fence.epoch.epoch,
            operator_principal_id=principal_id,
            idempotency_key=key,
            expected_revision=(
                self.control.revision
                if expected_revision is None
                else expected_revision
            ),
            issued_at_unix_ms=issued,
            expires_at_unix_ms=expires,
            command=command,
        )

    def _join(self, *, key: str = "join-dynamic") -> DistributedControlRequest:
        request = self._operator_request(
            JoinWorkerCommand(
                principal_id="dynamic-worker",
                bootstrap_manifest_digest=digest("dynamic-bootstrap"),
                client_certificate_digest=digest("dynamic-certificate"),
                capabilities=(self.capability,),
            ),
            key=key,
        )
        self.control.apply_operator_request(
            request,
            bearer_token=self.OPERATOR_TOKEN,
            worker_credential_token=self.DYNAMIC_WORKER_TOKEN,
        )
        return request

    def test_strict_canonical_versioned_requests_receipts_audits_and_snapshot(self) -> None:
        with self.assertRaises(SchemaValidationError):
            JoinWorkerCommand(
                principal_id="worker:alias",
                bootstrap_manifest_digest=digest("invalid-id-bootstrap"),
                client_certificate_digest=digest("invalid-id-certificate"),
                capabilities=(self.capability,),
            )
        request = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="pause-canonical",
        )
        self.assertEqual(
            DistributedControlRequest.from_bytes(request.to_bytes()),
            request,
        )
        with self.assertRaises(DistributedControlError):
            DistributedControlRequest.from_bytes(
                request.to_bytes().replace(b'"type":', b'"type" :', 1)
            )
        with self.assertRaises(SchemaValidationError):
            DistributedControlRequest.from_dict(
                {**request.to_dict(), "unexpected": "field"}
            )

        application = self.control.apply_operator_request(
            request,
            bearer_token=self.OPERATOR_TOKEN,
        )
        receipt = application.receipt
        audit = self.control.audit_records()[0]
        snapshot = self.control.snapshot()
        self.assertEqual(
            DistributedControlReceipt.from_bytes(receipt.to_bytes()),
            receipt,
        )
        self.assertEqual(DistributedControlAudit.from_bytes(audit.to_bytes()), audit)
        self.assertEqual(
            DistributedControlSnapshot.from_bytes(snapshot.to_bytes()),
            snapshot,
        )
        self.assertEqual(receipt.audit_digest, audit.audit_digest)
        self.assertEqual(receipt.request_digest, request.request_digest)

    def test_credentials_and_worker_certificates_are_unique(self) -> None:
        duplicate_operator = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="operator-duplicate-token",
                scopes=(CONTROL_SCOPE_WORKERS_JOIN,),
            ),
            self.OPERATOR_TOKEN,
        )
        with self.assertRaisesRegex(
            DistributedControlError,
            "operator bearer credentials must be unique",
        ):
            ExperimentalDistributedControlPlane(
                coordinator_id="coordinator-duplicate-operator",
                fence=self.fence,
                operator_credentials=(self.full_credential, duplicate_operator),
            )

        with self.assertRaisesRegex(
            DistributedControlError,
            "operator and worker bearer credentials must be distinct",
        ):
            ExperimentalDistributedControlPlane(
                coordinator_id="coordinator-cross-role-token",
                fence=self.fence,
                operator_credentials=(self.full_credential,),
                static_enrollments=(self.static_enrollment,),
                static_worker_credentials={
                    self.static_enrollment.principal_id: self.OPERATOR_TOKEN,
                },
            )

        self._join(key="join-for-certificate-uniqueness")
        duplicate_certificate = self._operator_request(
            JoinWorkerCommand(
                principal_id="dynamic-worker-two",
                bootstrap_manifest_digest=digest("dynamic-bootstrap-two"),
                client_certificate_digest=digest("dynamic-certificate"),
                capabilities=(self.capability,),
            ),
            key="duplicate-dynamic-certificate",
        )
        with self.assertRaisesRegex(
            DistributedControlConflict,
            "worker client certificate is already registered",
        ):
            self.control.apply_operator_request(
                duplicate_certificate,
                bearer_token=self.OPERATOR_TOKEN,
                worker_credential_token="E" * 64,
            )

    def test_authentication_scope_audit_and_private_credentials_are_separate(self) -> None:
        join = self._operator_request(
            JoinWorkerCommand(
                principal_id="dynamic-worker",
                bootstrap_manifest_digest=digest("dynamic-bootstrap"),
                client_certificate_digest=digest("dynamic-certificate"),
                capabilities=(self.capability,),
            ),
            key="join-private",
        )
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.apply_operator_request(
                join,
                bearer_token="X" * 64,
                worker_credential_token=self.DYNAMIC_WORKER_TOKEN,
            )
        self.assertEqual((self.control.revision, self.control.audit_records()), (0, ()))
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.apply_operator_request(
                join,
                bearer_token=self.OPERATOR_TOKEN,
            )

        application = self.control.apply_operator_request(
            join,
            bearer_token=self.OPERATOR_TOKEN,
            worker_credential_token=self.DYNAMIC_WORKER_TOKEN,
        )
        audit = self.control.audit_records()[0]
        snapshot = self.control.snapshot()
        combined_public_bytes = b"\n".join(
            (
                join.to_bytes(),
                application.receipt.to_bytes(),
                audit.to_bytes(),
                snapshot.to_bytes(),
            )
        )
        self.assertNotIn(self.OPERATOR_TOKEN.encode(), combined_public_bytes)
        self.assertNotIn(self.DYNAMIC_WORKER_TOKEN.encode(), combined_public_bytes)
        self.assertNotIn(self.OPERATOR_TOKEN, repr(self.full_credential))
        self.assertEqual(audit.authorized_scope, CONTROL_SCOPE_WORKERS_JOIN)
        self.assertEqual((audit.prior_state, audit.new_state), ("absent", "pending"))
        self.assertFalse(self.control.worker_may_claim("dynamic-worker"))
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.resolve_active_worker(self.DYNAMIC_WORKER_TOKEN)
        self.assertEqual(
            self.control.resolve_active_worker(self.STATIC_WORKER_TOKEN).principal_id,
            "static-worker",
        )

        unauthorized_prioritize = self._operator_request(
            PrioritizeCampaignCommand(
                campaign_digest=self.campaign_digest,
                priority=7,
            ),
            key="pause-only-cannot-prioritize",
            principal_id="operator-pause",
        )
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.apply_operator_request(
                unauthorized_prioritize,
                bearer_token=self.PAUSE_ONLY_TOKEN,
            )
        self.assertEqual(self.control.revision, 1)

    def test_dynamic_pending_to_active_is_authenticated_idempotent_and_fenced(self) -> None:
        join = self._join()
        pending = next(
            worker
            for worker in self.control.snapshot().workers
            if worker.principal_id == "dynamic-worker"
        )
        activation = DistributedWorkerActivationRequest.bind(
            coordinator_id="coordinator-1",
            coordinator_epoch=self.fence.epoch.epoch,
            worker_principal_id="dynamic-worker",
            enrollment_digest=pending.enrollment_digest,
            idempotency_key="activate-dynamic",
            expected_revision=self.control.revision,
            issued_at_unix_ms=self.clock.milliseconds,
            expires_at_unix_ms=self.clock.milliseconds + 100,
        )
        self.assertEqual(
            DistributedWorkerActivationRequest.from_bytes(activation.to_bytes()),
            activation,
        )
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.activate_worker(
                activation,
                worker_credential_token="W" * 64,
            )
        self.assertEqual(self.control.revision, 1)

        accepted = self.control.activate_worker(
            activation,
            worker_credential_token=self.DYNAMIC_WORKER_TOKEN,
        )
        self.assertFalse(accepted.replayed)
        self.assertTrue(self.control.worker_may_claim("dynamic-worker"))
        resolved = self.control.resolve_active_worker(self.DYNAMIC_WORKER_TOKEN)
        self.assertEqual(
            (resolved.principal_id, resolved.capabilities),
            ("dynamic-worker", (self.capability,)),
        )
        self.assertEqual(self.control.revision, 2)

        # Exact idempotency wins over a later expiration and returns byte-exact
        # receipt material without adding another audit or revision, but the
        # retry is still credential-authenticated.
        self.clock.milliseconds += 1_000
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.activate_worker(
                activation,
                worker_credential_token="W" * 64,
            )
        repeated = self.control.activate_worker(
            activation,
            worker_credential_token=self.DYNAMIC_WORKER_TOKEN,
        )
        self.assertTrue(repeated.replayed)
        self.assertEqual(repeated.receipt, accepted.receipt)
        self.assertEqual((self.control.revision, len(self.control.audit_records())), (2, 2))

        conflicting = replace(
            activation,
            enrollment_digest=join.command.bootstrap_manifest_digest,
            request_digest="",
        ).with_digest()
        with self.assertRaises(DistributedControlConflict):
            self.control.activate_worker(
                conflicting,
                worker_credential_token=self.DYNAMIC_WORKER_TOKEN,
            )

    def test_static_active_to_drain_requested_to_drained_and_invalid_transitions(self) -> None:
        premature_ack = DistributedWorkerDrainAcknowledgement.bind(
            coordinator_id="coordinator-1",
            coordinator_epoch=self.fence.epoch.epoch,
            worker_principal_id="static-worker",
            enrollment_digest=self.static_enrollment.enrollment_digest,
            idempotency_key="premature-drain-ack",
            expected_revision=0,
            issued_at_unix_ms=self.clock.milliseconds,
            expires_at_unix_ms=self.clock.milliseconds + 1_000,
        )
        with self.assertRaises(DistributedControlConflict):
            self.control.acknowledge_worker_drained(
                premature_ack,
                worker_credential_token=self.STATIC_WORKER_TOKEN,
            )

        drain = self._operator_request(
            DrainWorkerCommand(principal_id="static-worker"),
            key="drain-static",
        )
        requested = self.control.apply_operator_request(
            drain,
            bearer_token=self.OPERATOR_TOKEN,
        )
        self.assertEqual(
            (requested.receipt.prior_state, requested.receipt.new_state),
            ("active", "drain_requested"),
        )
        self.assertFalse(self.control.worker_may_claim("static-worker"))
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.resolve_active_worker(self.STATIC_WORKER_TOKEN)
        self.assertEqual(
            self.control.resolve_worker_for_transport(
                self.STATIC_WORKER_TOKEN
            ).state,
            "drain_requested",
        )

        second_drain = self._operator_request(
            DrainWorkerCommand(principal_id="static-worker"),
            key="drain-static-again",
        )
        with self.assertRaises(DistributedControlConflict):
            self.control.apply_operator_request(
                second_drain,
                bearer_token=self.OPERATOR_TOKEN,
            )

        acknowledgement = DistributedWorkerDrainAcknowledgement.bind(
            coordinator_id="coordinator-1",
            coordinator_epoch=self.fence.epoch.epoch,
            worker_principal_id="static-worker",
            enrollment_digest=self.static_enrollment.enrollment_digest,
            idempotency_key="drained-static",
            expected_revision=self.control.revision,
            issued_at_unix_ms=self.clock.milliseconds,
            expires_at_unix_ms=self.clock.milliseconds + 1_000,
        )
        self.assertEqual(
            DistributedWorkerDrainAcknowledgement.from_bytes(
                acknowledgement.to_bytes()
            ),
            acknowledgement,
        )
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.acknowledge_worker_drained(
                acknowledgement,
                worker_credential_token="Z" * 64,
            )
        drained = self.control.acknowledge_worker_drained(
            acknowledgement,
            worker_credential_token=self.STATIC_WORKER_TOKEN,
        )
        self.assertEqual(
            (drained.receipt.prior_state, drained.receipt.new_state),
            ("drain_requested", "drained"),
        )
        with self.assertRaises(DistributedControlUnauthorized):
            self.control.resolve_worker_for_transport(self.STATIC_WORKER_TOKEN)

    def test_pause_resume_prioritize_revision_conflict_and_replay_window(self) -> None:
        pause = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="pause-by-limited-operator",
            principal_id="operator-pause",
        )
        self.control.apply_operator_request(
            pause,
            bearer_token=self.PAUSE_ONLY_TOKEN,
        )
        self.assertEqual(self.control.snapshot().campaigns[0].state, "paused")
        self.assertFalse(self.control.campaign_may_claim(self.campaign_digest))
        paused_view = self.control.active_campaign_priority_view()
        self.assertEqual(paused_view.active_campaigns, ())

        resume = self._operator_request(
            ResumeCampaignCommand(campaign_digest=self.campaign_digest),
            key="resume-campaign",
        )
        self.control.apply_operator_request(
            resume,
            bearer_token=self.OPERATOR_TOKEN,
        )
        prioritize = self._operator_request(
            PrioritizeCampaignCommand(
                campaign_digest=self.campaign_digest,
                priority=25,
            ),
            key="prioritize-campaign",
        )
        applied = self.control.apply_operator_request(
            prioritize,
            bearer_token=self.OPERATOR_TOKEN,
        )
        repeated = self.control.apply_operator_request(
            prioritize,
            bearer_token=self.OPERATOR_TOKEN,
        )
        self.assertTrue(repeated.replayed)
        self.assertEqual(repeated.receipt, applied.receipt)
        self.assertEqual(self.control.snapshot().campaigns[0].priority, 25)
        self.assertTrue(self.control.campaign_may_claim(self.campaign_digest))
        priority_view = self.control.active_campaign_priority_view()
        self.assertEqual(
            DistributedActiveCampaignPriorityView.from_bytes(
                priority_view.to_bytes()
            ),
            priority_view,
        )
        self.assertEqual(
            (
                priority_view.registered_campaign_count,
                priority_view.active_campaigns[0].campaign_digest,
                priority_view.active_campaigns[0].priority,
            ),
            (1, self.campaign_digest, 25),
        )

        same_key_other_request = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="prioritize-campaign",
        )
        with self.assertRaises(DistributedControlConflict):
            self.control.apply_operator_request(
                same_key_other_request,
                bearer_token=self.OPERATOR_TOKEN,
            )

        stale = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="stale-revision",
            expected_revision=0,
        )
        with self.assertRaises(DistributedControlConflict):
            self.control.apply_operator_request(
                stale,
                bearer_token=self.OPERATOR_TOKEN,
            )

        expired = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="expired-request",
            issued_at_unix_ms=self.clock.milliseconds - 2_000,
            expires_at_unix_ms=self.clock.milliseconds - 1_000,
        )
        with self.assertRaises(DistributedControlReplayRejected):
            self.control.apply_operator_request(
                expired,
                bearer_token=self.OPERATOR_TOKEN,
            )

        wrong_epoch = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="wrong-coordinator-epoch",
        )
        wrong_epoch = replace(
            wrong_epoch,
            coordinator_epoch=wrong_epoch.coordinator_epoch + 1,
            request_digest="",
        ).with_digest()
        with self.assertRaises(DistributedControlReplayRejected):
            self.control.apply_operator_request(
                wrong_epoch,
                bearer_token=self.OPERATOR_TOKEN,
            )

    def test_coordinator_campaign_registration_is_idempotent_and_bounded(self) -> None:
        dynamic_campaign = digest("dynamic-campaign")
        registered = self.control.register_campaign(dynamic_campaign)
        self.assertEqual(
            (
                registered.campaign_digest,
                registered.state,
                registered.priority,
                registered.updated_at_unix_ms,
            ),
            (dynamic_campaign, "active", 0, self.clock.milliseconds),
        )
        self.assertTrue(self.control.campaign_may_claim(dynamic_campaign))
        self.assertEqual(self.control.revision, 0)
        self.assertEqual(self.control.audit_records(), ())

        self.clock.milliseconds += 500
        self.assertEqual(
            self.control.register_campaign(dynamic_campaign),
            registered,
        )
        policy = self.control.active_campaign_priority_view()
        self.assertEqual(policy.registered_campaign_count, 2)
        self.assertEqual(
            {entry.campaign_digest for entry in policy.active_campaigns},
            {self.campaign_digest, dynamic_campaign},
        )
        self.control.apply_operator_request(
            self._operator_request(
                PrioritizeCampaignCommand(
                    campaign_digest=dynamic_campaign,
                    priority=17,
                ),
                key="prioritize-dynamic-campaign",
            ),
            bearer_token=self.OPERATOR_TOKEN,
        )
        self.control.apply_operator_request(
            self._operator_request(
                PauseCampaignCommand(campaign_digest=dynamic_campaign),
                key="pause-dynamic-campaign",
            ),
            bearer_token=self.OPERATOR_TOKEN,
        )
        retained = next(
            campaign
            for campaign in self.control.snapshot().campaigns
            if campaign.campaign_digest == dynamic_campaign
        )
        retained_revision = self.control.revision
        self.clock.milliseconds += 500
        self.assertEqual(self.control.register_campaign(dynamic_campaign), retained)
        self.assertEqual(self.control.revision, retained_revision)

        self.assertGreater(MAX_CONTROL_CAMPAIGNS, 256)
        historical = tuple(digest(f"historical-{index}") for index in range(300))
        for campaign_digest in historical:
            self.control.register_campaign(campaign_digest)
        self.assertEqual(self.control.snapshot().campaign_count, 302)

        with patch(
            "proofgraph_research.distributed_control.MAX_CONTROL_CAMPAIGNS",
            3,
        ):
            bounded = ExperimentalDistributedControlPlane(
                coordinator_id="coordinator-bounded",
                fence=self.fence,
                operator_credentials=(self.full_credential,),
                static_enrollments=(),
                static_worker_credentials={},
                campaign_digests=tuple(
                    sorted(digest(f"bounded-campaign-{index}") for index in range(3))
                ),
                clock_ns=self.clock,
            )
            with self.assertRaisesRegex(
                DistributedControlError,
                "reached its bound",
            ):
                bounded.register_campaign(digest("one-campaign-too-many"))

    def test_every_public_control_record_is_explicitly_authority_inert(self) -> None:
        request = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="authority-inert",
        )
        receipt = self.control.apply_operator_request(
            request,
            bearer_token=self.OPERATOR_TOKEN,
        ).receipt
        audit = self.control.audit_records()[0]
        snapshot = self.control.snapshot()
        priority_view = self.control.active_campaign_priority_view()
        for record in (request, receipt, audit, snapshot, priority_view):
            with self.subTest(record=type(record).__name__):
                self.assertEqual(record.authority, OPERATIONAL_CONTROL_AUTHORITY)
                self.assertEqual(record.authority_effect, NO_AUTHORITY)
                self.assertFalse(record.closure_created)
                self.assertFalse(record.authoritative_status_created)
                self.assertTrue(record.operational_only)

    def test_closed_coordinator_fence_prevents_control_mutation(self) -> None:
        request = self._operator_request(
            PauseCampaignCommand(campaign_digest=self.campaign_digest),
            key="closed-fence",
        )
        self.fence.close()
        with self.assertRaises(CoordinatorFenceLost):
            self.control.apply_operator_request(
                request,
                bearer_token=self.OPERATOR_TOKEN,
            )
        with self.assertRaises(CoordinatorFenceLost):
            self.control.register_campaign(digest("closed-fence-campaign"))
        self.assertEqual(self.control.revision, 0)


if __name__ == "__main__":
    unittest.main()
