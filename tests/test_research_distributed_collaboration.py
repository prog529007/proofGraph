from __future__ import annotations

from dataclasses import replace
import hashlib
import unittest

from proofgraph.canonical import SchemaValidationError
from proofgraph_research._experimental_fleet_projection import (
    ExperimentalFleetCounts,
    ExperimentalFleetSnapshot,
    ExperimentalObservedConsumer,
)
from proofgraph_research.distributed_activity import (
    DistributedActivityCounts,
    DistributedActivityObservation,
    DistributedActivitySnapshot,
)
from proofgraph_research.distributed_collaboration import (
    DistributedCollaborationError,
    DistributedCollaborationIntegrityError,
    DistributedCollaborationProjector,
    DistributedCollaborationSnapshot,
    DistributedHostBinding,
)
from proofgraph_research.distributed_control import (
    ControlWorkerCapability,
    DistributedControlSnapshot,
    DistributedControlWorkerView,
)


def _digest(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode("utf-8")).hexdigest()


class DistributedCollaborationProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.campaign_digest = _digest("collaboration-campaign")
        self.alpha_enrollment = _digest("alpha-enrollment")
        self.beta_enrollment = _digest("beta-enrollment")
        capability = ControlWorkerCapability(
            worker_identity_digest=_digest("worker-identity"),
            checker_identity_digest=_digest("checker-identity"),
        )
        self.control = DistributedControlSnapshot(
            coordinator_id="coordinator-a",
            coordinator_epoch=7,
            revision=4,
            observed_at_unix_ms=100,
            worker_count=2,
            campaign_count=0,
            audit_count=0,
            audit_limit=0,
            audits_truncated=False,
            workers=(
                DistributedControlWorkerView(
                    principal_id="alpha-worker",
                    enrollment_digest=self.alpha_enrollment,
                    enrollment_source="static",
                    bootstrap_manifest_digest=_digest("alpha-bootstrap"),
                    client_certificate_digest=_digest("alpha-certificate"),
                    capabilities=(capability,),
                    state="active",
                    credential_configured=True,
                    activated_at_unix_ms=10,
                ),
                DistributedControlWorkerView(
                    principal_id="beta-worker",
                    enrollment_digest=self.beta_enrollment,
                    enrollment_source="dynamic",
                    bootstrap_manifest_digest=_digest("beta-bootstrap"),
                    client_certificate_digest=_digest("beta-certificate"),
                    capabilities=(capability,),
                    state="pending",
                    credential_configured=True,
                    joined_at_unix_ms=20,
                ),
            ),
            campaigns=(),
            recent_audits=(),
        )
        self.fleet = ExperimentalFleetSnapshot(
            observation_source="sqlite_read_only",
            observed_at_unix_ms=110,
            campaign_filtered=True,
            campaign_digest=self.campaign_digest,
            counts=ExperimentalFleetCounts(
                pending=0,
                leased=2,
                completed=0,
                acknowledged=0,
                dead_letter=0,
                lease_expired=0,
                expiry_transition_due=0,
                total=2,
            ),
            work_limit=0,
            work_rows_truncated=True,
            work_rows=(),
            observed_consumer_count=2,
            consumer_limit=2,
            observed_consumers_truncated=False,
            observed_consumers=(
                ExperimentalObservedConsumer(
                    consumer_id="opaque-consumer",
                    observed_work_count=1,
                    leased_work_count=1,
                    completed_work_count=0,
                    acknowledged_work_count=0,
                    lease_expired_work_count=0,
                    expiry_transition_due_work_count=0,
                    latest_update_at_unix_ms=90,
                ),
                ExperimentalObservedConsumer(
                    consumer_id="principal-looking:mystery",
                    observed_work_count=1,
                    leased_work_count=1,
                    completed_work_count=0,
                    acknowledged_work_count=0,
                    lease_expired_work_count=0,
                    expiry_transition_due_work_count=0,
                    latest_update_at_unix_ms=95,
                ),
            ),
        )
        self.activity = DistributedActivitySnapshot(
            campaign_digest=self.campaign_digest,
            observed_at_unix_ms=120,
            stale_after_ms=30_000,
            counts=DistributedActivityCounts(
                active=2,
                finishing=0,
                stale=0,
                total=2,
            ),
            activity_limit=2,
            activity_rows_truncated=False,
            activity_rows=(
                self._activity_row("alpha-worker", "opaque-consumer", "alpha"),
                self._activity_row("beta-worker", "beta-consumer", "beta"),
            ),
        )
        self.binding = DistributedHostBinding(
            host_id="host-east-1",
            host_display_label="East worker host",
            principal_id="alpha-worker",
            enrollment_digest=self.alpha_enrollment,
            capacity_slots=8,
        ).with_digest()

    def _activity_row(
        self,
        principal_id: str,
        consumer_id: str,
        label: str,
    ) -> DistributedActivityObservation:
        return DistributedActivityObservation(
            principal_id=principal_id,
            consumer_id=consumer_id,
            campaign_digest=self.campaign_digest,
            work_digest=_digest(f"{label}-work"),
            generation=1,
            action_digest=_digest(f"{label}-action"),
            node_envelope_digest=_digest(f"{label}-node"),
            state="active",
            reason="worker_heartbeat_fresh",
            received_at_unix_ms=105,
            age_ms=15,
            sequence=1,
            phase="model_running",
            elapsed_ms=10,
            event_count=1,
            tool_calls=0,
            network_requests=0,
            stdout_bytes=0,
            stderr_bytes=0,
            active_tool_types=(),
        )

    def test_binding_is_strict_digest_bound_and_authority_inert(self) -> None:
        self.assertTrue(self.binding.verify_digest())
        self.assertEqual(
            DistributedHostBinding.from_dict(self.binding.to_dict()),
            self.binding,
        )
        self.assertEqual(self.binding.authority_effect, "none")
        self.assertFalse(self.binding.closure_created)

        tampered = self.binding.to_dict()
        tampered["host_id"] = "another-host"
        with self.assertRaises(ValueError):
            DistributedHostBinding.from_dict(tampered)
        with self.assertRaises(SchemaValidationError):
            DistributedHostBinding.from_dict(
                {**self.binding.to_dict(), "endpoint": "https://secret.invalid"}
            )

    def test_projection_attributes_only_authenticated_bound_consumers(self) -> None:
        snapshot = DistributedCollaborationProjector((self.binding,)).project(
            campaign_digest=self.campaign_digest,
            control=self.control,
            fleet=self.fleet,
            activity=self.activity,
        )
        self.assertEqual(snapshot.host_count, 1)
        self.assertEqual(snapshot.bound_worker_count, 1)
        self.assertEqual(snapshot.unbound_worker_count, 1)
        self.assertEqual(snapshot.attributed_consumer_count, 1)
        self.assertEqual(snapshot.unattributed_consumer_count, 1)
        self.assertEqual(snapshot.attributed_assignment_count, 1)
        self.assertEqual(snapshot.unattributed_activity_count, 1)
        self.assertFalse(snapshot.cross_store_atomic)
        self.assertEqual(snapshot.authority_effect, "none")
        host = snapshot.hosts[0]
        self.assertEqual(host.host_id, "host-east-1")
        self.assertEqual(host.workers[0].principal_id, "alpha-worker")
        self.assertEqual(
            host.workers[0].consumers[0].consumer_id,
            "opaque-consumer",
        )
        self.assertEqual(host.delivery_counts.leased, 1)
        self.assertEqual(snapshot.delivery_counts.leased, 2)
        self.assertEqual(snapshot.coordinator.recovery_state, "not_reported")
        self.assertTrue(snapshot.source_rows_truncated)

        restored = DistributedCollaborationSnapshot.from_dict(snapshot.to_dict())
        self.assertEqual(restored, snapshot)
        rendered = snapshot.to_dict()
        forbidden = {"endpoint", "bucket", "prefix", "token", "private_key"}

        def keys(value: object) -> set[str]:
            if isinstance(value, dict):
                return set(value).union(*(keys(item) for item in value.values()))
            if isinstance(value, list):
                return set().union(*(keys(item) for item in value))
            return set()

        self.assertTrue(forbidden.isdisjoint(keys(rendered)))

    def test_enrollment_drift_and_ambiguous_bindings_fail_closed(self) -> None:
        with self.assertRaisesRegex(
            DistributedCollaborationIntegrityError,
            "another campaign",
        ):
            DistributedCollaborationProjector((self.binding,)).project(
                campaign_digest=self.campaign_digest,
                control=self.control,
                fleet=replace(
                    self.fleet,
                    campaign_digest=_digest("another-campaign"),
                ),
                activity=self.activity,
            )

        drifted = replace(
            self.binding,
            enrollment_digest=_digest("different-enrollment"),
            binding_digest="",
        ).with_digest()
        with self.assertRaises(DistributedCollaborationIntegrityError):
            DistributedCollaborationProjector((drifted,)).project(
                campaign_digest=self.campaign_digest,
                control=self.control,
                fleet=self.fleet,
                activity=self.activity,
            )

        duplicate_principal = DistributedHostBinding(
            host_id="host-west-1",
            host_display_label="West worker host",
            principal_id="alpha-worker",
            enrollment_digest=self.alpha_enrollment,
            capacity_slots=4,
        ).with_digest()
        with self.assertRaises(DistributedCollaborationError):
            DistributedCollaborationProjector(
                tuple(
                    sorted(
                        (self.binding, duplicate_principal),
                        key=lambda item: (item.host_id, item.principal_id),
                    )
                )
            )

        conflicting_activity = replace(
            self.activity,
            counts=DistributedActivityCounts(
                active=3,
                finishing=0,
                stale=0,
                total=3,
            ),
            activity_limit=3,
            activity_rows=(
                *self.activity.activity_rows,
                self._activity_row(
                    "beta-worker",
                    "opaque-consumer",
                    "beta-conflict",
                ),
            ),
        )
        with self.assertRaises(DistributedCollaborationIntegrityError):
            DistributedCollaborationProjector((self.binding,)).project(
                campaign_digest=self.campaign_digest,
                control=self.control,
                fleet=self.fleet,
                activity=conflicting_activity,
            )


if __name__ == "__main__":
    unittest.main()
