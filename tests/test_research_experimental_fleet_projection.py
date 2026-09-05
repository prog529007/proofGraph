from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_fleet_projection import (
    ExperimentalFleetProjectionError,
    ExperimentalFleetSnapshot,
    ExperimentalSQLiteFleetObserver,
    observe_experimental_broker_fleet,
)
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.journal import ResearchStepDecision
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
    bind_check_outcome,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class MutableClock:
    def __init__(self, value: int = 1_700_000_000_000_000_000) -> None:
        self.value = value

    def __call__(self) -> int:
        return self.value


class ExperimentalFleetProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.database = self.root / "broker.sqlite3"
        self.store = FilesystemContentAddressedStore(self.root / "objects")
        self.clock = MutableClock()
        self.target = ResearchOutputBlob.capture(
            "application/octet-stream", b"fleet-target"
        )
        self.context = ResearchOutputBlob.capture(
            "application/octet-stream", b"fleet-context"
        )
        for blob in (self.target, self.context):
            self.store.put(blob.payload, expected_id=blob.payload_digest)
        self.action = self._action()
        self.work = self._work("campaign-a")
        self.broker = ExperimentalSQLiteResearchBroker(
            self.database,
            self.store,
            clock_ns=self.clock,
            token_source=lambda: b"fleet-secret-capability-material!",
            lease_duration_ns=10_000_000,
            max_deliveries=3,
        )

    def tearDown(self) -> None:
        self.broker.close()
        self.temporary.cleanup()

    def _action(self) -> ProposedResearchAction:
        envelope = ResearchNodeEnvelope(
            node_id="fleet-node",
            frontier_digest=digest("fleet-frontier"),
            target_digest=self.target.payload_digest,
            context_digests=(self.context.payload_digest,),
            instruction="Return one deterministic candidate.",
            budget=ResearchResourceBudget(
                max_output_blobs=1,
                max_output_blob_bytes=1024,
                max_total_output_bytes=1024,
                max_wall_time_ms=1000,
                max_peak_memory_bytes=1024 * 1024,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(digest("fleet-sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        binding = ResearchActionBinding(
            node_envelope_digest=envelope.payload_digest,
            adapter_id="fleet-fixture",
            action_kind="search",
            strategy_id="fleet-fixture",
            worker_identity_digest=digest("fleet-worker"),
            checker_capability="fleet-check",
            checker_identity_digest=digest("fleet-checker"),
        ).with_digest()
        return ProposedResearchAction(binding, envelope)

    def _work(self, campaign: str) -> ResearchWorkOrder:
        inputs = tuple(
            sorted((self.target.payload_digest, self.context.payload_digest))
        )
        decision = ResearchStepDecision(
            campaign_digest=digest(campaign),
            ordinal=0,
            frontier_digest=self.action.envelope.frontier_digest,
            coordinator_derivation_identity_digest=digest("fleet-adapter"),
            candidate_action_digests=(self.action.binding.action_digest,),
            selected_action_digest=self.action.binding.action_digest,
            selected_envelope_digest=self.action.envelope.payload_digest,
            input_blob_digests=inputs,
            new_input_blob_digests=inputs,
        ).with_digest()
        return ResearchWorkOrder.bind(decision, self.action)

    def _claim(self, consumer: str = "consumer-a"):  # type: ignore[no-untyped-def]
        lease = self.broker.claim(
            consumer,
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(lease)
        return lease

    def _attempt(
        self,
        action: ProposedResearchAction,
        *,
        output: bytes,
        diagnostic: str,
    ) -> CheckedResearchAttempt:
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", output),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("fleet-valid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            diagnostic,
            "measured",
            5,
            4096,
            0,
            0,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)

    @staticmethod
    def _durable_lease_row(database: Path) -> tuple[object, ...]:
        with closing(sqlite3.connect(database)) as connection:
            row = connection.execute(
                "SELECT status, generation, delivery_count, lease_consumer_id, "
                "lease_token_hash, lease_expires_ns, updated_ns, "
                "dead_letter_reason FROM broker_work"
            ).fetchone()
        assert row is not None
        return tuple(row)

    def test_projection_is_strict_authority_inert_and_campaign_filterable(self) -> None:
        self.broker.publish(self.work, self.action)
        snapshot = observe_experimental_broker_fleet(
            self.broker,
            campaign_digest=self.work.campaign_digest,
        )

        self.assertEqual(snapshot.authority, "observational_non_authoritative")
        self.assertEqual(snapshot.authority_effect, "none")
        self.assertFalse(snapshot.closure_created)
        self.assertFalse(snapshot.authoritative_status_created)
        self.assertTrue(snapshot.campaign_filtered)
        self.assertEqual(snapshot.counts.total, 1)
        self.assertEqual(snapshot.counts.pending, 1)
        self.assertEqual(snapshot.work_rows[0].durable_status, "pending")
        self.assertEqual(snapshot.observed_consumer_count, 0)
        self.assertEqual(
            ExperimentalFleetSnapshot.from_bytes(snapshot.to_bytes()), snapshot
        )

        empty = observe_experimental_broker_fleet(
            self.broker,
            campaign_digest=digest("unknown-campaign"),
        )
        self.assertEqual(empty.counts.total, 0)
        self.assertEqual(empty.work_rows, ())
        with self.assertRaises(ExperimentalFleetProjectionError):
            observe_experimental_broker_fleet(
                self.broker,
                campaign_digest="not-a-digest",
            )

        missing = self.root / "missing-broker.sqlite3"
        with self.assertRaises(ExperimentalFleetProjectionError):
            ExperimentalSQLiteFleetObserver(missing).observe()
        self.assertFalse(missing.exists())

    def test_legacy_snapshot_without_campaign_binding_must_be_regenerated(
        self,
    ) -> None:
        self.broker.publish(self.work, self.action)
        snapshot = observe_experimental_broker_fleet(
            self.broker,
            campaign_digest=self.work.campaign_digest,
        )
        self.assertEqual(
            ExperimentalFleetSnapshot.from_bytes(snapshot.to_bytes()),
            snapshot,
        )

        legacy = snapshot.to_dict()
        self.assertEqual(legacy["campaign_digest"], self.work.campaign_digest)
        legacy["type"] = "ExperimentalResearchFleetSnapshot@1"
        del legacy["campaign_digest"]
        with self.assertRaisesRegex(
            ExperimentalFleetProjectionError,
            "fleet snapshot schema is invalid",
        ):
            ExperimentalFleetSnapshot.from_bytes(canonical_json_bytes(legacy))

    def test_expired_observation_reports_due_transition_without_mutating(self) -> None:
        self.broker.publish(self.work, self.action, max_deliveries=2)
        lease = self._claim("observed-consumer")
        self.clock.value = lease.lease_expires_ns
        before = self._durable_lease_row(self.database)

        in_process = observe_experimental_broker_fleet(self.broker)
        after_in_process = self._durable_lease_row(self.database)
        independent = ExperimentalSQLiteFleetObserver(
            self.database,
            clock_ns=self.clock,
        ).observe()
        after_independent = self._durable_lease_row(self.database)

        self.assertEqual(before, after_in_process)
        self.assertEqual(before, after_independent)
        for snapshot in (in_process, independent):
            self.assertEqual(snapshot.counts.leased, 1)
            self.assertEqual(snapshot.counts.pending, 0)
            self.assertEqual(snapshot.counts.dead_letter, 0)
            self.assertEqual(snapshot.counts.lease_expired, 1)
            self.assertEqual(snapshot.counts.expiry_transition_due, 1)
            row = snapshot.work_rows[0]
            self.assertEqual(row.durable_status, "leased")
            self.assertTrue(row.lease_expired)
            self.assertTrue(row.expiry_transition_due)
            self.assertEqual(row.lease_consumer_id, "observed-consumer")
            self.assertEqual(snapshot.observed_consumer_count, 1)
            consumer = snapshot.observed_consumers[0]
            self.assertEqual(consumer.consumer_id, "observed-consumer")
            self.assertEqual(consumer.leased_work_count, 1)
            self.assertEqual(consumer.expiry_transition_due_work_count, 1)
        self.assertEqual(in_process.observation_source, "in_process")
        self.assertEqual(independent.observation_source, "sqlite_read_only")

    def test_rows_are_bounded_deterministic_while_counts_remain_exact(self) -> None:
        works = (self.work, self._work("campaign-b"), self._work("campaign-c"))
        for work in reversed(works):
            self.broker.publish(work, self.action)

        snapshot = observe_experimental_broker_fleet(
            self.broker,
            work_limit=2,
            consumer_limit=0,
        )
        self.assertEqual(snapshot.counts.total, 3)
        self.assertEqual(snapshot.counts.pending, 3)
        self.assertEqual(len(snapshot.work_rows), 2)
        self.assertTrue(snapshot.work_rows_truncated)
        self.assertEqual(
            tuple(row.sequence for row in snapshot.work_rows),
            (1, 2),
        )
        self.assertFalse(snapshot.observed_consumers_truncated)

        filtered = observe_experimental_broker_fleet(
            self.broker,
            campaign_digest=works[1].campaign_digest,
            work_limit=1,
        )
        self.assertEqual(filtered.counts.total, 1)
        self.assertFalse(filtered.work_rows_truncated)
        with self.assertRaises(ExperimentalFleetProjectionError):
            observe_experimental_broker_fleet(self.broker, work_limit=1_001)

    def test_projection_does_not_disclose_secrets_hashes_payloads_or_paths(self) -> None:
        self.broker.publish(self.work, self.action)
        lease = self._claim("visible-consumer")
        diagnostic = "TOP-SECRET-DIAGNOSTIC-/private/runner/path"
        output = b"TOP-SECRET-WORKER-PAYLOAD"
        self.broker.complete(
            lease,
            self._attempt(lease.action, output=output, diagnostic=diagnostic),
        )
        self.clock.value = lease.lease_expires_ns
        with closing(sqlite3.connect(self.database)) as connection:
            lease_token_hash = connection.execute(
                "SELECT lease_token_hash FROM broker_work"
            ).fetchone()[0]

        snapshot = observe_experimental_broker_fleet(self.broker)
        encoded = snapshot.to_bytes()
        self.assertEqual(snapshot.counts.completed, 1)
        self.assertEqual(snapshot.counts.lease_expired, 1)
        self.assertEqual(snapshot.counts.expiry_transition_due, 0)
        self.assertTrue(snapshot.work_rows[0].lease_expired)
        self.assertFalse(snapshot.work_rows[0].expiry_transition_due)
        self.assertEqual(snapshot.observed_consumers[0].consumer_id, "visible-consumer")
        for secret in (
            lease.lease_token,
            lease_token_hash,
            self.work.work_digest,
            self.work.campaign_digest,
            self.work.decision_digest,
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
            output.decode("ascii"),
            diagnostic,
            str(self.database),
        ):
            self.assertNotIn(secret.encode("utf-8"), encoded)
        self.assertNotIn(b"sha256:", encoded)

        def all_keys(value):  # type: ignore[no-untyped-def]
            if type(value) is dict:
                for key, item in value.items():
                    yield key
                    yield from all_keys(item)
            elif type(value) is list:
                for item in value:
                    yield from all_keys(item)

        forbidden = ("token", "hash", "digest", "payload", "path", "diagnostic")
        self.assertFalse(
            any(fragment in key for key in all_keys(snapshot.to_dict()) for fragment in forbidden)
        )


if __name__ == "__main__":
    unittest.main()
