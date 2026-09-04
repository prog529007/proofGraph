from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.distributed_activity import (
    DistributedActivityConflict,
    ExperimentalDistributedActivityStore,
    ExperimentalSQLiteDistributedActivityObserver,
)
from proofgraph_research.observer import RESEARCH_OBSERVATION_AUTHORITY
from proofgraph_research.runtime_activity import ResearchRuntimeActivityRecord


class DistributedActivityStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.now_ns = 2_000_000_000
        self.database = Path(self.temporary.name) / "activity.sqlite3"
        self.store = ExperimentalDistributedActivityStore(
            self.database,
            clock_ns=lambda: self.now_ns,
        )
        self.campaign = sha256_digest(b"campaign")
        self.work = sha256_digest(b"work")
        self.action = sha256_digest(b"action")
        self.envelope = sha256_digest(b"envelope")

    def activity(
        self,
        sequence: int,
        *,
        phase: str = "model_running",
        event_count: int | None = None,
    ) -> ResearchRuntimeActivityRecord:
        return ResearchRuntimeActivityRecord(
            campaign_digest=self.campaign,
            action_digest=self.action,
            node_envelope_digest=self.envelope,
            phase=phase,
            sequence=sequence,
            started_at_unix_ms=1_000,
            updated_at_unix_ms=1_000 + sequence,
            elapsed_ms=sequence,
            event_count=sequence if event_count is None else event_count,
            tool_calls=0,
            network_requests=0,
            stdout_bytes=0,
            stderr_bytes=0,
            active_tool_types=(),
            last_event_type=None,
            last_item_type=None,
        )

    def record(self, activity: ResearchRuntimeActivityRecord) -> str:
        return self.store.record(
            principal_id="host-a",
            consumer_id="worker-1",
            work_digest=self.work,
            generation=1,
            activity=activity,
        )

    def test_monotone_replace_duplicate_and_conflict(self) -> None:
        self.assertEqual(self.record(self.activity(1)), "recorded")
        self.assertEqual(self.record(self.activity(1)), "duplicate")
        self.assertEqual(self.record(self.activity(0)), "outdated")
        with self.assertRaises(DistributedActivityConflict):
            self.record(self.activity(1, event_count=99))
        self.assertEqual(self.record(self.activity(2)), "recorded")

        snapshot = self.store.observe(campaign_digest=self.campaign)
        self.assertEqual(snapshot.counts.to_dict(), {
            "active": 1,
            "finishing": 0,
            "schema_version": 1,
            "stale": 0,
            "total": 1,
        })
        row = snapshot.activity_rows[0]
        self.assertEqual(row.sequence, 2)
        self.assertEqual(row.work_digest, self.work)
        self.assertEqual(row.action_digest, self.action)
        self.assertEqual(row.authority_effect, "none")
        self.assertFalse(row.closure_created)
        self.assertFalse(row.authoritative_status_created)

    def test_finished_and_stale_are_server_clock_derived(self) -> None:
        self.assertEqual(self.record(self.activity(4, phase="finished")), "recorded")
        fresh = self.store.observe(
            campaign_digest=self.campaign,
            stale_after_ms=100,
        )
        self.assertEqual(fresh.activity_rows[0].state, "finishing")
        self.assertEqual(fresh.counts.finishing, 1)

        self.now_ns += 101_000_000
        stale = self.store.observe(
            campaign_digest=self.campaign,
            stale_after_ms=100,
        )
        self.assertEqual(stale.activity_rows[0].state, "stale")
        self.assertEqual(stale.activity_rows[0].age_ms, 101)
        self.assertEqual(stale.counts.stale, 1)

    def test_independent_observer_is_read_only_and_campaign_filtered(self) -> None:
        self.record(self.activity(1))
        observer = ExperimentalSQLiteDistributedActivityObserver(
            self.database,
            clock_ns=lambda: self.now_ns,
        )
        snapshot = observer.observe(campaign_digest=self.campaign)
        self.assertEqual(snapshot.counts.total, 1)
        self.assertEqual(snapshot.activity_rows[0].principal_id, "host-a")
        self.assertEqual(snapshot.activity_rows[0].consumer_id, "worker-1")

        empty = observer.observe(campaign_digest=sha256_digest(b"other"))
        self.assertEqual(empty.counts.total, 0)
        self.assertEqual(empty.activity_rows, ())

    def test_truncated_page_keeps_counts_for_the_complete_campaign(self) -> None:
        self.record(self.activity(1))
        self.store.record(
            principal_id="host-b",
            consumer_id="worker-2",
            work_digest=sha256_digest(b"second work"),
            generation=1,
            activity=self.activity(2, phase="finished"),
        )

        snapshot = self.store.observe(
            campaign_digest=self.campaign,
            activity_limit=1,
        )
        self.assertEqual(snapshot.counts.total, 2)
        self.assertEqual(snapshot.counts.active, 1)
        self.assertEqual(snapshot.counts.finishing, 1)
        self.assertTrue(snapshot.activity_rows_truncated)
        self.assertEqual(len(snapshot.activity_rows), 1)

    def test_only_newest_lease_generation_represents_one_worker(self) -> None:
        self.record(self.activity(3))
        self.now_ns += 101_000_000
        newer_work = sha256_digest(b"newer work")
        self.store.record(
            principal_id="host-a",
            consumer_id="worker-1",
            work_digest=newer_work,
            generation=2,
            activity=self.activity(1),
        )

        snapshot = self.store.observe(
            campaign_digest=self.campaign,
            stale_after_ms=100,
        )

        self.assertEqual(snapshot.counts.to_dict(), {
            "active": 1,
            "finishing": 0,
            "schema_version": 1,
            "stale": 0,
            "total": 1,
        })
        self.assertEqual(len(snapshot.activity_rows), 1)
        self.assertEqual(snapshot.activity_rows[0].generation, 2)
        self.assertEqual(snapshot.activity_rows[0].work_digest, newer_work)

    def test_activity_store_does_not_create_campaign_authority(self) -> None:
        self.record(self.activity(1))
        snapshot = self.store.observe(campaign_digest=self.campaign)
        value = snapshot.to_dict()
        self.assertEqual(value["authority"], RESEARCH_OBSERVATION_AUTHORITY)
        self.assertEqual(value["authority_effect"], "none")
        self.assertFalse(value["closure_created"])
        self.assertFalse(value["authoritative_status_created"])


if __name__ == "__main__":
    unittest.main()
