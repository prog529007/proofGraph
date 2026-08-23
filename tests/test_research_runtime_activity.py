from __future__ import annotations

import os
from pathlib import Path
import tempfile
import threading
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.codex_worker import CodexWorkerProgress
from proofgraph_research.journal import ResearchJournal, ResearchStepDecision
from proofgraph_research.models import ProposedResearchAction
from proofgraph_research.observer import ResearchObserver
from proofgraph_research.protocols import coordinator_derivation_identity_digest
from proofgraph_research.runtime_activity import (
    ResearchRuntimeActivityReader,
    ResearchRuntimeActivityRecord,
    ResearchRuntimeActivitySink,
)
from proofgraph_spider_research.experiment import (
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    prepare_exact16_experiment,
    run_exact16_experiment,
)


class ResearchRuntimeActivityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "runtime"
        self.root.mkdir()
        self.ledger = SQLiteLedger(self.root / RUNTIME_LEDGER_NAME)
        self.addCleanup(self.ledger.close)
        self.store = FilesystemContentAddressedStore(
            self.root / RUNTIME_STORE_NAME
        )
        self.journal = ResearchJournal(self.ledger, self.store)
        spec, initial, adapter = prepare_exact16_experiment(self.store)
        self.spec = spec
        self.journal.persist_initial_graph(initial)
        self.journal.append_campaign(spec)
        state = self.journal.resume(spec.campaign_digest).initial_state
        proposals = adapter.propose_actions(
            state,
            {adapter.seed_digest: adapter.seed_payload},
        )
        for proposal in proposals:
            self.journal.persist_proposed_action(
                ProposedResearchAction(proposal.binding, proposal.envelope)
            )
        self.action = proposals[0]
        self.journal.persist_proposed_action(self.action)
        self.decision = ResearchStepDecision(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            frontier_digest=state.frontier_digest,
            coordinator_derivation_identity_digest=(
                coordinator_derivation_identity_digest(adapter)
            ),
            candidate_action_digests=tuple(
                item.binding.action_digest for item in proposals
            ),
            selected_action_digest=self.action.binding.action_digest,
            selected_envelope_digest=self.action.envelope.payload_digest,
            input_blob_digests=(self.action.envelope.target_digest,),
            new_input_blob_digests=(self.action.envelope.target_digest,),
        ).with_digest()
        self.journal.append_decision(self.decision)
        self.observer = ResearchObserver(
            self.journal,
            campaign_digest=spec.campaign_digest,
            observation_index_path=self.root / "observation.sqlite3",
        )
        self.activity_path = self.root / "runtime-activity.json"
        self.now_ms = 1_000_000

    def clock_ns(self) -> int:
        return self.now_ms * 1_000_000

    def progress(self, *, phase: str, sequence: int, elapsed_ms: int) -> CodexWorkerProgress:
        return CodexWorkerProgress(
            node_envelope_digest=self.action.envelope.payload_digest,
            phase=phase,
            sequence=sequence,
            elapsed_ms=elapsed_ms,
            event_count=7,
            tool_calls=2,
            network_requests=1,
            stdout_bytes=901,
            stderr_bytes=3,
            active_tool_types=("command_execution",),
            last_event_type="item.started",
            last_item_type="command_execution",
        )

    def test_sidecar_is_atomic_authority_inert_and_does_not_change_snapshot(self) -> None:
        snapshot_before = canonical_json_bytes(self.observer.snapshot().to_dict())
        cursor_before = self.observer.latest_cursor
        sink = ResearchRuntimeActivitySink(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            action_digest=self.action.binding.action_digest,
            clock_ns=self.clock_ns,
        )

        sink(self.progress(phase="model_running", sequence=1, elapsed_ms=500))

        payload = self.activity_path.read_bytes()
        record = ResearchRuntimeActivityRecord.from_bytes(payload)
        self.assertEqual(payload, canonical_json_bytes(record.to_dict()))
        self.assertEqual(record.authority_effect, "none")
        self.assertFalse(record.closure_created)
        self.assertFalse(record.authoritative_status_created)
        self.assertEqual(
            canonical_json_bytes(self.observer.snapshot().to_dict()),
            snapshot_before,
        )
        self.assertEqual(self.observer.latest_cursor, cursor_before)

        reader = ResearchRuntimeActivityReader(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            stale_after_ms=1_000,
            clock_ns=self.clock_ns,
        )
        view = reader.view(self.observer.snapshot())
        self.assertEqual(view.state, "active")
        self.assertEqual(view.ordinal, 0)
        self.assertEqual(view.phase, "model_running")
        self.assertEqual(view.event_count, 7)
        self.assertEqual(view.tool_calls, 2)
        self.assertEqual(view.network_requests, 1)
        self.assertEqual(view.authority_effect, "none")
        self.assertFalse(view.authoritative_status_created)

    def test_expired_and_finished_heartbeats_are_explicit(self) -> None:
        sink = ResearchRuntimeActivitySink(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            action_digest=self.action.binding.action_digest,
            clock_ns=self.clock_ns,
        )
        reader = ResearchRuntimeActivityReader(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            stale_after_ms=1_000,
            clock_ns=self.clock_ns,
        )
        sink(self.progress(phase="model_running", sequence=1, elapsed_ms=500))
        self.now_ms += 1_001

        stale = reader.view(self.observer.snapshot())
        self.assertEqual(stale.state, "stale")
        self.assertEqual(stale.reason, "activity_heartbeat_expired")
        self.assertEqual(stale.age_ms, 1_001)

        sink(self.progress(phase="finished", sequence=2, elapsed_ms=1_501))
        finishing = reader.view(self.observer.snapshot())
        self.assertEqual(finishing.state, "finishing")
        self.assertEqual(finishing.reason, "worker_finished_before_step_commit")

    def test_missing_invalid_mismatched_and_settled_states_fail_observationally(self) -> None:
        reader = ResearchRuntimeActivityReader(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            stale_after_ms=1_000,
            clock_ns=self.clock_ns,
        )
        missing = reader.view(self.observer.snapshot())
        self.assertEqual(missing.state, "unavailable")
        self.assertEqual(missing.reason, "activity_record_not_yet_written")

        self.activity_path.write_bytes(b"not canonical JSON")
        invalid = reader.view(self.observer.snapshot())
        self.assertEqual(invalid.state, "unavailable")
        self.assertEqual(invalid.reason, "activity_record_invalid")

        other_sink = ResearchRuntimeActivitySink(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            action_digest=sha256_digest(b"another action"),
            clock_ns=self.clock_ns,
        )
        other_sink(self.progress(phase="model_running", sequence=1, elapsed_ms=2))
        mismatched = reader.view(self.observer.snapshot())
        self.assertEqual(mismatched.state, "unavailable")
        self.assertEqual(mismatched.reason, "activity_record_for_another_action")

        # Completing the deterministic campaign makes every leftover activity
        # record irrelevant before the reader even consults its bytes.
        self.ledger.close()
        result = run_exact16_experiment(self.root)
        reopened_ledger = SQLiteLedger(self.root / RUNTIME_LEDGER_NAME)
        self.addCleanup(reopened_ledger.close)
        reopened = ResearchObserver(
            ResearchJournal(reopened_ledger, self.store),
            campaign_digest=result.spec.campaign_digest,
            observation_index_path=self.root / "settled-observation.sqlite3",
        )
        settled = reader.view(reopened.snapshot())
        self.assertEqual(settled.state, "settled")
        self.assertEqual(settled.reason, "no_open_decision")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO test requires POSIX")
    def test_post_configuration_fifo_is_rejected_without_blocking(self) -> None:
        reader = ResearchRuntimeActivityReader(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            stale_after_ms=1_000,
            clock_ns=self.clock_ns,
        )
        snapshot = self.observer.snapshot()
        os.mkfifo(self.activity_path, mode=0o600)
        result = []
        failures = []
        finished = threading.Event()

        def inspect() -> None:
            try:
                result.append(reader.view(snapshot))
            except BaseException as exc:
                failures.append(exc)
            finally:
                finished.set()

        thread = threading.Thread(target=inspect, daemon=True)
        thread.start()
        completed_without_writer = finished.wait(1)
        if not completed_without_writer:
            # Release an implementation that accidentally performed a blocking
            # FIFO open so the regression test itself can terminate cleanly.
            writer = os.open(self.activity_path, os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(writer, b"invalid")
            finally:
                os.close(writer)
            finished.wait(1)
        thread.join(timeout=1)

        self.assertTrue(completed_without_writer, "activity FIFO read blocked")
        self.assertEqual(failures, [])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].state, "unavailable")
        self.assertEqual(result[0].reason, "activity_record_invalid")

    def test_post_configuration_symlink_is_rejected_by_safe_open(self) -> None:
        reader = ResearchRuntimeActivityReader(
            self.activity_path,
            campaign_digest=self.spec.campaign_digest,
            stale_after_ms=1_000,
            clock_ns=self.clock_ns,
        )
        alternate = self.root / "alternate-runtime-activity.json"
        ResearchRuntimeActivitySink(
            alternate,
            campaign_digest=self.spec.campaign_digest,
            action_digest=self.action.binding.action_digest,
            clock_ns=self.clock_ns,
        )(self.progress(phase="model_running", sequence=1, elapsed_ms=500))
        self.activity_path.symlink_to(alternate)

        view = reader.view(self.observer.snapshot())

        self.assertEqual(view.state, "unavailable")
        self.assertEqual(view.reason, "activity_record_invalid")


if __name__ == "__main__":
    unittest.main()
