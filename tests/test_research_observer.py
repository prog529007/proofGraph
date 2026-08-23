from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchJournal, ResearchStepDecision
from proofgraph_research.models import ProposedResearchAction
from proofgraph_research.observer import (
    RESEARCH_OBSERVATION_AUTHORITY,
    ResearchObservationIntegrityError,
    ResearchObserver,
)
from proofgraph_spider_research.experiment import (
    RUNTIME_LEDGER_NAME,
    RUNTIME_STORE_NAME,
    SPIDER_CERTIFICATE_CHECKER_IDENTITY,
    SPIDER_DFS_WORKER_IDENTITY,
    SpiderCertificateChecker,
    SpiderDFSWorker,
    prepare_exact16_experiment,
    run_exact16_experiment,
)


class ResearchObserverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "runtime"

    def open_runtime(self):  # type: ignore[no-untyped-def]
        ledger = SQLiteLedger(self.root / RUNTIME_LEDGER_NAME)
        store = FilesystemContentAddressedStore(self.root / RUNTIME_STORE_NAME)
        return ledger, store, ResearchJournal(ledger, store)

    def test_terminal_snapshot_exposes_the_complete_non_authoritative_run(self) -> None:
        result = run_exact16_experiment(self.root)
        ledger, _, journal = self.open_runtime()
        self.addCleanup(ledger.close)
        observer = ResearchObserver(
            journal,
            campaign_digest=result.spec.campaign_digest,
        )

        snapshot = observer.snapshot()
        self.assertEqual(snapshot.authority, RESEARCH_OBSERVATION_AUTHORITY)
        self.assertEqual(snapshot.authority_effect, "none")
        self.assertFalse(snapshot.closure_created)
        self.assertFalse(snapshot.authoritative_status_created)
        self.assertEqual(snapshot.lifecycle_status, "terminal")
        self.assertIsNone(snapshot.incomplete_reason)
        self.assertIsNone(snapshot.open_decision_digest)
        self.assertEqual(snapshot.frontier_digest, result.state.frontier_digest)
        self.assertEqual(len(snapshot.actions), 15)
        self.assertEqual(len(snapshot.attempts), 5)
        self.assertTrue(all(item.journal_committed for item in snapshot.attempts))
        self.assertTrue(all(item.status == "completed" for item in snapshot.attempts))
        self.assertEqual(len(snapshot.checks), 5)
        self.assertTrue(all(item.journal_committed for item in snapshot.checks))
        self.assertTrue(all(item.verdict == "valid_candidate" for item in snapshot.checks))
        self.assertEqual(len(snapshot.deltas), 5)
        self.assertTrue(all(item.journal_committed for item in snapshot.deltas))
        self.assertEqual(snapshot.uncommitted_components, ())
        self.assertEqual(len(snapshot.artifacts), 10)
        self.assertEqual(len(snapshot.claims), 5)
        self.assertEqual(len(snapshot.edges), 5)
        self.assertEqual(len(snapshot.assessments), 5)
        self.assertEqual(snapshot.resources.completed_steps, 5)
        self.assertEqual(snapshot.resources.failed_steps, 0)
        self.assertEqual(
            snapshot.resources.total_output_bytes,
            result.terminal.total_output_bytes,
        )

        dossier = observer.terminal_dossier()
        self.assertIsNotNone(dossier)
        assert dossier is not None
        self.assertTrue(dossier.verify_digest())
        self.assertEqual(dossier.stop_reason, "no_actions")
        self.assertEqual(dossier.completed_outcomes, 5)
        self.assertEqual(dossier.valid_candidate_checks, 5)
        self.assertEqual(dossier.certification_status, "not_certified")
        self.assertEqual(dossier.mathematical_status, "not_determined")
        self.assertEqual(dossier.authority_effect, "none")

    def test_event_feed_is_cursor_resumable_and_carries_ui_transitions(self) -> None:
        result = run_exact16_experiment(self.root)
        ledger, _, journal = self.open_runtime()
        self.addCleanup(ledger.close)
        observer = ResearchObserver(journal, campaign_digest=result.spec.campaign_digest)

        with (
            mock.patch.object(
                observer, "_project", wraps=observer._project
            ) as project,
            mock.patch.object(observer, "_events", wraps=observer._events) as events,
        ):
            all_events = observer.events()
            repeated = observer.events()
        self.assertEqual(repeated, all_events)
        self.assertEqual(project.call_count, 1)
        self.assertEqual(events.call_count, 1)
        event_types = tuple(item.event_type for item in all_events)
        self.assertEqual(event_types.count("campaign_seeded"), 1)
        self.assertEqual(event_types.count("campaign_started"), 1)
        self.assertEqual(event_types.count("step_selected"), 5)
        self.assertEqual(event_types.count("attempt_submission_recorded"), 5)
        self.assertEqual(event_types.count("attempt_telemetry_recorded"), 5)
        self.assertEqual(event_types.count("attempt_check_recorded"), 5)
        self.assertEqual(event_types.count("step_delta_recorded"), 5)
        self.assertEqual(event_types.count("step_committed"), 5)
        self.assertEqual(event_types.count("campaign_terminal"), 1)
        self.assertTrue(
            all(item.authority == RESEARCH_OBSERVATION_AUTHORITY for item in all_events)
        )
        selected = [item for item in all_events if item.event_type == "step_selected"]
        self.assertEqual(tuple(item.ordinals for item in selected), ((0,), (1,), (2,), (3,), (4,)))
        self.assertTrue(all(item.candidate_action_digests for item in selected))
        committed = [item for item in all_events if item.event_type == "step_committed"]
        self.assertEqual(committed[-1].total_output_bytes, result.terminal.total_output_bytes)
        self.assertEqual(
            committed[-1].resulting_frontier_digest,
            result.state.frontier_digest,
        )

        paged = []
        cursor = 0
        while True:
            page = observer.event_page(after_cursor=cursor, limit=7)
            paged.extend(page.events)
            cursor = page.next_cursor
            if not page.has_more:
                self.assertEqual(cursor, page.tail_cursor)
                break
        self.assertEqual(tuple(paged), all_events)
        with (
            mock.patch.object(
                observer,
                "_project",
                side_effect=AssertionError("empty tail rebuilt its projection"),
            ),
            mock.patch.object(
                observer,
                "_events",
                side_effect=AssertionError("empty tail rebuilt its events"),
            ),
        ):
            empty = observer.event_page(after_cursor=cursor)
        self.assertEqual(empty.events, ())
        self.assertEqual(empty.next_cursor, empty.tail_cursor)

    def test_projection_and_event_caches_are_thread_safe_and_immutable(self) -> None:
        result = run_exact16_experiment(self.root)
        ledger, _, journal = self.open_runtime()
        self.addCleanup(ledger.close)
        observer = ResearchObserver(journal, campaign_digest=result.spec.campaign_digest)

        def read_observer(index: int) -> bytes:
            if index % 2:
                value = observer.snapshot().to_dict()
            else:
                value = {
                    "schema_version": 1,
                    "events": [item.to_dict() for item in observer.events()],
                }
            return canonical_json_bytes(value)

        with (
            mock.patch.object(
                observer, "_project", wraps=observer._project
            ) as project,
            mock.patch.object(observer, "_events", wraps=observer._events) as events,
            ThreadPoolExecutor(max_workers=8) as pool,
        ):
            results = tuple(pool.map(read_observer, range(16)))
        self.assertEqual(len(set(results[::2])), 1)
        self.assertEqual(len(set(results[1::2])), 1)
        self.assertEqual(project.call_count, 1)
        self.assertEqual(events.call_count, 1)

        projection = observer._projection_for(observer._index.entries())
        action_digest = next(iter(projection.actions))
        actions = projection.actions
        with self.assertRaises(TypeError):
            actions[action_digest] = actions[action_digest]  # type: ignore[index]

    def test_cached_projection_revalidates_ordinary_and_quarantined_cas(self) -> None:
        result = run_exact16_experiment(self.root)
        ledger, store, journal = self.open_runtime()
        self.addCleanup(ledger.close)
        observer = ResearchObserver(journal, campaign_digest=result.spec.campaign_digest)
        observer.snapshot()
        projection = observer._cached_projection
        assert projection is not None

        def blob_path(digest_value: str, *, quarantined: bool) -> Path:
            hexadecimal = digest_value.removeprefix("sha256:")
            namespace = (
                store.layout.quarantine if quarantined else store.layout.objects
            )
            return namespace / hexadecimal[:2] / hexadecimal[2:]

        quarantine_digest, quarantine_payload = next(
            iter(projection.quarantined_blob_payloads.items())
        )
        blob_path(quarantine_digest, quarantined=True).unlink()
        with self.assertRaisesRegex(
            ResearchObservationIntegrityError,
            "missing quarantined research blob",
        ):
            observer.snapshot()
        store.put_quarantined(
            quarantine_payload,
            expected_id=quarantine_digest,
        )
        observer.snapshot()

        ordinary_digest = projection.ordinary_blob_digests[0]
        blob_path(ordinary_digest, quarantined=False).unlink()
        with self.assertRaisesRegex(
            ResearchObservationIntegrityError,
            "missing ordinary research blob",
        ):
            observer.snapshot()

    def test_open_decision_and_partial_components_are_never_reported_as_committed(self) -> None:
        self.root.mkdir(parents=True)
        ledger, store, journal = self.open_runtime()
        self.addCleanup(ledger.close)
        spec, initial, adapter = prepare_exact16_experiment(store)
        journal.persist_initial_graph(initial)
        journal.append_campaign(spec)
        state = journal.resume(spec.campaign_digest).initial_state
        proposals = adapter.propose_actions(
            state,
            {adapter.seed_digest: adapter.seed_payload},
        )
        for proposal in proposals:
            journal.persist_proposed_action(
                ProposedResearchAction(proposal.binding, proposal.envelope)
            )
        selected = proposals[0]
        journal.persist_proposed_action(selected)
        decision = ResearchStepDecision(
            campaign_digest=spec.campaign_digest,
            ordinal=0,
            frontier_digest=state.frontier_digest,
            candidate_action_digests=tuple(
                item.binding.action_digest for item in proposals
            ),
            selected_action_digest=selected.binding.action_digest,
            selected_envelope_digest=selected.envelope.payload_digest,
            input_blob_digests=(selected.envelope.target_digest,),
            new_input_blob_digests=(selected.envelope.target_digest,),
        ).with_digest()
        journal.append_decision(decision)

        observer = ResearchObserver(journal, campaign_digest=spec.campaign_digest)
        selected_snapshot = observer.snapshot()
        self.assertEqual(selected_snapshot.lifecycle_status, "in_progress")
        self.assertEqual(selected_snapshot.incomplete_reason, "open_decision")
        self.assertEqual(selected_snapshot.open_decision_digest, decision.decision_digest)
        self.assertIsNone(selected_snapshot.terminal_dossier)
        self.assertEqual(selected_snapshot.attempts[0].status, "selected_not_started")
        self.assertFalse(selected_snapshot.attempts[0].journal_committed)
        self.assertEqual(selected_snapshot.uncommitted_components, ())

        open_input_digest = decision.input_blob_digests[0]
        open_input_payload = store.get(open_input_digest)
        open_input_hexadecimal = open_input_digest.removeprefix("sha256:")
        open_input_path = (
            store.layout.objects
            / open_input_hexadecimal[:2]
            / open_input_hexadecimal[2:]
        )
        open_input_path.unlink()
        with self.assertRaisesRegex(
            ResearchObservationIntegrityError,
            "missing ordinary research blob",
        ):
            observer.snapshot()
        self.assertEqual(store.put(open_input_payload), open_input_digest)
        observer.snapshot()

        registry = ResearchComponentRegistry(
            workers={SPIDER_DFS_WORKER_IDENTITY: SpiderDFSWorker(store)},
            checkers={
                SPIDER_CERTIFICATE_CHECKER_IDENTITY: SpiderCertificateChecker()
            },
        )
        executor = InProcessResearchExecutor(registry)
        resolved = {
            selected.envelope.target_digest: store.get(selected.envelope.target_digest)
        }
        attempt = executor.execute(selected, resolved)
        derived = adapter.derive_delta(state, attempt, resolved)
        journal.persist_attempt(attempt)
        assert attempt.check_result is not None
        referenced_payloads = {
            *(item.payload_digest for item in derived.delta.artifacts),
            *derived.delta.opaque_observation_digests,
        }
        submission_payloads = {
            item.payload_digest for item in attempt.submission.outputs
        } if attempt.submission is not None else set()
        journal.persist_derived_delta(
            derived,
            promoted_output_digests=attempt.check_result.checked_output_digests,
            materialized_output_digests=tuple(
                sorted(referenced_payloads & submission_payloads)
            ),
        )

        partial = observer.snapshot()
        self.assertEqual(partial.lifecycle_status, "in_progress")
        self.assertEqual(partial.incomplete_reason, "open_decision")
        self.assertEqual(partial.attempts[0].status, "executing_uncommitted")
        self.assertFalse(partial.attempts[0].journal_committed)
        self.assertGreaterEqual(len(partial.uncommitted_components), 4)
        self.assertEqual(len(partial.checks), 1)
        self.assertFalse(partial.checks[0].journal_committed)
        self.assertEqual(len(partial.deltas), 1)
        self.assertFalse(partial.deltas[0].journal_committed)
        self.assertEqual(partial.resources.completed_steps, 0)
        self.assertEqual(partial.frontier_digest, initial.initial_state_digest)
        self.assertIsNone(observer.terminal_dossier())

    def test_snapshot_and_cursor_assignments_survive_reopen_exactly(self) -> None:
        result = run_exact16_experiment(self.root)
        ledger, _, journal = self.open_runtime()
        observer = ResearchObserver(journal, campaign_digest=result.spec.campaign_digest)
        before_snapshot = canonical_json_bytes(observer.snapshot().to_dict())
        before_events = canonical_json_bytes(
            {"schema_version": 1, "events": [item.to_dict() for item in observer.events()]}
        )
        before_cursor = observer.latest_cursor
        sidecar = observer.observation_index_path
        ledger.close()

        reopened_ledger, _, reopened_journal = self.open_runtime()
        self.addCleanup(reopened_ledger.close)
        reopened = ResearchObserver(
            reopened_journal,
            campaign_digest=result.spec.campaign_digest,
        )
        self.assertEqual(reopened.observation_index_path, sidecar)
        self.assertEqual(reopened.latest_cursor, before_cursor)
        self.assertEqual(
            canonical_json_bytes(reopened.snapshot().to_dict()),
            before_snapshot,
        )
        self.assertEqual(
            canonical_json_bytes(
                {"schema_version": 1, "events": [item.to_dict() for item in reopened.events()]}
            ),
            before_events,
        )


if __name__ == "__main__":
    unittest.main()
