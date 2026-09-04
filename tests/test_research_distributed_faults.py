from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import threading
import unittest
from unittest import mock

from proofgraph.ledger import SQLiteLedger
from proofgraph.research import NO_AUTHORITY
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalBrokerLeaseLost,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_http import (
    DistributedWorkerPrincipal,
    FencedBrokerService,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.distributed_wire import CompletionBundle
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStepDecision,
)
from proofgraph_research.models import ResearchCampaignLimits

from tests import test_research_experimental_sqlite_broker as broker_fixtures


class _InjectedProcessInterruption(RuntimeError):
    pass


class _OneActionAdapter(broker_fixtures.DurableFixtureAdapter):
    def __init__(self, action) -> None:  # type: ignore[no-untyped-def]
        self.action = action

    def propose_actions(  # type: ignore[no-untyped-def]
        self,
        state,
        resolved_observations,
    ):
        del resolved_observations
        return () if state.completed_steps else (self.action,)


class DistributedFaultRecoveryTests(unittest.TestCase):
    """Crash-boundary recovery through the supported fenced composition."""

    def setUp(self) -> None:
        self.fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)

        self.initial = ResearchInitialGraph(
            root_question_digest=broker_fixtures.digest("fault-matrix-question"),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        self.action = self.fixture._action(
            frontier_digest=self.initial.initial_state_digest,
            include_new_inputs=True,
        )
        self.adapter = _OneActionAdapter(self.action)
        self.spec = ResearchCampaignSpec(
            root_question_digest=self.initial.root_question_digest,
            initial_state_digest=self.initial.initial_state_digest,
            initial_frontier_digest=self.initial.initial_state_digest,
            adapter_id=self.adapter.adapter_id,
            limits=ResearchCampaignLimits(
                max_steps=2,
                max_failures=1,
                max_wall_time_ms=10_000,
                max_total_output_bytes=10_000,
            ),
        ).with_digest()
        self.journal_path = self.fixture.root / "fault-journal.sqlite3"
        self.fence_path = self.fixture.root / "fault-runtime"
        route = (
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
        )
        self.principal = DistributedWorkerPrincipal(
            "fault-principal",
            "F" * 64,
            broker_fixtures.digest("fault-bootstrap"),
            (route,),
        )
        self._open_authority()
        self.addCleanup(self._close_authority)

    def _open_authority(self) -> None:
        self.ledger = SQLiteLedger(self.journal_path)
        self.journal = ResearchJournal(self.ledger, self.fixture.store)
        self.runner = ResearchCampaignRunner(
            self.journal,
            broker_fixtures.UnusedAttemptExecutor(),
        )
        raw = ExperimentalDistributedResearchCoordinator(
            self.runner,
            self.fixture.broker,
        )
        self.fence = CoordinatorFence.acquire(self.fence_path)
        self.coordinator = FencedDistributedResearchCoordinator(raw, self.fence)
        self.service = FencedBrokerService(self.fixture.broker, self.fence)

    def _close_authority(self) -> None:
        if hasattr(self, "fence"):
            self.fence.close()
        if hasattr(self, "ledger"):
            self.ledger.close()

    def _restart_authority(self) -> tuple[int, int]:
        prior_epoch = self.fence.epoch.epoch
        self._close_authority()
        self.fixture.broker.close()
        self.fixture.broker = self.fixture._open()
        self._open_authority()
        return prior_epoch, self.fence.epoch.epoch

    def _publish_and_complete(self):  # type: ignore[no-untyped-def]
        work = self.coordinator.advance_and_reconcile(
            self.spec,
            self.initial,
            self.adapter,
        )
        self.assertIs(type(work), ResearchWorkOrder)
        assert type(work) is ResearchWorkOrder
        grant = self.service.claim(
            self.principal,
            "fault-worker",
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None
        attempt = self.fixture._attempt(grant.work_bundle.action)
        bundle = CompletionBundle.bind(grant.work_bundle, attempt)
        receipt = self.service.complete(
            self.principal,
            grant.credential,
            bundle.to_bytes(),
        )
        self.assertEqual(
            receipt,
            (work.work_digest, bundle.completion.completion_digest),
        )
        return work, grant, bundle

    def _local_parity(  # type: ignore[no-untyped-def]
        self,
        decision: ResearchStepDecision,
        attempt,
        label: str,
    ):
        store = FilesystemContentAddressedStore(
            self.fixture.root / f"{label}-local-objects"
        )
        ledger = SQLiteLedger(self.fixture.root / f"{label}-local-journal.sqlite3")
        try:
            journal = ResearchJournal(ledger, store)
            journal.persist_initial_graph(self.initial)
            journal.append_campaign(self.spec)
            journal.persist_proposed_action(self.action)
            journal.append_decision(decision)
            runner = ResearchCampaignRunner(
                journal,
                broker_fixtures.UnusedAttemptExecutor(),
            )
            terminal = runner.accept_checked_attempt(
                self.spec.campaign_digest,
                self.adapter,
                attempt,
            )
            return terminal, journal.resume(self.spec.campaign_digest)
        finally:
            ledger.close()

    def _assert_open_without_authority(self, decision: ResearchStepDecision) -> None:
        state = self.journal.resume(self.spec.campaign_digest)
        self.assertEqual(state.open_decision, decision)
        self.assertEqual(state.step_terminals, ())
        self.assertIsNone(state.campaign_terminal)

    def test_decision_and_publish_outboxes_reconcile_across_restarts(self) -> None:
        # Inject an interruption after advance_to_open_decision has committed its
        # journal record but before the broker publication call can begin.
        with mock.patch.object(
            self.coordinator.coordinator,
            "publish_open_work",
            side_effect=_InjectedProcessInterruption("decision-before-publish"),
        ):
            with self.assertRaisesRegex(
                _InjectedProcessInterruption,
                "decision-before-publish",
            ):
                self.coordinator.advance_and_reconcile(
                    self.spec,
                    self.initial,
                    self.adapter,
                )
        decision = self.journal.resume(self.spec.campaign_digest).open_decision
        self.assertIs(type(decision), ResearchStepDecision)
        assert type(decision) is ResearchStepDecision
        records_after_decision = len(self.ledger.records())
        self.assertEqual(self.fixture.broker.counts.total, 0)
        self._assert_open_without_authority(decision)

        first_epoch, second_epoch = self._restart_authority()
        self.assertEqual(second_epoch, first_epoch + 1)
        self._assert_open_without_authority(decision)
        work = self.coordinator.reconcile_open_work(
            self.spec.campaign_digest,
            self.adapter,
        )
        self.assertEqual(self.fixture.broker.counts.pending, 1)
        self.assertEqual(len(self.ledger.records()), records_after_decision)

        # A second interruption after publication but before any claim leaves
        # the same immutable pending order, not another order or journal fact.
        self._restart_authority()
        self.assertEqual(self.fixture.broker.state(work.work_digest).status, "pending")
        self.assertEqual(
            self.coordinator.reconcile_open_work(
                self.spec.campaign_digest,
                self.adapter,
            ),
            work,
        )
        self.assertEqual(self.fixture.broker.counts.total, 1)
        self.assertEqual(len(self.ledger.records()), records_after_decision)

        grant = self.service.claim(
            self.principal,
            "post-restart-worker",
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(grant)
        assert grant is not None
        attempt = self.fixture._attempt(grant.work_bundle.action)
        bundle = CompletionBundle.bind(grant.work_bundle, attempt)
        self.service.complete(self.principal, grant.credential, bundle.to_bytes())
        self.assertEqual(self.fixture.broker.counts.completed, 1)
        self._assert_open_without_authority(decision)
        self.assertEqual(bundle.authority_effect, NO_AUTHORITY)
        self.assertFalse(bundle.closure_created)
        self.assertFalse(bundle.authoritative_status_created)

    def test_broker_completion_reopens_before_journal_import_with_local_parity(
        self,
    ) -> None:
        work, _grant, bundle = self._publish_and_complete()
        decision = self.journal.resume(self.spec.campaign_digest).open_decision
        self.assertIs(type(decision), ResearchStepDecision)
        assert type(decision) is ResearchStepDecision
        self._assert_open_without_authority(decision)
        records_before_import = len(self.ledger.records())
        assert bundle.submission is not None
        output = bundle.submission.outputs[0]
        with self.assertRaises(FileNotFoundError):
            self.fixture.store.get(output.payload_digest)
        self.assertEqual(
            self.fixture.store.get_quarantined(output.payload_digest),
            output.payload,
        )

        self._restart_authority()
        durable = self.fixture.broker.result(work.work_digest)
        self.assertIsNotNone(durable)
        assert durable is not None
        self.assertEqual(durable.completion, bundle.completion)
        self.assertEqual(len(self.ledger.records()), records_before_import)
        self._assert_open_without_authority(decision)

        local_terminal, local_state = self._local_parity(
            decision,
            durable.attempt,
            "complete-before-import",
        )
        imported = self.coordinator.import_completed_work(
            self.spec.campaign_digest,
            self.adapter,
            work.work_digest,
        )
        distributed_state = self.journal.resume(self.spec.campaign_digest)
        self.assertEqual(imported.terminal, local_terminal)
        self.assertEqual(imported.broker_state.status, "acknowledged")
        self.assertEqual(
            distributed_state.frontier_digest,
            local_state.frontier_digest,
        )
        self.assertEqual(
            distributed_state.completed_steps,
            local_state.completed_steps,
        )

    def test_terminal_commit_replays_after_interruption_before_broker_ack(
        self,
    ) -> None:
        work, _grant, _bundle = self._publish_and_complete()
        durable = self.fixture.broker.result(work.work_digest)
        self.assertIsNotNone(durable)
        assert durable is not None
        decision = self.journal.resume(self.spec.campaign_digest).open_decision
        self.assertIs(type(decision), ResearchStepDecision)
        assert type(decision) is ResearchStepDecision
        local_terminal, local_state = self._local_parity(
            decision,
            durable.attempt,
            "terminal-before-ack",
        )

        # The coordinator has accepted the exact work into its journal when the
        # injected acknowledgement failure unwinds the supported import call.
        with mock.patch.object(
            self.fixture.broker,
            "acknowledge",
            side_effect=_InjectedProcessInterruption("terminal-before-ack"),
        ):
            with self.assertRaisesRegex(
                _InjectedProcessInterruption,
                "terminal-before-ack",
            ):
                self.coordinator.import_completed_work(
                    self.spec.campaign_digest,
                    self.adapter,
                    work.work_digest,
                )
        interrupted_state = self.journal.resume(self.spec.campaign_digest)
        self.assertIsNone(interrupted_state.open_decision)
        self.assertEqual(interrupted_state.step_terminals, (local_terminal,))
        self.assertEqual(
            interrupted_state.frontier_digest,
            local_state.frontier_digest,
        )
        self.assertEqual(
            self.fixture.broker.state(work.work_digest).status,
            "completed",
        )
        records_after_terminal = len(self.ledger.records())

        self._restart_authority()
        imported = self.coordinator.import_completed_work(
            self.spec.campaign_digest,
            self.adapter,
            work.work_digest,
        )
        self.assertEqual(imported.terminal, local_terminal)
        self.assertEqual(imported.broker_state.status, "acknowledged")
        self.assertEqual(len(self.ledger.records()), records_after_terminal)
        replayed = self.coordinator.import_completed_work(
            self.spec.campaign_digest,
            self.adapter,
            work.work_digest,
        )
        self.assertEqual(replayed, imported)
        self.assertEqual(len(self.ledger.records()), records_after_terminal)

    def test_heartbeat_expiry_race_cannot_revive_stale_generation(self) -> None:
        work = self.coordinator.advance_and_reconcile(
            self.spec,
            self.initial,
            self.adapter,
        )
        self.assertIs(type(work), ResearchWorkOrder)
        assert type(work) is ResearchWorkOrder
        first = self.service.claim(
            self.principal,
            "race-worker-one",
            self.action.binding.worker_identity_digest,
            self.action.binding.checker_identity_digest,
        )
        self.assertIsNotNone(first)
        assert first is not None
        self.fixture.clock.value = first.lease_expires_ns
        barrier = threading.Barrier(2)

        def stale_heartbeat():  # type: ignore[no-untyped-def]
            barrier.wait()
            try:
                return self.service.heartbeat(self.principal, first.credential)
            except BaseException as exc:
                return exc

        def redeliver():  # type: ignore[no-untyped-def]
            barrier.wait()
            return self.service.claim(
                self.principal,
                "race-worker-two",
                self.action.binding.worker_identity_digest,
                self.action.binding.checker_identity_digest,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            heartbeat_future = pool.submit(stale_heartbeat)
            redelivery_future = pool.submit(redeliver)
            heartbeat_result = heartbeat_future.result(timeout=5)
            second = redelivery_future.result(timeout=5)

        self.assertIsInstance(heartbeat_result, ExperimentalBrokerLeaseLost)
        self.assertIsNotNone(second)
        assert second is not None
        self.assertEqual(
            second.credential.generation,
            first.credential.generation + 1,
        )
        state = self.fixture.broker.state(work.work_digest)
        self.assertEqual((state.status, state.generation), ("leased", 2))

        stale_attempt = self.fixture._attempt(first.work_bundle.action)
        stale_bundle = CompletionBundle.bind(first.work_bundle, stale_attempt)
        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.service.complete(
                self.principal,
                first.credential,
                stale_bundle.to_bytes(),
            )

        fresh_attempt = self.fixture._attempt(second.work_bundle.action)
        fresh_bundle = CompletionBundle.bind(second.work_bundle, fresh_attempt)
        self.service.complete(
            self.principal,
            second.credential,
            fresh_bundle.to_bytes(),
        )
        with self.assertRaises(ExperimentalBrokerLeaseLost):
            self.service.heartbeat(self.principal, first.credential)
        decision = self.journal.resume(self.spec.campaign_digest).open_decision
        self.assertIs(type(decision), ResearchStepDecision)
        assert type(decision) is ResearchStepDecision
        self._assert_open_without_authority(decision)
        self.assertEqual(self.fixture.broker.counts.completed, 1)


if __name__ == "__main__":
    unittest.main()
