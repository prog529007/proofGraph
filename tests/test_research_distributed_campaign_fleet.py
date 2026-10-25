from __future__ import annotations

import multiprocessing
from pathlib import Path
import queue
import unittest

from proofgraph.ledger import SQLiteLedger
from proofgraph.research import ResearchNodeTelemetry, wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_campaign_fleet import (
    DistributedCampaignSlot,
    ExperimentalDistributedCampaignFleet,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedWorkerPrincipal,
    FencedBrokerService,
    create_distributed_server,
    serve_in_thread,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.distributed_worker import DistributedWorkerAgent
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
    ResearchStepDecision,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    RawResearchCheckOutcome,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    bind_check_outcome,
)

from tests import test_research_experimental_sqlite_broker as broker_fixtures


class _BlockingFleetExecutor:
    def __init__(self, started, release) -> None:  # type: ignore[no-untyped-def]
        self.started = started
        self.release = release

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del resolved_inputs
        self.started.put(action.binding.action_digest)
        if not self.release.wait(timeout=10):
            raise RuntimeError("fleet concurrency barrier timed out")
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"fleet-candidate"),),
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
        return CheckedResearchAttempt(
            action,
            submission,
            ResearchNodeTelemetry(
                action.envelope.payload_digest,
                action.binding.worker_identity_digest,
                "submitted",
                submission.payload_digest,
                "",
                "measured",
                1,
                1024,
                0,
                0,
            ),
            check,
        )


def _fleet_worker(
    base_url: str,
    bearer: str,
    consumer: str,
    route: tuple[str, str],
    cache: str,
    spool: str,
    started,  # type: ignore[no-untyped-def]
    release,  # type: ignore[no-untyped-def]
    results,  # type: ignore[no-untyped-def]
) -> None:
    try:
        worker = DistributedWorkerAgent(
            DistributedHTTPClient(base_url, bearer, timeout_seconds=10),
            consumer_id=consumer,
            capabilities=(route,),
            attempt_executor=_BlockingFleetExecutor(started, release),
            cache=FilesystemContentAddressedStore(Path(cache)),
            spool_directory=Path(spool),
            heartbeat_interval_seconds=0.05,
            retry_delay_seconds=0.01,
        )
        run = worker.run_once()
        results.put((consumer, run.status, run.work_digest))
    except BaseException as exc:
        results.put((consumer, "error", type(exc).__name__))
        raise


class DistributedCampaignFleetTests(unittest.TestCase):
    def test_exhausted_delivery_fails_only_its_child_and_preserves_other_work(self) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        ledger = SQLiteLedger(fixture.root / "exhausted-fleet.sqlite3")
        self.addCleanup(ledger.close)
        journal = ResearchJournal(ledger, fixture.store)
        runner = ResearchCampaignRunner(journal, broker_fixtures.UnusedAttemptExecutor())
        fence = CoordinatorFence.acquire(fixture.root / "exhausted-fence")
        self.addCleanup(fence.close)
        coordinator = FencedDistributedResearchCoordinator(
            ExperimentalDistributedResearchCoordinator(runner, fixture.broker), fence,
        )
        adapter = broker_fixtures.DurableFixtureAdapter()
        slots = []
        for index in range(2):
            initial = ResearchInitialGraph(
                root_question_digest=broker_fixtures.digest(f"exhausted-question-{index}"),
                artifacts=(), claims=(), edges=(), assessments=(), opaque_observation_digests=(),
            ).with_digest()
            spec = ResearchCampaignSpec(
                root_question_digest=initial.root_question_digest,
                initial_state_digest=initial.initial_state_digest,
                initial_frontier_digest=initial.initial_state_digest,
                adapter_id=adapter.adapter_id,
                limits=ResearchCampaignLimits(max_steps=2, max_failures=1,
                    max_wall_time_ms=10000, max_total_output_bytes=100000),
            ).with_digest()
            action = fixture._action(frontier_digest=initial.initial_state_digest, include_new_inputs=True)
            inputs = tuple(sorted((fixture.target.payload_digest, fixture.context.payload_digest)))
            decision = ResearchStepDecision(
                campaign_digest=spec.campaign_digest, ordinal=0,
                frontier_digest=initial.initial_state_digest,
                coordinator_derivation_identity_digest=adapter.coordinator_derivation_identity_digest,
                candidate_action_digests=(action.binding.action_digest,),
                selected_action_digest=action.binding.action_digest,
                selected_envelope_digest=action.envelope.payload_digest,
                input_blob_digests=inputs, new_input_blob_digests=inputs,
            ).with_digest()
            journal.persist_initial_graph(initial)
            journal.append_campaign(spec)
            journal.persist_proposed_action(action)
            journal.append_decision(decision)
            slots.append(DistributedCampaignSlot(spec=spec, initial_graph=initial, adapter=adapter))
        fleet = ExperimentalDistributedCampaignFleet(coordinator, tuple(slots), max_deliveries=1)
        self.assertEqual(len(fleet.tick().published), 2)
        route = (fixture.action.binding.worker_identity_digest, fixture.action.binding.checker_identity_digest)
        expired = fixture.broker.claim("lost-worker", *route)
        assert expired is not None
        fixture.clock.value = expired.lease_expires_ns
        self.assertEqual(fixture.broker.counts.dead_letter, 1)

        after_loss = fleet.tick()
        self.assertEqual(len(after_loss.terminal_results), 1)
        self.assertEqual(len(after_loss.published), 1)
        failed = journal.resume(expired.work.campaign_digest)
        self.assertEqual(failed.failed_steps, 1)
        self.assertIsNotNone(failed.campaign_terminal)
        step = failed.step_terminals[0]
        attempt = journal.load_checked_attempt(action_digest=step.action_digest,
            submission_digest=step.submission_digest, telemetry_digest=step.telemetry_digest,
            check_result_digest=step.check_result_digest)
        self.assertIsNone(attempt.submission)
        self.assertEqual(attempt.telemetry.outcome, "failed")
        self.assertEqual(attempt.telemetry.measurement_state, "unmeasured_external_import")
        self.assertIsNone(attempt.telemetry.wall_time_ms)
        self.assertIn("broker_delivery_exhausted", attempt.telemetry.diagnostic)

        survivor = fixture.broker.claim("healthy-worker", *route)
        assert survivor is not None
        self.assertNotEqual(survivor.work.campaign_digest, expired.work.campaign_digest)
        fixture.broker.complete(survivor, fixture._attempt(survivor.action))
        settled = fleet.tick()
        self.assertEqual(len(settled.terminal_results), 2)
        self.assertEqual(fixture.broker.counts.acknowledged, 1)
        self.assertEqual(fixture.broker.counts.dead_letter, 1)
        # Restart/reconciliation reuses the original failed step, rather than
        # inventing another delivery or consuming another failure budget.
        self.assertEqual(len(fleet.tick().terminal_results), 2)
        self.assertEqual(journal.resume(expired.work.campaign_digest).failed_steps, 1)

    def test_three_campaigns_hold_simultaneous_leases_and_advance_fairly(self) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        root = fixture.root
        ledger = SQLiteLedger(root / "fleet-journal.sqlite3")
        self.addCleanup(ledger.close)
        journal = ResearchJournal(ledger, fixture.store)
        runner = ResearchCampaignRunner(journal, broker_fixtures.UnusedAttemptExecutor())
        fence = CoordinatorFence.acquire(root / "fleet-fence")
        self.addCleanup(fence.close)
        coordinator = FencedDistributedResearchCoordinator(
            ExperimentalDistributedResearchCoordinator(runner, fixture.broker),
            fence,
        )
        adapter = broker_fixtures.DurableFixtureAdapter()
        inputs = tuple(
            sorted((fixture.target.payload_digest, fixture.context.payload_digest))
        )
        slots = []
        for index in range(3):
            initial = ResearchInitialGraph(
                root_question_digest=broker_fixtures.digest(f"fleet-question-{index}"),
                artifacts=(),
                claims=(),
                edges=(),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest()
            spec = ResearchCampaignSpec(
                root_question_digest=initial.root_question_digest,
                initial_state_digest=initial.initial_state_digest,
                initial_frontier_digest=initial.initial_state_digest,
                adapter_id=adapter.adapter_id,
                limits=ResearchCampaignLimits(
                    max_steps=2,
                    max_failures=1,
                    max_wall_time_ms=10_000,
                    max_total_output_bytes=100_000,
                ),
            ).with_digest()
            action = fixture._action(
                frontier_digest=initial.initial_state_digest,
                include_new_inputs=True,
            )
            decision = ResearchStepDecision(
                campaign_digest=spec.campaign_digest,
                ordinal=0,
                frontier_digest=initial.initial_state_digest,
                coordinator_derivation_identity_digest=(
                    adapter.coordinator_derivation_identity_digest
                ),
                candidate_action_digests=(action.binding.action_digest,),
                selected_action_digest=action.binding.action_digest,
                selected_envelope_digest=action.envelope.payload_digest,
                input_blob_digests=inputs,
                new_input_blob_digests=inputs,
            ).with_digest()
            journal.persist_initial_graph(initial)
            journal.append_campaign(spec)
            journal.persist_proposed_action(action)
            journal.append_decision(decision)
            slots.append(
                DistributedCampaignSlot(
                    spec=spec,
                    initial_graph=initial,
                    adapter=adapter,
                )
            )
        fleet = ExperimentalDistributedCampaignFleet(
            coordinator,
            tuple(slots),
            max_deliveries=3,
        )
        opened = fleet.tick()
        self.assertEqual(len(opened.published), 3)
        self.assertFalse(opened.all_terminal)

        route = (
            fixture.action.binding.worker_identity_digest,
            fixture.action.binding.checker_identity_digest,
        )
        principal = DistributedWorkerPrincipal(
            "fleet-principal",
            "F" * 64,
            broker_fixtures.digest("fleet-bootstrap"),
            (route,),
        )
        server = create_distributed_server(
            "127.0.0.1",
            0,
            FencedBrokerService(fixture.broker, fence),
            (principal,),
        )
        thread, base_url = serve_in_thread(server)

        def close_server() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(close_server)

        context = multiprocessing.get_context("spawn")
        started = context.Queue()
        release = context.Event()
        results = context.Queue()
        processes = tuple(
            context.Process(
                target=_fleet_worker,
                args=(
                    base_url,
                    principal.bearer_token,
                    f"worker-{index}",
                    route,
                    str(root / f"fleet-worker-{index}-cache"),
                    str(root / f"fleet-worker-{index}-spool"),
                    started,
                    release,
                    results,
                ),
            )
            for index in range(4)
        )
        for process in processes:
            process.start()
        claimed = set()
        for _ in range(3):
            try:
                claimed.add(started.get(timeout=10))
            except queue.Empty:
                self.fail("three campaigns were not leased concurrently")
        try:
            self.assertEqual(len(claimed), 3)
            self.assertEqual(fixture.broker.counts.leased, 3)
        finally:
            release.set()
        for process in processes:
            process.join(timeout=15)
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
                self.fail("fleet worker survived its bound")
            self.assertEqual(process.exitcode, 0)
        returned = tuple(results.get(timeout=5) for _ in processes)
        self.assertEqual(
            sorted(item[1] for item in returned),
            ["completed", "completed", "completed", "idle"],
        )

        settled = fleet.tick()
        self.assertEqual(len(settled.imported), 3)
        self.assertEqual(len(settled.terminal_results), 3)
        self.assertTrue(settled.all_terminal)
        self.assertEqual(fixture.broker.counts.acknowledged, 3)
        for slot in slots:
            state = journal.resume(slot.campaign_digest)
            self.assertIsNotNone(state.campaign_terminal)
            self.assertIsNone(state.open_decision)
            self.assertEqual(state.completed_steps, 1)


if __name__ == "__main__":
    unittest.main()
