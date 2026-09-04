from __future__ import annotations

import multiprocessing
from pathlib import Path
import queue
import tempfile
import unittest

from proofgraph.ledger import SQLiteLedger
from proofgraph.research import ResearchNodeTelemetry, wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research.campaign import ResearchCampaignRunner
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


class _ProcessFixtureExecutor:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del resolved_inputs
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"process-smoke-candidate"),),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("process-smoke-valid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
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
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)


def _worker_process(
    base_url: str,
    bearer_token: str,
    consumer_id: str,
    route: tuple[str, str],
    cache_path: str,
    spool_path: str,
    results,  # type: ignore[no-untyped-def]
) -> None:
    try:
        agent = DistributedWorkerAgent(
            DistributedHTTPClient(base_url, bearer_token, timeout_seconds=10),
            consumer_id=consumer_id,
            capabilities=(route,),
            attempt_executor=_ProcessFixtureExecutor(),
            cache=FilesystemContentAddressedStore(Path(cache_path)),
            spool_directory=Path(spool_path),
            heartbeat_interval_seconds=0.05,
            completion_attempts=3,
            retry_delay_seconds=0.01,
        )
        result = agent.run_once()
        results.put(
            {
                "completion_digest": result.completion_digest,
                "status": result.status,
                "work_digest": result.work_digest,
            }
        )
    except BaseException as exc:
        results.put({"error": f"{type(exc).__name__}:{exc}"})


class DistributedProcessSmokeTests(unittest.TestCase):
    def test_three_process_workers_complete_and_coordinator_imports_three_campaigns(
        self,
    ) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(methodName="runTest")
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        root = fixture.root
        fence = CoordinatorFence.acquire(root / "runtime")
        self.addCleanup(fence.close)
        adapter = broker_fixtures.DurableFixtureAdapter()

        distributed_ledger = SQLiteLedger(root / "process-smoke-journal.sqlite3")
        self.addCleanup(distributed_ledger.close)
        distributed_journal = ResearchJournal(distributed_ledger, fixture.store)
        distributed_runner = ResearchCampaignRunner(
            distributed_journal,
            broker_fixtures.UnusedAttemptExecutor(),
        )
        raw_coordinator = ExperimentalDistributedResearchCoordinator(
            distributed_runner,
            fixture.broker,
        )
        coordinator = FencedDistributedResearchCoordinator(raw_coordinator, fence)

        local_store = FilesystemContentAddressedStore(root / "local-parity-objects")
        local_ledger = SQLiteLedger(root / "local-parity-journal.sqlite3")
        self.addCleanup(local_ledger.close)
        local_journal = ResearchJournal(local_ledger, local_store)
        local_runner = ResearchCampaignRunner(
            local_journal,
            broker_fixtures.UnusedAttemptExecutor(),
        )

        campaigns: list[tuple[ResearchCampaignSpec, object, object]] = []
        inputs = tuple(
            sorted((fixture.target.payload_digest, fixture.context.payload_digest))
        )
        for index in range(3):
            initial = ResearchInitialGraph(
                root_question_digest=broker_fixtures.digest(
                    f"process-smoke-question-{index}"
                ),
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
                    max_total_output_bytes=10_000,
                ),
            ).with_digest()
            proposed = fixture._action(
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
                candidate_action_digests=(proposed.binding.action_digest,),
                selected_action_digest=proposed.binding.action_digest,
                selected_envelope_digest=proposed.envelope.payload_digest,
                input_blob_digests=inputs,
                new_input_blob_digests=inputs,
            ).with_digest()
            for journal in (distributed_journal, local_journal):
                journal.persist_initial_graph(initial)
                journal.append_campaign(spec)
                journal.persist_proposed_action(proposed)
                journal.append_decision(decision)
            work = coordinator.reconcile_open_work(spec.campaign_digest, adapter)
            campaigns.append((spec, decision, work))

        route = (
            fixture.action.binding.worker_identity_digest,
            fixture.action.binding.checker_identity_digest,
        )
        principal = DistributedWorkerPrincipal(
            "process-smoke-principal",
            "P" * 64,
            broker_fixtures.digest("process-smoke-bootstrap"),
            (route,),
        )
        server = create_distributed_server(
            "127.0.0.1",
            0,
            FencedBrokerService(fixture.broker, fence),
            (principal,),
        )
        thread, base_url = serve_in_thread(server)
        del thread
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        context = multiprocessing.get_context("spawn")
        results = context.Queue()
        processes = [
            context.Process(
                target=_worker_process,
                args=(
                    base_url,
                    principal.bearer_token,
                    f"process-worker-{index}",
                    route,
                    str(root / f"worker-{index}-cache"),
                    str(root / f"worker-{index}-spool"),
                    results,
                ),
            )
            for index in range(3)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=20)
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
                self.fail("distributed worker process did not terminate")
            self.assertEqual(process.exitcode, 0)

        returned: list[dict[str, object]] = []
        for _ in processes:
            try:
                returned.append(results.get(timeout=5))
            except queue.Empty:
                self.fail("distributed worker returned no result")
        self.assertFalse([item for item in returned if "error" in item], returned)
        self.assertEqual({item["status"] for item in returned}, {"completed"})
        self.assertEqual(
            {item["work_digest"] for item in returned},
            {work.work_digest for _, _, work in campaigns},
        )
        self.assertEqual(fixture.broker.counts.completed, 3)

        for spec, decision, work in campaigns:
            durable = fixture.broker.result(work.work_digest)
            self.assertIsNotNone(durable)
            assert durable is not None
            local_terminal = local_runner.accept_checked_attempt(
                spec.campaign_digest,
                adapter,
                durable.attempt,
            )
            imported = coordinator.import_completed_work(
                spec.campaign_digest,
                adapter,
                work.work_digest,
            )
            self.assertEqual(imported.terminal, local_terminal)
            self.assertEqual(imported.broker_state.status, "acknowledged")
            distributed_state = distributed_journal.resume(spec.campaign_digest)
            local_state = local_journal.resume(spec.campaign_digest)
            self.assertIsNone(distributed_state.open_decision)
            self.assertEqual(distributed_state.frontier_digest, local_state.frontier_digest)
            self.assertEqual(distributed_state.completed_steps, 1)
            self.assertEqual(decision.ordinal, imported.terminal.ordinal)
        self.assertEqual(fixture.broker.counts.acknowledged, 3)


if __name__ == "__main__":
    unittest.main()
