from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_contract import ResearchWorkOrder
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
from proofgraph_research.journal import ResearchJournal, ResearchStepDecision
from proofgraph_spider_exact_batch.components import (
    LEAN_PREPARATION_ACTION_KIND,
    PROMOTION_ACTION_KIND,
)
from proofgraph_spider_exact_batch.codex import (
    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
)
from proofgraph_spider_research.end_to_end_lean import LEAN_CHECK_ACTION_KIND
from proofgraph_spider_research.end_to_end_wire import LeanGoal

from tests import test_spider_exact_batch_adapter as exact_fixtures


class ExactSpiderBatchDistributedTransportTests(unittest.TestCase):
    def test_remote_lean_preparation_materializes_source_for_next_lean_action(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-exact-distributed-"
        ) as temporary:
            root = Path(temporary)
            fixture = exact_fixtures.ExactSpiderBatchAdapterTests(
                methodName="runTest"
            )
            with (
                mock.patch(
                    "proofgraph_spider_exact_batch.lean."
                    "resolved_lean_toolchain_digest",
                    return_value=exact_fixtures.TOOLCHAIN_DIGEST,
                ),
                mock.patch(
                    "proofgraph_spider_research.end_to_end_lean."
                    "resolved_lean_toolchain_digest",
                    return_value=exact_fixtures.TOOLCHAIN_DIGEST,
                ),
            ):
                store, seed, adapter, certificates = fixture._prepare(temporary)
                local_executor = exact_fixtures._SyntheticAttemptExecutor(
                    store,
                    adapter,
                    certificates,
                )

                with SQLiteLedger(root / "research.sqlite3") as ledger:
                    journal = ResearchJournal(ledger, store)
                    runner = ResearchCampaignRunner(journal, local_executor)

                    # Reach the domain-realistic Lean-preparation handoff using
                    # the ordinary coordinator path.  Only that open action is
                    # sent through the distributed runtime below.
                    for expected_kind in (
                        EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
                        PROMOTION_ACTION_KIND,
                    ):
                        opened = runner.advance_to_open_decision(
                            seed.spec,
                            seed.initial_graph,
                            adapter,
                        )
                        self.assertIs(type(opened), ResearchStepDecision)
                        assert type(opened) is ResearchStepDecision
                        action = journal.load_proposed_action(
                            opened.selected_action_digest
                        )
                        self.assertEqual(action.binding.action_kind, expected_kind)
                        attempt = local_executor.execute(
                            action,
                            {
                                digest_value: store.get(digest_value)
                                for digest_value in opened.input_blob_digests
                            },
                        )
                        runner.accept_checked_attempt(
                            seed.spec.campaign_digest,
                            adapter,
                            attempt,
                        )

                    with ExperimentalSQLiteResearchBroker(
                        root / "broker.sqlite3",
                        store,
                    ) as broker, CoordinatorFence.acquire(
                        root / "distributed-runtime"
                    ) as fence:
                        raw_coordinator = ExperimentalDistributedResearchCoordinator(
                            ResearchCampaignRunner(journal, local_executor),
                            broker,
                        )
                        coordinator = FencedDistributedResearchCoordinator(
                            raw_coordinator,
                            fence,
                        )
                        work = coordinator.advance_and_reconcile(
                            seed.spec,
                            seed.initial_graph,
                            adapter,
                        )
                        self.assertIs(type(work), ResearchWorkOrder)
                        assert type(work) is ResearchWorkOrder
                        open_action = journal.load_proposed_action(
                            work.action_digest
                        )
                        self.assertEqual(
                            open_action.binding.action_kind,
                            LEAN_PREPARATION_ACTION_KIND,
                        )
                        self.assertEqual(work.action_digest, open_action.binding.action_digest)

                        route = (
                            work.worker_identity_digest,
                            work.checker_identity_digest,
                        )
                        principal = DistributedWorkerPrincipal(
                            "exact-spider-worker-principal",
                            "S" * 64,
                            sha256_digest(b"exact-spider-worker-bootstrap"),
                            (route,),
                        )
                        server = create_distributed_server(
                            "127.0.0.1",
                            0,
                            FencedBrokerService(broker, fence),
                            (principal,),
                        )
                        server_thread, base_url = serve_in_thread(server)
                        try:
                            worker_store = FilesystemContentAddressedStore(
                                root / "worker-cache"
                            )
                            worker_executor = (
                                exact_fixtures._SyntheticAttemptExecutor(
                                    worker_store,
                                    adapter,
                                    certificates,
                                )
                            )
                            for digest_value in work.input_blob_digests:
                                self.assertFalse(worker_store.contains(digest_value))

                            agent = DistributedWorkerAgent(
                                DistributedHTTPClient(
                                    base_url,
                                    principal.bearer_token,
                                ),
                                consumer_id="exact-spider-lean-preparation",
                                capabilities=(route,),
                                attempt_executor=worker_executor,
                                cache=worker_store,
                                spool_directory=root / "worker-spool",
                                heartbeat_interval_seconds=0.01,
                                retry_delay_seconds=0,
                            )
                            worker_run = agent.run_once()
                            self.assertEqual(worker_run.status, "completed")
                            self.assertEqual(worker_run.work_digest, work.work_digest)
                            self.assertEqual(
                                worker_executor.action_kinds,
                                [LEAN_PREPARATION_ACTION_KIND],
                            )
                            self.assertEqual(agent.run_once().status, "idle")
                        finally:
                            server.shutdown()
                            server.server_close()
                            server_thread.join(timeout=5)

                        for digest_value in work.input_blob_digests:
                            self.assertEqual(
                                worker_store.get(digest_value),
                                store.get(digest_value),
                            )
                        self.assertEqual(
                            len(
                                tuple(
                                    (
                                        root
                                        / "worker-spool"
                                        / "acknowledged"
                                        / "durably_completed"
                                    ).glob("*.completion-outbox.json")
                                )
                            ),
                            1,
                        )

                        durable = broker.result(work.work_digest)
                        self.assertIsNotNone(durable)
                        assert durable is not None
                        self.assertIsNotNone(durable.attempt.submission)
                        assert durable.attempt.submission is not None
                        outputs = durable.attempt.submission.outputs
                        output_digests = tuple(
                            output.payload_digest for output in outputs
                        )
                        self.assertTrue(output_digests)
                        for output in outputs:
                            # The worker owns its independent ordinary cache;
                            # transport admits returned bytes only to the
                            # coordinator quarantine before journal acceptance.
                            self.assertEqual(
                                worker_store.get(output.payload_digest),
                                output.payload,
                            )
                            self.assertFalse(store.contains(output.payload_digest))
                            self.assertEqual(
                                store.get_quarantined(output.payload_digest),
                                output.payload,
                            )

                        imported = coordinator.import_completed_work(
                            seed.spec.campaign_digest,
                            adapter,
                            work.work_digest,
                        )
                        terminal = imported.terminal
                        self.assertEqual(imported.broker_state.status, "acknowledged")
                        self.assertEqual(
                            terminal.promoted_blob_digests,
                            tuple(sorted(output_digests)),
                        )
                        self.assertEqual(
                            terminal.quarantined_blob_digests,
                            tuple(sorted(output_digests)),
                        )
                        self.assertTrue(
                            set(output_digests).issubset(
                                terminal.ordinary_blob_digests
                            )
                        )
                        for output in outputs:
                            self.assertEqual(
                                store.get(output.payload_digest),
                                output.payload,
                            )

                        # The coordinator now derives the next Lean action from
                        # the exact source archive returned over HTTP, with no
                        # shared worker filesystem or coordinator preloading.
                        with fence.guard():
                            next_decision = runner.advance_to_open_decision(
                                seed.spec,
                                seed.initial_graph,
                                adapter,
                            )
                        self.assertIs(type(next_decision), ResearchStepDecision)
                        assert type(next_decision) is ResearchStepDecision
                        next_action = journal.load_proposed_action(
                            next_decision.selected_action_digest
                        )
                        self.assertEqual(
                            next_action.binding.action_kind,
                            LEAN_CHECK_ACTION_KIND,
                        )
                        goal = LeanGoal.from_bytes(
                            store.get(next_action.envelope.target_digest)
                        )
                        self.assertIn(
                            goal.source_payload_digest,
                            next_action.envelope.context_digests,
                        )
                        self.assertEqual(
                            store.get(goal.source_payload_digest),
                            outputs[0].payload,
                        )


if __name__ == "__main__":
    unittest.main()
