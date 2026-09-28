"""Real HTTP/broker claims obey the shared pool's deadline phase selection."""

from __future__ import annotations

from types import SimpleNamespace
import unittest

from proofgraph_research.deadline_campaign import DeadlineCampaign
from proofgraph_research.deadline_synthesis import DeadlineSynthesisPlan
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_http import (
    DistributedHTTPClient, DistributedHTTPError, DistributedWorkerPrincipal,
    FencedBrokerService, create_distributed_server, serve_in_thread,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.distributed_wire import CompletionBundle
from proofgraph_research.journal import ResearchStepDecision
from tests import test_research_experimental_sqlite_broker as fixtures


class DeadlineClaimTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ExperimentalSQLiteBrokerTests(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.fixture._publish()
        self.fence = CoordinatorFence.acquire(self.fixture.root / "runtime")
        self.addCleanup(self.fence.close)
        self.actions = {"research": self.fixture.action}
        self.work = {"research": self.fixture.work}
        for role in ("accumulator", "synthesis"):
            action = self.fixture._action(frontier_digest=fixtures.digest(role + "-frontier"))
            inputs = self.fixture.work.input_blob_digests
            decision = ResearchStepDecision(
                campaign_digest=fixtures.digest(role + "-campaign"), ordinal=0,
                frontier_digest=action.envelope.frontier_digest,
                coordinator_derivation_identity_digest=fixtures.digest("phase-adapter"),
                candidate_action_digests=(action.binding.action_digest,),
                selected_action_digest=action.binding.action_digest,
                selected_envelope_digest=action.envelope.payload_digest,
                input_blob_digests=inputs, new_input_blob_digests=inputs,
            ).with_digest()
            work = ResearchWorkOrder.bind(decision, action)
            self.fixture.broker.publish(work, action)
            self.actions[role], self.work[role] = action, work

        self.now = 1_000
        self.admitted = True
        # Retain the real phase selector while making its journal inventory
        # deterministic; execution, authenticated HTTP and broker mutations are real.
        self.phases = object.__new__(DeadlineCampaign)
        self.phases.plan = DeadlineSynthesisPlan.create(1_000, 3_601_000, reserve_ms=1_800_000)
        self.phases.clock_ms = lambda: self.now
        self.phases.state = {
            "phase": "research",
            "accumulators": [{"exploration_digest": "accumulator"}],
            "synthesis": [{"exploration_digest": "synthesis"}],
        }
        self.phases.journal = SimpleNamespace(resume=lambda role: SimpleNamespace(
            activations=[SimpleNamespace(node_campaign_digest=self.work[role].campaign_digest)]))
        self.principal = DistributedWorkerPrincipal(
            principal_id="deadline-worker", bearer_token="D" * 64,
            bootstrap_manifest_digest=fixtures.digest("deadline-bootstrap"),
            capabilities=((self.fixture.action.binding.worker_identity_digest,
                           self.fixture.action.binding.checker_identity_digest),),
        )
        service = FencedBrokerService(
            self.fixture.broker, self.fence,
            claim_admission_open=lambda: self.admitted,
            claim_campaign_priorities=self.phases.claim_priorities,
        )
        server = create_distributed_server("127.0.0.1", 0, service, (self.principal,))
        thread, url = serve_in_thread(server)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.client = DistributedHTTPClient(url, self.principal.bearer_token)

    def claim(self):
        return self.client.claim("same-pool-worker", self.fixture.action.binding.worker_identity_digest,
                                 self.fixture.action.binding.checker_identity_digest)

    def test_cutoff_blocks_ordinary_claim_before_coordinator_changes_phase(self):
        self.now = self.phases.plan.research_cutoff_unix_ms
        self.assertEqual(self.phases.state["phase"], "research")
        self.assertIsNone(self.claim())
        self.assertEqual(self.fixture.broker.counts.pending, 3)
        self.assertEqual(self.fixture.broker.counts.leased, 0)

    def test_shared_pool_claims_only_current_accumulator_then_final_synthesis(self):
        self.phases.state["phase"] = "accumulation"
        self.now = self.phases.plan.handoff_cutoff_unix_ms
        grant = self.claim()
        self.assertEqual(grant.work_bundle.work_order.work_digest, self.work["accumulator"].work_digest)
        self.assertIsNone(self.claim())  # Ordinary and final work remain pending.
        self.now = self.phases.plan.accumulation_cutoff_unix_ms
        self.assertIsNone(self.claim())  # Phase transition has not yet been saved.
        self.phases.state["phase"] = "synthesis"
        final = self.claim()
        self.assertEqual(final.work_bundle.work_order.work_digest, self.work["synthesis"].work_digest)
        self.assertEqual(self.fixture.broker.state(self.work["research"].work_digest).status, "pending")

    def test_closed_claims_do_not_prevent_existing_lease_completion(self):
        # Obtain one active lease, then close every phase's new-work admission.
        self.phases.state["phase"] = "accumulation"
        self.now = self.phases.plan.handoff_cutoff_unix_ms
        grant = self.claim()
        self.phases.state["phase"] = "handoff"
        self.assertIsNone(self.claim())
        grant = self.client.heartbeat(grant)
        for item in grant.work_bundle.input_manifest:
            self.assertEqual(self.client.input_blob(grant, item.payload_digest), self.fixture.store.get(item.payload_digest))
        attempt = self.fixture._attempt(grant.work_bundle.action)
        bundle = CompletionBundle.bind(grant.work_bundle, attempt)
        completion = self.client.complete(grant, bundle)
        self.assertEqual(completion, bundle.completion.completion_digest)
        self.assertEqual(self.fixture.broker.counts.completed, 1)

    def test_global_pause_or_shutdown_wins_over_summary_allowlist(self):
        self.phases.state["phase"] = "synthesis"
        self.now = self.phases.plan.accumulation_cutoff_unix_ms
        self.admitted = False
        with self.assertRaises(DistributedHTTPError) as rejected:
            self.claim()
        self.assertEqual(rejected.exception.reason_code, "claim_admission_closed")
        self.assertEqual(self.fixture.broker.counts.pending, 3)

    def test_final_cutoff_and_completed_resume_never_reopen_ordinary_work(self):
        self.phases.state["phase"] = "synthesis"
        self.now = self.phases.plan.synthesis_cutoff_unix_ms
        self.assertIsNone(self.claim())
        self.phases.state["phase"] = "complete"
        self.now = 1_000  # Even a backward wall clock cannot reopen a saved phase.
        self.assertIsNone(self.claim())
        self.assertEqual(self.fixture.broker.counts.leased, 0)


if __name__ == "__main__":
    unittest.main()
