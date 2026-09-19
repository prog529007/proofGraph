from __future__ import annotations

from pathlib import Path
from dataclasses import replace
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research.adaptive import (
    AdaptiveExpansionDisposition,
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveJournal,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
)
from proofgraph_research.adaptive_archive import persist_adaptive_archive_index
from proofgraph_research.adaptive_codex import AdaptiveCodexToolchain
from proofgraph_research.adaptive_distributed import (
    ExperimentalAdaptiveDistributedFleet,
)
from proofgraph_research.adaptive_node_campaign import (
    AdaptiveCodexNodeCampaignFactory,
    AdaptivePacketOutcomeProjector,
)
from proofgraph_research.adaptive_observer import AdaptiveExplorationObserver
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
    AdaptiveExecutionBinding,
    AdaptiveIntentBudgetHint,
    AdaptivePacketStatus,
    AdaptiveProgressClaim,
    AdaptiveResearchPacket,
    AdaptiveSuccessorIntent,
    AdaptiveSuccessorIntentKind,
    adaptive_research_packet_checker_identity,
)
from proofgraph_research.adaptive_runtime import (
    AdaptiveExpansionPolicy,
    AdaptiveExplorationCoordinator,
    adaptive_semantic_dedup_key,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CodexCliResearchWorker, CodexOutputRoleSpec, CodexWorkerConfig,
    CodexWorkerResult, CodexWorkerTelemetry,
)
from proofgraph_research.distributed_control import (
    CONTROL_SCOPES,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    ExperimentalDistributedControlPlane,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.journal import ResearchJournal

from tests import test_research_experimental_sqlite_broker as broker_fixtures
from tests.test_research_adaptive_codex_worker import _FinalizingAdaptiveCodexBoundary


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _AdaptivePacketBoundary:
    """Deterministic full-boundary double; all orchestration remains real."""

    def __init__(self, adaptive_journal: AdaptiveJournal) -> None:
        self.adaptive_journal = adaptive_journal
        self.executed_nodes: list[str] = []

    @staticmethod
    def _hint() -> AdaptiveIntentBudgetHint:
        return AdaptiveIntentBudgetHint(
            max_wall_time_ms=30_000,
            max_tool_calls=16,
            max_search_events=8,
            max_output_bytes=1024 * 1024,
        )

    @classmethod
    def _intent(
        cls,
        local_id: str,
        kind: AdaptiveSuccessorIntentKind,
        objective: str,
        expected_output: str,
        rationale: str,
        priority: int,
        *,
        siblings: tuple[str, ...] = (),
    ) -> AdaptiveSuccessorIntent:
        return AdaptiveSuccessorIntent(
            local_id=local_id,
            kind=kind,
            objective=objective,
            expected_output=expected_output,
            rationale=rationale,
            priority_hint=priority,
            budget_hint=cls._hint(),
            local_sibling_dependency_ids=siblings,
        )

    @classmethod
    def _root_intents(cls) -> tuple[AdaptiveSuccessorIntent, ...]:
        route_a = (
            "Develop the structural proof route through a minimal obstruction.",
            "Return a checked structural-route dossier.",
            "The root reduction exposes an independent structural attack.",
        )
        return (
            cls._intent(
                "route_a",
                AdaptiveSuccessorIntentKind.ALTERNATIVE,
                *route_a,
                800,
            ),
            # Same semantic task, distinct display/local identity. The policy
            # must retain the proposal and deduplicate execution.
            cls._intent(
                "route_a_duplicate",
                AdaptiveSuccessorIntentKind.ALTERNATIVE,
                *route_a,
                800,
            ),
            cls._intent(
                "route_b",
                AdaptiveSuccessorIntentKind.COUNTEREXAMPLE,
                "Search computationally for the smallest obstruction or certify the tested range.",
                "Return a checked counterexample-search dossier.",
                "The finite reduction makes independent falsification informative.",
                750,
            ),
            cls._intent(
                "critic_lane",
                AdaptiveSuccessorIntentKind.CRITIC,
                "Critique every inference in the root reduction and isolate the weakest lemma.",
                "Return a checked adversarial critique.",
                "A dedicated critic should challenge the candidate reduction before repair.",
                900,
            ),
            cls._intent(
                "repair_lane",
                AdaptiveSuccessorIntentKind.REPAIR,
                "Repair the weakest lemma identified by the critic.",
                "Return a checked repaired argument or a precise blocker.",
                "The repair must consume the critic rather than silently repeating the root.",
                850,
                siblings=("critic_lane",),
            ),
            cls._intent(
                "continuation_lane",
                AdaptiveSuccessorIntentKind.CONTINUATION,
                "Continue the root calculations and preserve reusable research state.",
                "Return a checked continuation dossier and workspace state.",
                "A separate continuation keeps long calculations graph-native.",
                700,
            ),
            cls._intent(
                "join_lane",
                AdaptiveSuccessorIntentKind.JOIN,
                "Synthesize the structural, falsification, and repaired critical routes.",
                "Return a checked synthesis with explicit remaining obligations.",
                "The synthesis is meaningful only after all prerequisite lanes finish.",
                950,
                siblings=("repair_lane", "route_a", "route_b"),
            ),
        )

    def run(self, envelope, resolved_inputs):  # type: ignore[no-untyped-def]
        bindings = []
        for payload in resolved_inputs.values():
            try:
                bindings.append(AdaptiveExecutionBinding.from_bytes(payload))
            except Exception:
                pass
        if len(bindings) != 1:
            raise AssertionError("adaptive fake boundary requires one execution binding")
        binding = bindings[0]
        node = self.adaptive_journal.load_node(binding.node_digest)
        self.executed_nodes.append(node.node_digest)
        claim = AdaptiveProgressClaim(
            claim_id="node_progress",
            statement=f"Completed a concrete {node.kind.value} analysis for this node.",
            basis="The exact target and every supplied prerequisite were inspected.",
            related_input_digests=(envelope.target_digest,),
        )
        packet = AdaptiveResearchPacket(
            exploration_digest=binding.exploration_digest,
            node_digest=binding.node_digest,
            child_campaign_digest=binding.child_campaign_digest,
            node_envelope_digest=envelope.payload_digest,
            target_input_digest=envelope.target_digest,
            context_input_digests=envelope.context_digests,
            status=AdaptivePacketStatus.PROGRESS,
            summary=f"Finished the {node.display_label} research turn.",
            progress_claims=(claim,),
            blockers=(),
            citations=(),
            workspace_checkpoint_output_digest=None,
            successor_intents=(
                self._root_intents()
                if node.kind is AdaptiveNodeKind.ROOT
                else ()
            ),
        )
        payload = packet.to_bytes()
        return CodexWorkerResult(
            outputs=((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, payload),),
            retained_artifacts=(),
            telemetry=CodexWorkerTelemetry(
                status="succeeded",
                diagnostic="",
                exit_code=0,
                wall_time_ms=100,
                timed_out=False,
                limit_exceeded=None,
                stdout_bytes=80,
                stderr_bytes=0,
                event_count=4,
                tool_calls=2,
                network_requests=1,
                output_files=1,
                output_bytes=len(payload),
            ),
            invocation_argv=("fake-full-codex",),
        )


class AdaptiveEndToEndPOCTests(unittest.TestCase):
    OPERATOR_TOKEN = "A" * 64

    def setUp(self) -> None:
        fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        fixture.setUp()
        self.fixture = fixture
        self.addCleanup(fixture.tearDown)
        self.ledger = SQLiteLedger(fixture.root / "adaptive-e2e.sqlite3")
        self.addCleanup(self.ledger.close)
        self.research_journal = ResearchJournal(self.ledger, fixture.store)
        self.adaptive_journal = AdaptiveJournal(self.ledger)
        self.worker_identity = digest("adaptive-e2e-worker-v1")
        checker_implementation = digest("adaptive-e2e-checker-v1")
        self.checker_identity = adaptive_research_packet_checker_identity(
            implementation_identity_digest=checker_implementation,
            expected_worker_identity_digest=self.worker_identity,
        )
        self.node_budget = AdaptiveNodeBudget(
            max_wall_time_ms=120_000,
            max_tool_calls=32,
            max_search_events=16,
            max_output_bytes=2 * 1024 * 1024,
        )
        self.projector = AdaptivePacketOutcomeProjector(
            adaptive_journal=self.adaptive_journal,
            research_journal=self.research_journal,
            checker_identity_digest=self.checker_identity,
            successor_budget=self.node_budget,
        )
        self.policy = AdaptiveExpansionPolicy(
            require_checker_identity=True,
            outcome_projection_identity_digest=self.projector.identity_digest,
        )
        self.coordinator = AdaptiveExplorationCoordinator(
            self.adaptive_journal,
            self.research_journal,
            self.policy,
        )
        toolchain = AdaptiveCodexToolchain.capture(
            python_executable=Path("/usr/bin/python3").resolve(strict=True),
            shell_executable=Path("/usr/bin/bash").resolve(strict=True),
            lean_executable=Path("/usr/bin/lean").resolve(strict=True),
            cadical_executable=Path("/usr/bin/cadical").resolve(strict=True),
            read_only_runtime_roots=(Path("/usr/bin"),),
        )
        self.factory = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=self.adaptive_journal,
            research_journal=self.research_journal,
            toolchain=toolchain,
            worker_identity_digest=self.worker_identity,
            checker_implementation_identity_digest=checker_implementation,
            sandbox_policy_digest=digest("adaptive-e2e-sandbox-v1"),
            execution_implementation_identity_digest=digest(
                "adaptive-node-execution-source-v1"
            ),
        )
        self.boundary = _AdaptivePacketBoundary(self.adaptive_journal)
        self.executor = CodexCliResearchExecutor(
            self.boundary,
            worker_identity_digest=self.worker_identity,
            store=fixture.store,
            checkers={self.checker_identity: self.factory.checker},
            peak_memory_resolver=lambda _result: 1024 * 1024,
        )
        self.fence = CoordinatorFence.acquire(fixture.root / "adaptive-e2e-fence")
        self.addCleanup(self.fence.close)
        self.distributed_coordinator = FencedDistributedResearchCoordinator(
            ExperimentalDistributedResearchCoordinator(
                ResearchCampaignRunner(
                    self.research_journal,
                    broker_fixtures.UnusedAttemptExecutor(),
                ),
                fixture.broker,
            ),
            self.fence,
        )
        credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="adaptive-e2e-operator",
                scopes=tuple(sorted(CONTROL_SCOPES)),
            ),
            self.OPERATOR_TOKEN,
        )
        self.control = ExperimentalDistributedControlPlane(
            coordinator_id="adaptive-e2e-coordinator",
            fence=self.fence,
            operator_credentials=(credential,),
            campaign_digests=(),
            database_path=fixture.database,
        )
        self.addCleanup(self.control.close)
        self.fleet = ExperimentalAdaptiveDistributedFleet(
            self.coordinator,
            self.factory,
            self.distributed_coordinator,
            self.control,
            self.projector,
        )

        question = (
            b"Open finite graph problem: determine whether every object in the "
            b"specified bounded family has the target decomposition.\n"
        )
        question_digest = fixture.store.put(question)
        self.spec = AdaptiveExplorationSpec(
            root_question_digest=question_digest,
            coordinator_policy_digest=self.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=12,
                max_depth=8,
                max_children_per_node=10,
                max_concurrent_nodes=3,
                max_total_requested_wall_time_ms=12 * 120_000,
                max_total_requested_tool_calls=12 * 32,
                max_total_requested_search_events=12 * 16,
                max_total_requested_output_bytes=12 * 2 * 1024 * 1024,
            ),
        ).with_digest()
        objective = "Analyze the exact problem, derive a finite reduction, and branch adaptively."
        expected = "Return one checked root packet with independent successor lanes."
        self.root_node = AdaptiveNodeSpec(
            exploration_digest=self.spec.exploration_digest,
            root_node_digest=None,
            parent_node_digests=(),
            dependency_node_digests=(),
            depth=0,
            semantic_dedup_key=adaptive_semantic_dedup_key(
                kind=AdaptiveNodeKind.ROOT,
                objective=objective,
                expected_output=expected,
                prerequisite_node_digests=(),
                checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
                checker_identity_digest=self.checker_identity,
                coordinator_policy_digest=self.policy.identity_digest,
            ),
            objective=objective,
            display_label="Adaptive root",
            kind=AdaptiveNodeKind.ROOT,
            expected_output=expected,
            checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
            checker_identity_digest=self.checker_identity,
            priority=1_000,
            requested_budget=self.node_budget,
        ).with_digest()
        self.coordinator.initialize(self.spec, self.root_node)

    def _complete_all_published(self) -> tuple[str, ...]:
        completed: list[str] = []
        while True:
            lease = self.fixture.broker.claim(
                f"adaptive-e2e-worker-{len(completed)}",
                self.worker_identity,
                self.checker_identity,
            )
            if lease is None:
                break
            action = lease.action
            inputs = {
                item: self.fixture.store.get(item)
                for item in (
                    action.envelope.target_digest,
                    *action.envelope.context_digests,
                )
            }
            attempt = self.executor.execute(action, inputs)
            self.fixture.broker.complete(lease, attempt)
            completed.append(lease.work.work_digest)
        return tuple(completed)

    def test_multigeneration_dynamic_discovery_acceptance_topology(self) -> None:
        root_open = self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(root_open.activated_before_tick), 1)
        self.assertEqual(len(root_open.fleet_tick.published), 1)  # type: ignore[union-attr]
        self.assertEqual(len(self._complete_all_published()), 1)

        root_closed = self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(root_closed.recorded_terminals), 1)
        self.assertEqual(len(root_closed.ensured_successor_proposals), 7)
        self.assertEqual(len(root_closed.resolved_after_tick), 7)
        dispositions = tuple(
            item.disposition for item in root_closed.resolved_after_tick
        )
        self.assertEqual(
            dispositions.count(AdaptiveExpansionDisposition.DEDUPLICATED),
            1,
        )
        self.assertEqual(len(root_closed.activated_after_tick), 3)

        first_parallel = self.fleet.tick(self.spec.exploration_digest)
        assert first_parallel.fleet_tick is not None
        self.assertEqual(len(first_parallel.fleet_tick.published), 3)
        first_kinds = {
            self.adaptive_journal.load_node(item.activation.node_digest).kind
            for item in self.coordinator.runnable_slots(
                self.spec.exploration_digest,
                self.factory,
            )
        }
        self.assertEqual(
            first_kinds,
            {
                AdaptiveNodeKind.ALTERNATIVE,
                AdaptiveNodeKind.COUNTEREXAMPLE,
                AdaptiveNodeKind.VERIFY,
            },
        )
        self.assertEqual(len(self._complete_all_published()), 3)

        first_closed = self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(first_closed.recorded_terminals), 3)
        activated_kinds = {
            self.adaptive_journal.load_node(item.node_digest).kind
            for item in first_closed.activated_after_tick
        }
        self.assertEqual(
            activated_kinds,
            {AdaptiveNodeKind.REPAIR, AdaptiveNodeKind.CONTINUE_RESEARCH},
        )

        second_parallel = self.fleet.tick(self.spec.exploration_digest)
        assert second_parallel.fleet_tick is not None
        self.assertEqual(len(second_parallel.fleet_tick.published), 2)
        self.assertEqual(len(self._complete_all_published()), 2)
        second_closed = self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(second_closed.recorded_terminals), 2)
        self.assertEqual(len(second_closed.activated_after_tick), 1)
        join_node = self.adaptive_journal.load_node(
            second_closed.activated_after_tick[0].node_digest
        )
        self.assertEqual(join_node.kind, AdaptiveNodeKind.JOIN)
        self.assertEqual(len(join_node.dependency_node_digests), 3)

        join_open = self.fleet.tick(self.spec.exploration_digest)
        assert join_open.fleet_tick is not None
        self.assertEqual(len(join_open.fleet_tick.published), 1)
        self.assertEqual(len(self._complete_all_published()), 1)
        join_closed = self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(join_closed.recorded_terminals), 1)

        state = self.adaptive_journal.resume(self.spec.exploration_digest)
        self.assertEqual(len(state.proposals), 7)
        self.assertEqual(len(state.decisions), 7)
        self.assertEqual(len(state.materialized_nodes), 7)
        self.assertEqual(len(state.activations), 7)
        self.assertEqual(len(state.node_terminals), 7)
        self.assertEqual(state.active_node_digests, ())
        self.assertEqual(len(self.boundary.executed_nodes), 7)
        self.assertEqual(len(set(self.boundary.executed_nodes)), 7)
        self.assertEqual(self.control.snapshot().campaign_count, 7)

        observed = AdaptiveExplorationObserver(
            self.adaptive_journal,
            exploration_digest=self.spec.exploration_digest,
        ).snapshot()
        self.assertEqual(observed.counts.materialized_nodes, 7)
        self.assertEqual(observed.counts.deduplicated_decisions, 1)
        self.assertEqual(observed.counts.running, 0)
        self.assertTrue(any(item.relation == "joins" for item in observed.edges))
        self.assertTrue(
            any(item.relation == "duplicate_of" for item in observed.edges)
        )
        self.assertFalse(observed.polling_complete)
        self.assertFalse(observed.closure_created)

        archived = persist_adaptive_archive_index(
            self.adaptive_journal,
            self.research_journal,
            self.spec.exploration_digest,
        )
        self.assertEqual(archived.child_campaign_count, 7)
        self.assertEqual(archived.terminal_child_campaign_count, 7)

    def test_interrupted_root_finalizes_and_executes_checkpoint_continuation(self):
        scratch = self.fixture.root / "finalization-scratch"
        scratch.mkdir()
        worker = CodexCliResearchWorker(CodexWorkerConfig(
            codex_executable=Path("/usr/bin/true").resolve(), model="synthetic-full-model",
            scratch_root=scratch, internet_access=True, max_wall_time_ms=120_000,
            output_role_specs=(CodexOutputRoleSpec(role="research_report", min_count=1, max_count=8),),
        ), environment={})
        observed_continuation = []

        def outputs(workspace, envelope):
            inputs = {key: self.fixture.store.get(key) for key in
                      (envelope.target_digest, *envelope.context_digests)}
            packet_result = self.boundary.run(envelope, inputs)
            packet = AdaptiveResearchPacket.from_bytes(packet_result.outputs[0][1])
            node = self.adaptive_journal.load_node(packet.node_digest)
            if node.kind is AdaptiveNodeKind.ROOT:
                packet = replace(packet, successor_intents=tuple(
                    item for item in packet.successor_intents
                    if item.kind is AdaptiveSuccessorIntentKind.CONTINUATION
                ))
            else:
                self.assertEqual(node.kind, AdaptiveNodeKind.CONTINUE_RESEARCH)
                observed_continuation.append((workspace / "work" / "progress.md").read_text())
            return ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, packet.to_bytes()),)

        boundary = _FinalizingAdaptiveCodexBoundary(worker, output_provider=outputs)
        self.executor = CodexCliResearchExecutor(
            boundary, worker_identity_digest=self.worker_identity,
            store=self.fixture.store, checkers={self.checker_identity: self.factory.checker},
            peak_memory_resolver=lambda _result: 1024 * 1024,
        )
        self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(self._complete_all_published()), 1)
        closed = self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(closed.recorded_terminals), 1)
        self.assertEqual(len(closed.ensured_successor_proposals), 1)
        self.assertEqual(len(closed.activated_after_tick), 1)
        self.assertEqual(len(boundary.observed_timeouts), 2)
        self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(len(self._complete_all_published()), 1)
        self.fleet.tick(self.spec.exploration_digest)
        self.assertEqual(observed_continuation, ["Partial reduction; one case remains."])
        state = self.adaptive_journal.resume(self.spec.exploration_digest)
        self.assertEqual(len(state.node_terminals), 2)
        self.assertTrue(all(item.checked_packet_digest is not None for item in state.node_terminals))
        self.assertEqual(state.active_node_digests, ())
        self.assertEqual(tuple(scratch.iterdir()), ())


if __name__ == "__main__":
    unittest.main()
