from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import (
    AdaptiveExpansionDisposition,
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveJournal,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
    AdaptiveNodeTerminal,
    AdaptiveNodeTerminalDisposition,
)
from proofgraph_research.adaptive_runtime import (
    AdaptiveExpansionPolicy,
    AdaptiveExplorationCoordinator,
    AdaptiveRuntimeError,
    adaptive_semantic_dedup_key,
)
from proofgraph_research.distributed_campaign_fleet import DistributedCampaignSlot
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
)
from proofgraph_research.models import ResearchCampaignLimits

from tests.test_research_experimental_sqlite_broker import DurableFixtureAdapter


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _DeterministicNodeFactory:
    def __init__(
        self,
        journal: ResearchJournal,
        store: FilesystemContentAddressedStore,
        root_question_digest: str,
    ) -> None:
        self.journal = journal
        self.store = store
        self.root_question_digest = root_question_digest
        self.adapter = DurableFixtureAdapter()

    def materialize(self, node, prerequisites):  # type: ignore[no-untyped-def]
        del prerequisites
        node_payload = canonical_json_bytes(node.to_dict())
        node_payload_digest = self.store.put(node_payload)
        initial = ResearchInitialGraph(
            root_question_digest=self.root_question_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(node_payload_digest,),
        ).with_digest()
        spec = ResearchCampaignSpec(
            root_question_digest=self.root_question_digest,
            initial_state_digest=initial.initial_state_digest,
            initial_frontier_digest=initial.initial_state_digest,
            adapter_id=self.adapter.adapter_id,
            limits=ResearchCampaignLimits(
                max_steps=1,
                max_failures=1,
                max_wall_time_ms=node.requested_budget.max_wall_time_ms,
                max_total_output_bytes=node.requested_budget.max_output_bytes,
            ),
        ).with_digest()
        self.journal.persist_initial_graph(initial)
        self.journal.append_campaign(spec)
        return DistributedCampaignSlot(
            spec=spec,
            initial_graph=initial,
            adapter=self.adapter,
        )


class AdaptiveRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.ledger = SQLiteLedger(root / "journal.sqlite3")
        self.addCleanup(self.ledger.close)
        self.store = FilesystemContentAddressedStore(root / "objects")
        self.research_journal = ResearchJournal(self.ledger, self.store)
        self.adaptive_journal = AdaptiveJournal(self.ledger)
        self.policy = AdaptiveExpansionPolicy()
        self.coordinator = AdaptiveExplorationCoordinator(
            self.adaptive_journal,
            self.research_journal,
            self.policy,
        )
        self.root_question_digest = digest("adaptive-root-question")
        self.factory = _DeterministicNodeFactory(
            self.research_journal,
            self.store,
            self.root_question_digest,
        )

    @staticmethod
    def budget() -> AdaptiveNodeBudget:
        return AdaptiveNodeBudget(
            max_wall_time_ms=10_000,
            max_tool_calls=100,
            max_search_events=20,
            max_output_bytes=100_000,
        )

    def exploration(
        self,
        *,
        max_nodes: int = 10,
        max_concurrent: int = 2,
    ) -> AdaptiveExplorationSpec:
        return AdaptiveExplorationSpec(
            root_question_digest=self.root_question_digest,
            coordinator_policy_digest=self.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=max_nodes,
                max_depth=5,
                max_children_per_node=8,
                max_concurrent_nodes=max_concurrent,
                max_total_requested_wall_time_ms=max_nodes * 10_000,
                max_total_requested_tool_calls=max_nodes * 100,
                max_total_requested_search_events=max_nodes * 20,
                max_total_requested_output_bytes=max_nodes * 100_000,
            ),
        ).with_digest()

    def node(
        self,
        spec: AdaptiveExplorationSpec,
        *,
        kind: AdaptiveNodeKind,
        label: str,
        parents: tuple[str, ...],
        dependencies: tuple[str, ...] = (),
        depth: int,
        root_digest: str | None,
        semantic_key: str | None = None,
        priority: int = 500,
    ) -> AdaptiveNodeSpec:
        prerequisites = tuple(sorted({*parents, *dependencies}))
        objective = f"Investigate adaptive direction {label}."
        expected = "Return a checked research packet with explicit next work."
        return AdaptiveNodeSpec(
            exploration_digest=spec.exploration_digest,
            root_node_digest=root_digest,
            parent_node_digests=tuple(sorted(parents)),
            dependency_node_digests=tuple(sorted(dependencies)),
            depth=depth,
            semantic_dedup_key=semantic_key
            or adaptive_semantic_dedup_key(
                kind=kind,
                objective=objective,
                expected_output=expected,
                prerequisite_node_digests=prerequisites,
                checker_capability="adaptive-fixture",
                checker_identity_digest=digest("adaptive-checker"),
                coordinator_policy_digest=self.policy.identity_digest,
            ),
            objective=objective,
            display_label=label,
            kind=kind,
            expected_output=expected,
            checker_capability="adaptive-fixture",
            checker_identity_digest=digest("adaptive-checker"),
            priority=priority,
            requested_budget=self.budget(),
        ).with_digest()

    def complete(
        self,
        spec: AdaptiveExplorationSpec,
        node: AdaptiveNodeSpec,
        *,
        label: str,
    ) -> AdaptiveNodeTerminal:
        state = self.adaptive_journal.resume(spec.exploration_digest)
        activation = next(
            item for item in state.activations if item.node_digest == node.node_digest
        )
        packet = digest(f"{label}-packet")
        terminal = AdaptiveNodeTerminal(
            exploration_digest=spec.exploration_digest,
            ordinal=len(state.node_terminals),
            previous_terminal_digest=(
                None
                if not state.node_terminals
                else state.node_terminals[-1].terminal_digest
            ),
            node_digest=node.node_digest,
            activation_digest=activation.activation_digest,
            campaign_digest=activation.node_campaign_digest,
            campaign_terminal_digest=digest(f"{label}-campaign-terminal"),
            final_step_terminal_digest=digest(f"{label}-step-terminal"),
            checked_packet_digest=packet,
            check_result_digests=(digest(f"{label}-check"),),
            output_digests=(packet,),
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
            actual_wall_time_ms=100,
            actual_tool_calls=3,
            actual_search_events=1,
            actual_output_bytes=200,
        ).with_digest()
        return self.adaptive_journal.append_node_terminal(terminal)

    def seeded_root(
        self,
        spec: AdaptiveExplorationSpec,
    ) -> tuple[AdaptiveNodeSpec, AdaptiveNodeTerminal]:
        root = self.node(
            spec,
            kind=AdaptiveNodeKind.ROOT,
            label="Root",
            parents=(),
            depth=0,
            root_digest=None,
            priority=1_000,
        )
        self.coordinator.initialize(spec, root)
        activated = self.coordinator.activate_ready(
            spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(len(activated), 1)
        return root, self.complete(spec, root, label="root")

    def test_policy_identity_and_exact_semantic_key_are_pinned(self) -> None:
        key = adaptive_semantic_dedup_key(
            kind=AdaptiveNodeKind.DEEPEN,
            objective="Study route A.",
            expected_output="A checked dossier.",
            prerequisite_node_digests=(digest("p"),),
            checker_capability="adaptive-fixture",
            checker_identity_digest=digest("checker"),
            coordinator_policy_digest=self.policy.identity_digest,
        )
        changed = adaptive_semantic_dedup_key(
            kind=AdaptiveNodeKind.DEEPEN,
            objective="Study  route A.",
            expected_output="A checked dossier.",
            prerequisite_node_digests=(digest("p"),),
            checker_capability="adaptive-fixture",
            checker_identity_digest=digest("checker"),
            coordinator_policy_digest=self.policy.identity_digest,
        )
        self.assertNotEqual(key, changed)
        other = replace(
            self.exploration(),
            exploration_digest="",
            coordinator_policy_digest=digest("another-policy"),
        ).with_digest()
        root = self.node(
            other,
            kind=AdaptiveNodeKind.ROOT,
            label="Root",
            parents=(),
            depth=0,
            root_digest=None,
        )
        with self.assertRaisesRegex(AdaptiveRuntimeError, "another policy"):
            self.coordinator.initialize(other, root)

    def test_parallel_siblings_duplicate_waiting_join_and_restart(self) -> None:
        spec = self.exploration()
        root, root_terminal = self.seeded_root(spec)
        child_a = self.node(
            spec,
            kind=AdaptiveNodeKind.ALTERNATIVE,
            label="Route A",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            priority=800,
        )
        child_b = self.node(
            spec,
            kind=AdaptiveNodeKind.COUNTEREXAMPLE,
            label="Route B",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            priority=700,
        )
        for node in (child_a, child_b):
            self.coordinator.append_successor(
                node,
                proposer_terminal_digest=root_terminal.terminal_digest,
                rationale=f"Checked root packet requests {node.display_label}.",
            )
            decisions = self.coordinator.resolve_pending(spec.exploration_digest)
            self.assertEqual(decisions[-1].disposition, AdaptiveExpansionDisposition.MATERIALIZED)

        siblings = self.coordinator.activate_ready(
            spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(
            {item.activation.node_digest for item in siblings},
            {child_a.node_digest, child_b.node_digest},
        )

        duplicate = self.node(
            spec,
            kind=AdaptiveNodeKind.ALTERNATIVE,
            label="Duplicate route A",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            semantic_key=child_a.semantic_dedup_key,
        )
        self.coordinator.append_successor(
            duplicate,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="The same exact route was proposed twice.",
        )
        duplicate_decision = self.coordinator.resolve_pending(
            spec.exploration_digest
        )[0]
        self.assertEqual(
            duplicate_decision.disposition,
            AdaptiveExpansionDisposition.DEDUPLICATED,
        )
        self.assertEqual(duplicate_decision.result_node_digest, child_a.node_digest)

        terminal_a = self.complete(spec, child_a, label="child-a")
        del terminal_a
        # B is still running, so a join over A+B remains unactivated.
        join = self.node(
            spec,
            kind=AdaptiveNodeKind.JOIN,
            label="Join A and B",
            parents=(root.node_digest,),
            dependencies=(child_a.node_digest, child_b.node_digest),
            depth=2,
            root_digest=root.node_digest,
            priority=900,
        )
        self.coordinator.append_successor(
            join,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="The checked root plan requires a synthesis after both routes.",
        )
        self.coordinator.resolve_pending(spec.exploration_digest)
        self.assertEqual(
            self.coordinator.activate_ready(spec.exploration_digest, self.factory),
            (),
        )

        self.complete(spec, child_b, label="child-b")
        joined = self.coordinator.activate_ready(
            spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(len(joined), 1)
        self.assertEqual(joined[0].activation.node_digest, join.node_digest)
        self.assertEqual(
            tuple(
                item.node_digest
                for item in joined[0].activation.prerequisite_terminals
            ),
            tuple(
                sorted(
                    (root.node_digest, child_a.node_digest, child_b.node_digest)
                )
            ),
        )

        restarted = AdaptiveExplorationCoordinator(
            AdaptiveJournal(self.ledger),
            ResearchJournal(self.ledger, self.store),
            self.policy,
        )
        reconstructed = restarted.runnable_slots(
            spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(len(reconstructed), 1)
        self.assertEqual(
            reconstructed[0].activation,
            joined[0].activation,
        )
        state = restarted.adaptive_journal.resume(spec.exploration_digest)
        self.assertEqual(len(state.materialized_nodes), 4)
        self.assertEqual(len(state.decisions), 4)

    def test_graph_budget_exhaustion_is_recorded_not_executed(self) -> None:
        spec = self.exploration(max_nodes=1, max_concurrent=1)
        root, root_terminal = self.seeded_root(spec)
        child = self.node(
            spec,
            kind=AdaptiveNodeKind.DEEPEN,
            label="Too many nodes",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
        )
        self.coordinator.append_successor(
            child,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="This route is valid but lies beyond the exploration cap.",
        )
        decision = self.coordinator.resolve_pending(spec.exploration_digest)[0]
        self.assertEqual(
            decision.disposition,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
        )
        self.assertIn("max_nodes", decision.reason_codes)
        self.assertEqual(
            self.coordinator.activate_ready(spec.exploration_digest, self.factory),
            (),
        )


if __name__ == "__main__":
    unittest.main()
