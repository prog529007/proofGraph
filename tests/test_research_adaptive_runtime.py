from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import (
    AdaptiveExpansionDecision,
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
    ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE,
    ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE,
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
        max_nodes: int | None = 10,
        max_concurrent: int = 2,
        handoff_reserve: int | None = None,
    ) -> AdaptiveExplorationSpec:
        return AdaptiveExplorationSpec(
            root_question_digest=self.root_question_digest,
            coordinator_policy_digest=self.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=max_nodes,
                max_depth=5,
                max_children_per_node=8,
                max_concurrent_nodes=max_concurrent,
                max_total_requested_wall_time_ms=(
                    None if max_nodes is None else max_nodes * 10_000
                ),
                max_total_requested_tool_calls=(
                    None if max_nodes is None else max_nodes * 100
                ),
                max_total_requested_search_events=(
                    None if max_nodes is None else max_nodes * 20
                ),
                max_total_requested_output_bytes=(
                    None if max_nodes is None else max_nodes * 100_000
                ),
                handoff_reserve_nodes=handoff_reserve,
            ),
        ).with_digest()

    def use_handoff_reserve_policy(self) -> None:
        self.policy = AdaptiveExpansionPolicy(
            allocation_profile=(
                ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE
            )
        )
        self.coordinator = AdaptiveExplorationCoordinator(
            self.adaptive_journal,
            self.research_journal,
            self.policy,
        )

    def use_causal_lane_policy(self) -> None:
        self.policy = AdaptiveExpansionPolicy(
            scheduling_profile=ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE,
        )
        self.coordinator = AdaptiveExplorationCoordinator(
            self.adaptive_journal,
            self.research_journal,
            self.policy,
        )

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
        with self.assertRaises(AdaptiveRuntimeError):
            replace(self.policy, allow_same_profile_retry=True)
        with self.assertRaises(AdaptiveRuntimeError):
            replace(self.policy, allow_operational_retry=True)
        self.assertEqual(
            self.policy.identity_digest,
            "sha256:0ac262d1d329f342a00a88d4652bb061d6597145380acbcc1181a13b0981e678",
        )
        self.assertEqual(
            ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE,
            "proofgraph.research.adaptive.allocation.causal-handoff-reserve/1",
        )
        reserved_policy = AdaptiveExpansionPolicy(
            allocation_profile=(
                ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE
            )
        )
        self.assertEqual(
            reserved_policy.identity_digest,
            "sha256:927c2cb097e4d82c3cded2e7ae5dcc3f81ad11c78f83cfc8ce86d001965541c1",
        )
        self.assertNotEqual(
            reserved_policy.identity_digest,
            self.policy.identity_digest,
        )
        legacy_node = self.node(
            self.exploration(),
            kind=AdaptiveNodeKind.ROOT,
            label="Legacy priority compatibility",
            parents=(),
            depth=0,
            root_digest=None,
            priority=1_000,
        )
        self.assertEqual(self.policy.effective_campaign_priority(legacy_node), 0)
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

    def test_deadline_governed_causal_lane_is_unbounded_and_restart_stable(
        self,
    ) -> None:
        self.use_causal_lane_policy()
        spec = self.exploration(max_nodes=None, max_concurrent=1)
        root, root_terminal = self.seeded_root(spec)
        breadth = self.node(
            spec,
            kind=AdaptiveNodeKind.ALTERNATIVE,
            label="High priority breadth",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            priority=1_000,
        )
        continuation = self.node(
            spec,
            kind=AdaptiveNodeKind.CONTINUE_RESEARCH,
            label="Checked root continuation",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            priority=1,
        )
        for node in (breadth, continuation):
            self.coordinator.append_successor(
                node,
                proposer_terminal_digest=root_terminal.terminal_digest,
                rationale=f"The root packet requests {node.display_label}.",
            )
            resolved = self.coordinator.resolve_pending(
                spec.exploration_digest
            )[0]
            self.assertEqual(
                resolved.disposition,
                AdaptiveExpansionDisposition.MATERIALIZED,
            )

        first = self.coordinator.activate_ready(
            spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(first[0].activation.node_digest, continuation.node_digest)
        continuation_terminal = self.complete(
            spec,
            continuation,
            label="root-continuation",
        )
        causal = self.node(
            spec,
            kind=AdaptiveNodeKind.REPAIR,
            label="Low priority causal repair",
            parents=(continuation.node_digest,),
            depth=2,
            root_digest=root.node_digest,
            priority=0,
        )
        self.coordinator.append_successor(
            causal,
            proposer_terminal_digest=continuation_terminal.terminal_digest,
            rationale="The checked continuation exposes a causal repair.",
        )
        self.assertEqual(
            self.coordinator.resolve_pending(
                spec.exploration_digest
            )[0].disposition,
            AdaptiveExpansionDisposition.MATERIALIZED,
        )

        restarted = AdaptiveExplorationCoordinator(
            AdaptiveJournal(self.ledger),
            ResearchJournal(self.ledger, self.store),
            self.policy,
        )
        selected = restarted.activate_ready(
            spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(selected[0].activation.node_digest, causal.node_digest)
        state = restarted.adaptive_journal.resume(spec.exploration_digest)
        self.assertEqual(len(state.materialized_nodes), 4)
        self.assertIsNone(state.spec.budget.max_nodes)
        self.assertGreater(
            self.policy.effective_campaign_priority(causal),
            self.policy.effective_campaign_priority(breadth),
        )

    def test_handoff_reserve_accepts_continuation_after_ordinary_boundary(
        self,
    ) -> None:
        self.use_handoff_reserve_policy()
        spec = self.exploration(
            max_nodes=3,
            max_concurrent=1,
            handoff_reserve=1,
        )
        root, root_terminal = self.seeded_root(spec)
        ordinary = self.node(
            spec,
            kind=AdaptiveNodeKind.DEEPEN,
            label="Ordinary route",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
        )
        self.coordinator.append_successor(
            ordinary,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="The checked root packet requests ordinary breadth.",
        )
        self.assertEqual(
            self.coordinator.resolve_pending(spec.exploration_digest)[0].disposition,
            AdaptiveExpansionDisposition.MATERIALIZED,
        )

        duplicate = self.node(
            spec,
            kind=AdaptiveNodeKind.DEEPEN,
            label="Duplicate ordinary route",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            semantic_key=ordinary.semantic_dedup_key,
        )
        self.coordinator.append_successor(
            duplicate,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="An exact duplicate must not consume reserved capacity.",
        )
        duplicate_decision = self.coordinator.resolve_pending(
            spec.exploration_digest
        )[0]
        self.assertEqual(
            duplicate_decision.disposition,
            AdaptiveExpansionDisposition.DEDUPLICATED,
        )
        self.assertEqual(
            self.adaptive_journal.resume(
                spec.exploration_digest
            ).handoff_reserve_used,
            0,
        )

        blocked = self.node(
            spec,
            kind=AdaptiveNodeKind.REPAIR,
            label="Late ordinary repair",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
        )
        self.coordinator.append_successor(
            blocked,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="This ordinary route arrived after the general pool filled.",
        )
        blocked_decision = self.coordinator.resolve_pending(
            spec.exploration_digest
        )[0]
        self.assertEqual(
            blocked_decision.disposition,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
        )
        self.assertEqual(
            blocked_decision.reason_codes,
            ("handoff_capacity_reserved",),
        )

        inert_dependency = self.node(
            spec,
            kind=AdaptiveNodeKind.VERIFY,
            label="Dependent on blocked route",
            parents=(root.node_digest,),
            dependencies=(blocked.node_digest,),
            depth=2,
            root_digest=root.node_digest,
        )
        self.coordinator.append_successor(
            inert_dependency,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="A blocked prerequisite must stay causally inert.",
        )
        prerequisite_decision = self.coordinator.resolve_pending(
            spec.exploration_digest
        )[0]
        self.assertEqual(
            prerequisite_decision.disposition,
            AdaptiveExpansionDisposition.REJECTED,
        )
        self.assertEqual(
            prerequisite_decision.reason_codes,
            ("prerequisite_not_materialized",),
        )

        continuation = self.node(
            spec,
            kind=AdaptiveNodeKind.CONTINUE_RESEARCH,
            label="Explicit root continuation",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
        )
        self.coordinator.append_successor(
            continuation,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="The checked checkpoint warrants an explicit continuation.",
        )
        pending_state = self.adaptive_journal.resume(spec.exploration_digest)
        expected_after_restart = self.policy.decide(
            pending_state,
            pending_state.pending_proposals[0],
        )
        self.coordinator = AdaptiveExplorationCoordinator(
            AdaptiveJournal(self.ledger),
            ResearchJournal(self.ledger, self.store),
            self.policy,
        )
        continuation_decision = self.coordinator.resolve_pending(
            spec.exploration_digest
        )[0]
        self.assertEqual(continuation_decision, expected_after_restart)
        self.assertEqual(
            continuation_decision.disposition,
            AdaptiveExpansionDisposition.MATERIALIZED,
        )
        state = self.adaptive_journal.resume(spec.exploration_digest)
        self.assertEqual(state.handoff_reserve_used, 1)
        self.assertEqual(
            dict(state.handoff_reserve_source_counts),
            {root.node_digest: 1},
        )

    def test_v5_shape_reserves_five_second_generation_causal_handoffs(
        self,
    ) -> None:
        self.use_handoff_reserve_policy()
        spec = self.exploration(
            max_nodes=16,
            max_concurrent=1,
            handoff_reserve=5,
        )
        root, root_terminal = self.seeded_root(spec)
        terminals = {root.node_digest: root_terminal}

        def run_node(
            *,
            kind: AdaptiveNodeKind,
            label: str,
            parent: AdaptiveNodeSpec,
            dependencies: tuple[AdaptiveNodeSpec, ...] = (),
            depth: int,
        ) -> AdaptiveNodeSpec:
            node = self.node(
                spec,
                kind=kind,
                label=label,
                parents=(parent.node_digest,),
                dependencies=tuple(item.node_digest for item in dependencies),
                depth=depth,
                root_digest=root.node_digest,
            )
            self.coordinator.append_successor(
                node,
                proposer_terminal_digest=(
                    terminals[parent.node_digest].terminal_digest
                ),
                rationale=f"The checked V5-shaped packet requests {label}.",
            )
            resolved = self.coordinator.resolve_pending(
                spec.exploration_digest
            )[0]
            self.assertEqual(
                resolved.disposition,
                AdaptiveExpansionDisposition.MATERIALIZED,
                label,
            )
            activated = self.coordinator.activate_ready(
                spec.exploration_digest,
                self.factory,
            )
            self.assertEqual(
                tuple(item.activation.node_digest for item in activated),
                (node.node_digest,),
                label,
            )
            terminals[node.node_digest] = self.complete(
                spec,
                node,
                label=label,
            )
            return node

        # Exact V5 materialization kinds/depths through the 11-node ordinary
        # boundary: ROOT, V, V, F, J, L, V, L, F, J, V.
        m02 = run_node(
            kind=AdaptiveNodeKind.VERIFY,
            label="M02 order13 critic",
            parent=root,
            depth=1,
        )
        m03 = run_node(
            kind=AdaptiveNodeKind.VERIFY,
            label="M03 regular scan",
            parent=root,
            depth=1,
        )
        m04 = run_node(
            kind=AdaptiveNodeKind.FORMALIZE,
            label="M04 order13 formalization",
            parent=root,
            dependencies=(m02,),
            depth=2,
        )
        m05 = run_node(
            kind=AdaptiveNodeKind.JOIN,
            label="M05 order13 join",
            parent=root,
            dependencies=(m02, m03, m04),
            depth=3,
        )
        m06 = run_node(
            kind=AdaptiveNodeKind.LITERATURE,
            label="M06 bounded-degree literature",
            parent=root,
            depth=1,
        )
        m07 = run_node(
            kind=AdaptiveNodeKind.VERIFY,
            label="M07 independent scan",
            parent=m02,
            dependencies=(root,),
            depth=2,
        )
        m08 = run_node(
            kind=AdaptiveNodeKind.LITERATURE,
            label="M08 source audit",
            parent=m02,
            dependencies=(root,),
            depth=2,
        )
        m09 = run_node(
            kind=AdaptiveNodeKind.FORMALIZE,
            label="M09 conditional formalization",
            parent=m02,
            dependencies=(root,),
            depth=2,
        )
        m10 = run_node(
            kind=AdaptiveNodeKind.JOIN,
            label="M10 stronger join",
            parent=m02,
            dependencies=(root, m07, m08, m09),
            depth=3,
        )
        m11 = run_node(
            kind=AdaptiveNodeKind.VERIFY,
            label="M11 non-nauty generator",
            parent=m03,
            depth=2,
        )
        del m05, m10

        # A model-selected JOIN label does not let fresh depth-one breadth
        # consume the reserve.
        blocked_depth_one = self.node(
            spec,
            kind=AdaptiveNodeKind.JOIN,
            label="Late depth-one join",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
        )
        self.coordinator.append_successor(
            blocked_depth_one,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="Late root breadth must leave the causal reserve intact.",
        )
        blocked = self.coordinator.resolve_pending(spec.exploration_digest)[0]
        self.assertEqual(
            blocked.disposition,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
        )
        self.assertEqual(
            blocked.reason_codes,
            ("handoff_capacity_reserved",),
        )

        # These are the actual V5 slots 12--16.  Neither source kind is a
        # join/synthesis role, and all five must remain eligible by their
        # coordinator-verified causal depth.
        m12 = run_node(
            kind=AdaptiveNodeKind.FORMALIZE,
            label="M12 certificate formalization",
            parent=m03,
            depth=2,
        )
        m13 = run_node(
            kind=AdaptiveNodeKind.JOIN,
            label="M13 regular evidence join",
            parent=m03,
            dependencies=(m11, m12),
            depth=3,
        )
        m14 = run_node(
            kind=AdaptiveNodeKind.SYNTHESIZE,
            label="M14 evidence synthesis",
            parent=m03,
            dependencies=(root, m13),
            depth=4,
        )
        m15 = run_node(
            kind=AdaptiveNodeKind.VERIFY,
            label="M15 critic slice corollary",
            parent=m06,
            depth=2,
        )
        m16 = run_node(
            kind=AdaptiveNodeKind.FORMALIZE,
            label="M16 formalize reductions",
            parent=m06,
            dependencies=(m15,),
            depth=3,
        )

        restarted = AdaptiveExplorationCoordinator(
            AdaptiveJournal(self.ledger),
            ResearchJournal(self.ledger, self.store),
            self.policy,
        )
        replayed = restarted.adaptive_journal.resume(spec.exploration_digest)
        self.assertEqual(
            tuple(
                (item.kind, item.depth)
                for item in replayed.materialized_nodes[-5:]
            ),
            (
                (AdaptiveNodeKind.FORMALIZE, 2),
                (AdaptiveNodeKind.JOIN, 3),
                (AdaptiveNodeKind.SYNTHESIZE, 4),
                (AdaptiveNodeKind.VERIFY, 2),
                (AdaptiveNodeKind.FORMALIZE, 3),
            ),
        )
        self.assertEqual(replayed.handoff_reserve_used, 5)
        self.assertEqual(
            dict(replayed.handoff_reserve_source_counts),
            {m03.node_digest: 3, m06.node_digest: 2},
        )
        self.assertEqual(
            tuple(item.node_digest for item in replayed.materialized_nodes[-5:]),
            tuple(item.node_digest for item in (m12, m13, m14, m15, m16)),
        )

    def test_causal_handoff_fair_share_survives_restart_and_saves_late_source(
        self,
    ) -> None:
        self.use_handoff_reserve_policy()
        spec = self.exploration(
            max_nodes=7,
            max_concurrent=2,
            handoff_reserve=3,
        )
        root, root_terminal = self.seeded_root(spec)
        ordinary = self.node(
            spec,
            kind=AdaptiveNodeKind.ALTERNATIVE,
            label="Early breadth",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            priority=100,
        )
        first_source = self.node(
            spec,
            kind=AdaptiveNodeKind.VERIFY,
            label="First causal source",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            priority=900,
        )
        second_source = self.node(
            spec,
            kind=AdaptiveNodeKind.LITERATURE,
            label="Late causal source",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
            priority=800,
        )
        for node in (ordinary, first_source, second_source):
            self.coordinator.append_successor(
                node,
                proposer_terminal_digest=root_terminal.terminal_digest,
                rationale=f"The root packet requests {node.display_label}.",
            )
            self.assertEqual(
                self.coordinator.resolve_pending(
                    spec.exploration_digest
                )[0].disposition,
                AdaptiveExpansionDisposition.MATERIALIZED,
            )

        late_breadth = self.node(
            spec,
            kind=AdaptiveNodeKind.GENERALIZE,
            label="Late breadth",
            parents=(root.node_digest,),
            depth=1,
            root_digest=root.node_digest,
        )
        self.coordinator.append_successor(
            late_breadth,
            proposer_terminal_digest=root_terminal.terminal_digest,
            rationale="First-come breadth must not consume the handoff pool.",
        )
        late_breadth_decision = self.coordinator.resolve_pending(
            spec.exploration_digest
        )[0]
        self.assertEqual(
            late_breadth_decision.reason_codes,
            ("handoff_capacity_reserved",),
        )

        activated = self.coordinator.activate_ready(
            spec.exploration_digest,
            self.factory,
        )
        self.assertEqual(
            {item.activation.node_digest for item in activated},
            {first_source.node_digest, second_source.node_digest},
        )
        first_terminal = self.complete(spec, first_source, label="first-source")
        second_terminal = self.complete(spec, second_source, label="second-source")

        def reserve_child(
            source: AdaptiveNodeSpec,
            source_terminal: AdaptiveNodeTerminal,
            label: str,
        ) -> tuple[AdaptiveNodeSpec, AdaptiveExpansionDecision]:
            node = self.node(
                spec,
                kind=AdaptiveNodeKind.REPAIR,
                label=label,
                parents=(source.node_digest,),
                depth=2,
                root_digest=root.node_digest,
            )
            self.coordinator.append_successor(
                node,
                proposer_terminal_digest=source_terminal.terminal_digest,
                rationale=f"Causal source requests {label}.",
            )
            resolved = self.coordinator.resolve_pending(
                spec.exploration_digest
            )[0]
            return node, resolved

        for label in ("First handoff A", "First handoff B"):
            _node, resolved = reserve_child(first_source, first_terminal, label)
            self.assertEqual(
                resolved.disposition,
                AdaptiveExpansionDisposition.MATERIALIZED,
            )

        restarted = AdaptiveExplorationCoordinator(
            AdaptiveJournal(self.ledger),
            ResearchJournal(self.ledger, self.store),
            self.policy,
        )
        self.coordinator = restarted
        _blocked, fair_share = reserve_child(
            first_source,
            first_terminal,
            "First handoff C",
        )
        self.assertEqual(
            fair_share.disposition,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
        )
        self.assertEqual(
            fair_share.reason_codes,
            ("handoff_source_fair_share",),
        )

        _late, late_decision = reserve_child(
            second_source,
            second_terminal,
            "Late saved handoff",
        )
        self.assertEqual(
            late_decision.disposition,
            AdaptiveExpansionDisposition.MATERIALIZED,
        )
        state = self.adaptive_journal.resume(spec.exploration_digest)
        self.assertEqual(state.handoff_reserve_used, 3)
        self.assertEqual(
            dict(state.handoff_reserve_source_counts),
            {first_source.node_digest: 2, second_source.node_digest: 1},
        )

        _full, full_decision = reserve_child(
            second_source,
            second_terminal,
            "Beyond hard maximum",
        )
        self.assertEqual(
            full_decision.disposition,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
        )
        self.assertIn("max_nodes", full_decision.reason_codes)
        self.assertNotIn(
            "handoff_source_fair_share",
            full_decision.reason_codes,
        )

    def test_allocation_profile_and_reserve_budget_must_match(self) -> None:
        reserved_with_legacy_policy = self.exploration(
            max_nodes=4,
            max_concurrent=1,
            handoff_reserve=1,
        )
        legacy_root = self.node(
            reserved_with_legacy_policy,
            kind=AdaptiveNodeKind.ROOT,
            label="Legacy root",
            parents=(),
            depth=0,
            root_digest=None,
        )
        with self.assertRaisesRegex(AdaptiveRuntimeError, "allocation profile"):
            self.coordinator.initialize(reserved_with_legacy_policy, legacy_root)

        self.use_handoff_reserve_policy()
        unreserved_with_profile = self.exploration(
            max_nodes=4,
            max_concurrent=1,
        )
        profiled_root = self.node(
            unreserved_with_profile,
            kind=AdaptiveNodeKind.ROOT,
            label="Profiled root",
            parents=(),
            depth=0,
            root_digest=None,
        )
        with self.assertRaisesRegex(AdaptiveRuntimeError, "allocation profile"):
            self.coordinator.initialize(unreserved_with_profile, profiled_root)


if __name__ == "__main__":
    unittest.main()
