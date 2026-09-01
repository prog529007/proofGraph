from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph_research.adaptive import (
    AdaptiveExpansionDecision,
    AdaptiveExpansionDisposition,
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveJournal,
    AdaptiveNodeActivation,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
    AdaptiveNodeTerminal,
    AdaptiveNodeTerminalDisposition,
    AdaptivePrerequisiteTerminal,
    AdaptiveSuccessorProposal,
)
from proofgraph_research.adaptive_observer import (
    AdaptiveExplorationObservation,
    AdaptiveExplorationObserver,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _node_budget() -> AdaptiveNodeBudget:
    return AdaptiveNodeBudget(
        max_wall_time_ms=10_000,
        max_tool_calls=100,
        max_search_events=20,
        max_output_bytes=100_000,
    )


def _spec() -> AdaptiveExplorationSpec:
    return AdaptiveExplorationSpec(
        root_question_digest=_digest("adaptive-observer-question"),
        coordinator_policy_digest=_digest("adaptive-observer-policy"),
        budget=AdaptiveExplorationBudget(
            max_nodes=4,
            max_depth=4,
            max_children_per_node=8,
            max_concurrent_nodes=4,
            max_total_requested_wall_time_ms=100_000,
            max_total_requested_tool_calls=1_000,
            max_total_requested_search_events=200,
            max_total_requested_output_bytes=1_000_000,
        ),
    ).with_digest()


def _root(spec: AdaptiveExplorationSpec) -> AdaptiveNodeSpec:
    return AdaptiveNodeSpec(
        exploration_digest=spec.exploration_digest,
        parent_node_digests=(),
        dependency_node_digests=(),
        depth=0,
        semantic_dedup_key=_digest("adaptive-observer-root-key"),
        objective="Explore the frozen theorem adaptively.",
        display_label="Frozen root theorem",
        kind=AdaptiveNodeKind.ROOT,
        expected_output="Checked progress and explicit successor proposals.",
        checker_capability="adaptive-observer-fixture",
        checker_identity_digest=_digest("adaptive-observer-checker"),
        priority=900,
        requested_budget=_node_budget(),
    ).with_digest()


def _child(
    spec: AdaptiveExplorationSpec,
    root: AdaptiveNodeSpec,
    label: str,
    *,
    kind: AdaptiveNodeKind = AdaptiveNodeKind.DEEPEN,
    depth: int = 1,
    parents: tuple[str, ...] | None = None,
    dependencies: tuple[str, ...] = (),
    semantic_key: str | None = None,
) -> AdaptiveNodeSpec:
    return AdaptiveNodeSpec(
        exploration_digest=spec.exploration_digest,
        root_node_digest=root.node_digest,
        parent_node_digests=parents or (root.node_digest,),
        dependency_node_digests=tuple(sorted(dependencies)),
        depth=depth,
        semantic_dedup_key=semantic_key or _digest(f"{label}-key"),
        objective=f"Investigate {label} without hiding failed directions.",
        display_label=label,
        kind=kind,
        expected_output="A checked advance, obstruction, or continuation.",
        checker_capability="adaptive-observer-fixture",
        checker_identity_digest=_digest("adaptive-observer-checker"),
        priority=700,
        requested_budget=_node_budget(),
    ).with_digest()


def _activation(
    spec: AdaptiveExplorationSpec,
    node: AdaptiveNodeSpec,
    *,
    ordinal: int,
    previous: str | None,
    prerequisites: tuple[AdaptivePrerequisiteTerminal, ...] = (),
) -> AdaptiveNodeActivation:
    return AdaptiveNodeActivation(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_activation_digest=previous,
        node_digest=node.node_digest,
        node_campaign_digest=_digest(f"campaign-{node.display_label}"),
        prerequisite_terminals=prerequisites,
    ).with_digest()


def _terminal(
    spec: AdaptiveExplorationSpec,
    node: AdaptiveNodeSpec,
    activation: AdaptiveNodeActivation,
    *,
    ordinal: int,
    previous: str | None,
    disposition: AdaptiveNodeTerminalDisposition,
) -> AdaptiveNodeTerminal:
    packet = _digest(f"packet-{node.display_label}")
    check = _digest(f"check-{node.display_label}")
    return AdaptiveNodeTerminal(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_terminal_digest=previous,
        node_digest=node.node_digest,
        activation_digest=activation.activation_digest,
        campaign_digest=activation.node_campaign_digest,
        campaign_terminal_digest=_digest(f"terminal-{node.display_label}"),
        final_step_terminal_digest=_digest(f"step-{node.display_label}"),
        checked_packet_digest=(
            packet
            if disposition is AdaptiveNodeTerminalDisposition.PROGRESS
            else None
        ),
        check_result_digests=(check,),
        output_digests=((packet,) if disposition is AdaptiveNodeTerminalDisposition.PROGRESS else ()),
        disposition=disposition,
        actual_wall_time_ms=1_000,
        actual_tool_calls=10,
        actual_search_events=2,
        actual_output_bytes=1_000,
    ).with_digest()


def _proposal(
    spec: AdaptiveExplorationSpec,
    root: AdaptiveNodeSpec,
    root_terminal: AdaptiveNodeTerminal,
    proposed: AdaptiveNodeSpec,
    *,
    ordinal: int,
    previous: str | None,
) -> AdaptiveSuccessorProposal:
    return AdaptiveSuccessorProposal(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_proposal_digest=previous,
        proposer_campaign_digest=root_terminal.campaign_digest,
        proposer_node_digest=root.node_digest,
        proposer_node_terminal_digest=root_terminal.terminal_digest,
        proposer_step_terminal_digest=root_terminal.final_step_terminal_digest or "",
        proposer_input_digests=root_terminal.output_digests,
        proposal_check_digest=root_terminal.check_result_digests[0],
        proposed_node_digest=proposed.node_digest,
        rationale=f"The root packet motivates {proposed.display_label}.",
    ).with_digest()


def _decision(
    spec: AdaptiveExplorationSpec,
    proposal: AdaptiveSuccessorProposal,
    disposition: AdaptiveExpansionDisposition,
    *,
    ordinal: int,
    previous: str | None,
    result: str | None,
) -> AdaptiveExpansionDecision:
    return AdaptiveExpansionDecision(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_decision_digest=previous,
        proposal_digest=proposal.proposal_digest,
        disposition=disposition,
        result_node_digest=result,
        coordinator_identity_digest=spec.coordinator_policy_digest,
        reason_codes=(f"observer-{disposition.value.replace('_', '-')}",),
    ).with_digest()


class AdaptiveExplorationObserverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "adaptive.sqlite3"
        self.ledger = SQLiteLedger(self.path)
        self.addCleanup(self.ledger.close)
        self.journal = AdaptiveJournal(self.ledger)
        self.spec = _spec()
        self.root = _root(self.spec)
        self.journal.append_exploration(self.spec)
        self.journal.append_node(self.root)
        self.root_activation = _activation(
            self.spec,
            self.root,
            ordinal=0,
            previous=None,
        )
        self.journal.append_activation(self.root_activation)
        self.root_terminal = _terminal(
            self.spec,
            self.root,
            self.root_activation,
            ordinal=0,
            previous=None,
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
        )
        self.journal.append_node_terminal(self.root_terminal)

    def append_proposal_decision(
        self,
        node: AdaptiveNodeSpec,
        disposition: AdaptiveExpansionDisposition | None,
        *,
        result: str | None,
        previous_proposal: str | None,
        previous_decision: str | None,
    ) -> tuple[AdaptiveSuccessorProposal, AdaptiveExpansionDecision | None]:
        self.journal.append_node(node)
        ordinal = len(self.journal.resume(self.spec.exploration_digest).proposals)
        proposal = _proposal(
            self.spec,
            self.root,
            self.root_terminal,
            node,
            ordinal=ordinal,
            previous=previous_proposal,
        )
        self.journal.append_proposal(proposal)
        if disposition is None:
            return proposal, None
        decision = _decision(
            self.spec,
            proposal,
            disposition,
            ordinal=ordinal,
            previous=previous_decision,
            result=result,
        )
        self.journal.append_decision(decision)
        return proposal, decision

    def test_projection_exposes_exact_dynamic_graph_and_dispositions(self) -> None:
        first = _child(self.spec, self.root, "Blocked repair")
        first_proposal, first_decision = self.append_proposal_decision(
            first,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=first.node_digest,
            previous_proposal=None,
            previous_decision=None,
        )
        assert first_decision is not None
        first_activation = _activation(
            self.spec,
            first,
            ordinal=1,
            previous=self.root_activation.activation_digest,
            prerequisites=(
                AdaptivePrerequisiteTerminal(
                    node_digest=self.root.node_digest,
                    campaign_digest=self.root_terminal.campaign_digest,
                    campaign_terminal_digest=(
                        self.root_terminal.campaign_terminal_digest
                    ),
                ),
            ),
        )
        self.journal.append_activation(first_activation)
        first_terminal = _terminal(
            self.spec,
            first,
            first_activation,
            ordinal=1,
            previous=self.root_terminal.terminal_digest,
            disposition=AdaptiveNodeTerminalDisposition.BLOCKED,
        )
        self.journal.append_node_terminal(first_terminal)

        second = _child(self.spec, self.root, "Ready alternative")
        second_proposal, second_decision = self.append_proposal_decision(
            second,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=second.node_digest,
            previous_proposal=first_proposal.proposal_digest,
            previous_decision=first_decision.decision_digest,
        )
        assert second_decision is not None
        join = _child(
            self.spec,
            self.root,
            "Waiting synthesis",
            kind=AdaptiveNodeKind.JOIN,
            depth=2,
            dependencies=(first.node_digest, second.node_digest),
        )
        join_proposal, join_decision = self.append_proposal_decision(
            join,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=join.node_digest,
            previous_proposal=second_proposal.proposal_digest,
            previous_decision=second_decision.decision_digest,
        )
        assert join_decision is not None
        duplicate = _child(
            self.spec,
            self.root,
            "Duplicate route",
            semantic_key=self.root.semantic_dedup_key,
        )
        duplicate_proposal, duplicate_decision = self.append_proposal_decision(
            duplicate,
            AdaptiveExpansionDisposition.DEDUPLICATED,
            result=self.root.node_digest,
            previous_proposal=join_proposal.proposal_digest,
            previous_decision=join_decision.decision_digest,
        )
        assert duplicate_decision is not None
        rejected = _child(
            self.spec,
            self.root,
            "Rejected route",
            depth=2,
            dependencies=(first.node_digest,),
        )
        rejected_proposal, rejected_decision = self.append_proposal_decision(
            rejected,
            AdaptiveExpansionDisposition.REJECTED,
            result=None,
            previous_proposal=duplicate_proposal.proposal_digest,
            previous_decision=duplicate_decision.decision_digest,
        )
        assert rejected_decision is not None
        over_budget = _child(self.spec, self.root, "Budgeted route")
        budget_proposal, budget_decision = self.append_proposal_decision(
            over_budget,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
            result=None,
            previous_proposal=rejected_proposal.proposal_digest,
            previous_decision=rejected_decision.decision_digest,
        )
        assert budget_decision is not None
        pending = _child(self.spec, self.root, "Pending route")
        self.append_proposal_decision(
            pending,
            None,
            result=None,
            previous_proposal=budget_proposal.proposal_digest,
            previous_decision=budget_decision.decision_digest,
        )

        before = tuple(self.ledger.records())
        observer = AdaptiveExplorationObserver(
            self.journal,
            exploration_digest=self.spec.exploration_digest,
        )
        snapshot = observer.snapshot()
        repeated = observer.snapshot()
        self.assertEqual(snapshot, repeated)
        self.assertEqual(tuple(self.ledger.records()), before)
        self.assertEqual(
            AdaptiveExplorationObservation.from_dict(snapshot.to_dict()),
            snapshot,
        )
        self.assertEqual(snapshot.authority_effect, "none")
        self.assertFalse(snapshot.closure_created)
        self.assertEqual(snapshot.lifecycle_state, "waiting")
        self.assertFalse(snapshot.polling_complete)
        self.assertEqual(snapshot.counts.total_nodes, 8)
        self.assertEqual(snapshot.counts.materialized_nodes, 4)
        self.assertEqual(snapshot.counts.pending_proposals, 1)
        self.assertEqual(snapshot.counts.deduplicated_decisions, 1)
        self.assertEqual(snapshot.counts.rejected_decisions, 1)
        self.assertEqual(snapshot.counts.budget_exhausted_decisions, 1)

        nodes = {item.node_digest: item for item in snapshot.nodes}
        self.assertEqual(nodes[self.root.node_digest].phase, "completed")
        self.assertEqual(nodes[first.node_digest].phase, "blocked")
        self.assertEqual(nodes[second.node_digest].phase, "ready")
        self.assertEqual(nodes[join.node_digest].phase, "waiting_dependencies")
        self.assertEqual(nodes[join.node_digest].depth, 2)
        self.assertEqual(nodes[join.node_digest].ready_dependency_count, 2)
        self.assertEqual(nodes[join.node_digest].required_dependency_count, 3)
        self.assertEqual(nodes[duplicate.node_digest].phase, "deduplicated")
        self.assertEqual(
            nodes[duplicate.node_digest].duplicate_of_node_digest,
            self.root.node_digest,
        )
        self.assertEqual(nodes[rejected.node_digest].phase, "rejected")
        self.assertEqual(nodes[over_budget.node_digest].phase, "budget_exhausted")
        self.assertEqual(nodes[pending.node_digest].phase, "proposed")
        self.assertEqual(nodes[self.root.node_digest].outgoing_proposal_count, 7)
        self.assertEqual(nodes[self.root.node_digest].pending_proposal_count, 1)
        self.assertEqual(
            tuple(item.creation_rank for item in snapshot.nodes),
            tuple(range(8)),
        )

        relations = {item.relation for item in snapshot.edges}
        self.assertEqual(
            relations,
            {"created_by", "depends_on", "duplicate_of", "joins"},
        )
        duplicate_edges = [
            item for item in snapshot.edges if item.relation == "duplicate_of"
        ]
        self.assertEqual(len(duplicate_edges), 1)
        self.assertEqual(
            duplicate_edges[0].decision_digest,
            duplicate_decision.decision_digest,
        )
        join_edges = [item for item in snapshot.edges if item.relation == "joins"]
        self.assertEqual(
            {item.source_node_digest for item in join_edges},
            {first.node_digest, second.node_digest},
        )
        self.assertEqual(
            tuple(item.disposition for item in snapshot.proposals),
            (
                "materialized",
                "materialized",
                "materialized",
                "deduplicated",
                "rejected",
                "budget_exhausted",
                "pending",
            ),
        )

        truncated = AdaptiveExplorationObserver(
            self.journal,
            exploration_digest=self.spec.exploration_digest,
            node_limit=3,
        ).snapshot()
        self.assertTrue(truncated.nodes_truncated)
        self.assertTrue(truncated.proposals_truncated)
        self.assertEqual(truncated.counts.total_nodes, 8)
        self.assertEqual(truncated.counts.visible_nodes, 3)
        visible = {item.node_digest for item in truncated.nodes}
        self.assertTrue(
            all(
                item.source_node_digest in visible
                and item.target_node_digest in visible
                for item in truncated.edges
            )
        )

    def test_projection_marks_post_integration_reserve_allocation(self) -> None:
        spec = AdaptiveExplorationSpec(
            root_question_digest=_digest("reserved-observer-question"),
            coordinator_policy_digest=_digest("reserved-observer-policy"),
            budget=AdaptiveExplorationBudget(
                max_nodes=4,
                max_depth=4,
                max_children_per_node=8,
                max_concurrent_nodes=1,
                max_total_requested_wall_time_ms=40_000,
                max_total_requested_tool_calls=400,
                max_total_requested_search_events=80,
                max_total_requested_output_bytes=400_000,
                handoff_reserve_nodes=1,
            ),
        ).with_digest()
        journal = AdaptiveJournal(self.ledger)
        journal.append_exploration(spec)
        root = _root(spec)
        journal.append_node(root)
        root_activation = _activation(spec, root, ordinal=0, previous=None)
        journal.append_activation(root_activation)
        root_terminal = _terminal(
            spec,
            root,
            root_activation,
            ordinal=0,
            previous=None,
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
        )
        journal.append_node_terminal(root_terminal)

        previous_proposal = None
        previous_decision = None
        ordinary = _child(spec, root, "Reserved ordinary")
        integrated = _child(
            spec,
            root,
            "Reserved synthesis",
            kind=AdaptiveNodeKind.SYNTHESIZE,
        )
        for ordinal, node in enumerate((ordinary, integrated)):
            journal.append_node(node)
            proposed = _proposal(
                spec,
                root,
                root_terminal,
                node,
                ordinal=ordinal,
                previous=previous_proposal,
            )
            journal.append_proposal(proposed)
            decided = _decision(
                spec,
                proposed,
                AdaptiveExpansionDisposition.MATERIALIZED,
                ordinal=ordinal,
                previous=previous_decision,
                result=node.node_digest,
            )
            journal.append_decision(decided)
            previous_proposal = proposed.proposal_digest
            previous_decision = decided.decision_digest

        integrated_activation = _activation(
            spec,
            integrated,
            ordinal=1,
            previous=root_activation.activation_digest,
            prerequisites=(
                AdaptivePrerequisiteTerminal(
                    node_digest=root.node_digest,
                    campaign_digest=root_terminal.campaign_digest,
                    campaign_terminal_digest=(
                        root_terminal.campaign_terminal_digest
                    ),
                ),
            ),
        )
        journal.append_activation(integrated_activation)
        integrated_terminal = _terminal(
            spec,
            integrated,
            integrated_activation,
            ordinal=1,
            previous=root_terminal.terminal_digest,
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
        )
        journal.append_node_terminal(integrated_terminal)

        reserved = _child(
            spec,
            root,
            "Saved formalization",
            kind=AdaptiveNodeKind.FORMALIZE,
            depth=2,
            parents=(integrated.node_digest,),
        )
        journal.append_node(reserved)
        reserved_proposal = _proposal(
            spec,
            integrated,
            integrated_terminal,
            reserved,
            ordinal=2,
            previous=previous_proposal,
        )
        journal.append_proposal(reserved_proposal)
        journal.append_decision(
            _decision(
                spec,
                reserved_proposal,
                AdaptiveExpansionDisposition.MATERIALIZED,
                ordinal=2,
                previous=previous_decision,
                result=reserved.node_digest,
            )
        )

        snapshot = AdaptiveExplorationObserver(
            journal,
            exploration_digest=spec.exploration_digest,
        ).snapshot()
        self.assertEqual(snapshot.counts.ordinary_node_limit, 3)
        self.assertEqual(snapshot.counts.handoff_reserve_nodes, 1)
        self.assertEqual(snapshot.counts.handoff_reserve_used, 1)
        self.assertEqual(snapshot.counts.handoff_reserve_remaining, 0)
        nodes = {item.node_digest: item for item in snapshot.nodes}
        self.assertEqual(nodes[root.node_digest].allocation_pool, "ordinary")
        self.assertEqual(nodes[ordinary.node_digest].allocation_pool, "ordinary")
        self.assertEqual(nodes[integrated.node_digest].allocation_pool, "ordinary")
        self.assertEqual(
            nodes[reserved.node_digest].allocation_pool,
            "handoff_reserve",
        )

    def test_terminal_root_is_quiescent_without_inventing_durable_closure(self) -> None:
        snapshot = AdaptiveExplorationObserver(
            self.journal,
            exploration_digest=self.spec.exploration_digest,
        ).snapshot()
        self.assertEqual(snapshot.lifecycle_state, "settled")
        self.assertFalse(snapshot.polling_complete)
        self.assertFalse(snapshot.closure_created)
        self.assertEqual(snapshot.counts.completed, 1)

    def test_deadline_governed_projection_has_no_fake_node_ceiling(self) -> None:
        spec = AdaptiveExplorationSpec(
            root_question_digest=_digest("unbounded-observer-question"),
            coordinator_policy_digest=_digest("unbounded-observer-policy"),
            budget=AdaptiveExplorationBudget(
                max_children_per_node=8,
                max_concurrent_nodes=3,
            ),
        ).with_digest()
        journal = AdaptiveJournal(self.ledger)
        journal.append_exploration(spec)
        root = _root(spec)
        journal.append_node(root)
        root_activation = _activation(spec, root, ordinal=0, previous=None)
        journal.append_activation(root_activation)
        journal.append_node_terminal(
            _terminal(
                spec,
                root,
                root_activation,
                ordinal=0,
                previous=None,
                disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
            )
        )

        snapshot = AdaptiveExplorationObserver(
            journal,
            exploration_digest=spec.exploration_digest,
        ).snapshot()
        self.assertIsNone(snapshot.counts.ordinary_node_limit)
        self.assertNotIn("ordinary_node_limit", snapshot.counts.to_dict())
        self.assertEqual(snapshot.counts.handoff_reserve_nodes, 0)
        self.assertEqual(snapshot.nodes[0].allocation_pool, "ordinary")
        self.assertNotIn("max_nodes", snapshot.exploration_budget.to_dict())


if __name__ == "__main__":
    unittest.main()
