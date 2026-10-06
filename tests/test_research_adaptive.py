from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.ledger import SQLiteLedger
from proofgraph_research.adaptive import (
    ADAPTIVE_RETRY_PROPOSAL_PROFILE,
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
    AdaptiveReplayIntegrityError,
    AdaptiveSuccessorProposal,
    reduce_adaptive_records,
    adaptive_retry_check_digest,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def node_budget(*, wall: int = 1_000, tools: int = 10) -> AdaptiveNodeBudget:
    return AdaptiveNodeBudget(
        max_wall_time_ms=wall,
        max_tool_calls=tools,
        max_search_events=2,
        max_output_bytes=1_000,
    )


def exploration_budget(
    *,
    max_nodes: int = 8,
    max_depth: int = 4,
    max_children: int = 3,
    max_concurrent: int = 2,
    wall: int = 20_000,
    handoff_reserve: int | None = None,
) -> AdaptiveExplorationBudget:
    return AdaptiveExplorationBudget(
        max_nodes=max_nodes,
        max_depth=max_depth,
        max_children_per_node=max_children,
        max_concurrent_nodes=max_concurrent,
        max_total_requested_wall_time_ms=wall,
        max_total_requested_tool_calls=1_000,
        max_total_requested_search_events=100,
        max_total_requested_output_bytes=100_000,
        handoff_reserve_nodes=handoff_reserve,
    )


def exploration_spec(
    *,
    budget: AdaptiveExplorationBudget | None = None,
) -> AdaptiveExplorationSpec:
    return AdaptiveExplorationSpec(
        root_question_digest=digest("root-question"),
        coordinator_policy_digest=digest("adaptive-policy-v1"),
        budget=budget or exploration_budget(),
    ).with_digest()


def root_node(spec: AdaptiveExplorationSpec) -> AdaptiveNodeSpec:
    return AdaptiveNodeSpec(
        exploration_digest=spec.exploration_digest,
        parent_node_digests=(),
        dependency_node_digests=(),
        depth=0,
        semantic_dedup_key=digest("root-semantics"),
        objective="Explore the frozen root theorem.",
        display_label="Root theorem",
        kind=AdaptiveNodeKind.ROOT,
        expected_output="A checked research packet and successor proposals.",
        checker_capability="adaptive-fixture",
        checker_identity_digest=digest("checker"),
        priority=900,
        requested_budget=node_budget(),
    ).with_digest()


def child_node(
    spec: AdaptiveExplorationSpec,
    root: AdaptiveNodeSpec,
    *,
    label: str = "child",
    semantic_key: str | None = None,
    depth: int = 1,
    dependencies: tuple[str, ...] = (),
    wall: int = 1_000,
) -> AdaptiveNodeSpec:
    return AdaptiveNodeSpec(
        exploration_digest=spec.exploration_digest,
        root_node_digest=root.node_digest,
        parent_node_digests=(root.node_digest,),
        dependency_node_digests=dependencies,
        depth=depth,
        semantic_dedup_key=semantic_key or digest(f"{label}-semantics"),
        objective=f"Investigate the {label} direction.",
        display_label=label.title(),
        kind=AdaptiveNodeKind.DEEPEN,
        expected_output="A checked advance, obstruction, or repair proposal.",
        checker_capability="adaptive-fixture",
        checker_identity_digest=digest("checker"),
        priority=700,
        requested_budget=node_budget(wall=wall),
    ).with_digest()


def activation(
    spec: AdaptiveExplorationSpec,
    node: AdaptiveNodeSpec,
    *,
    ordinal: int,
    previous: str | None,
    campaign: str,
    prerequisites: tuple[AdaptivePrerequisiteTerminal, ...] = (),
) -> AdaptiveNodeActivation:
    return AdaptiveNodeActivation(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_activation_digest=previous,
        node_digest=node.node_digest,
        node_campaign_digest=campaign,
        prerequisite_terminals=prerequisites,
    ).with_digest()


def terminal(
    spec: AdaptiveExplorationSpec,
    node: AdaptiveNodeSpec,
    activation_record: AdaptiveNodeActivation,
    *,
    ordinal: int,
    previous: str | None,
    campaign_terminal: str,
    step: str,
    packet: str,
    check: str,
    output: str,
) -> AdaptiveNodeTerminal:
    return AdaptiveNodeTerminal(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_terminal_digest=previous,
        node_digest=node.node_digest,
        activation_digest=activation_record.activation_digest,
        campaign_digest=activation_record.node_campaign_digest,
        campaign_terminal_digest=campaign_terminal,
        final_step_terminal_digest=step,
        checked_packet_digest=packet,
        check_result_digests=(check,),
        output_digests=tuple(sorted((output, packet))),
        disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
        actual_wall_time_ms=800,
        actual_tool_calls=7,
        actual_search_events=1,
        actual_output_bytes=700,
    ).with_digest()


def proposal(
    spec: AdaptiveExplorationSpec,
    proposer: AdaptiveNodeSpec,
    proposer_terminal: AdaptiveNodeTerminal,
    proposed: AdaptiveNodeSpec,
    *,
    ordinal: int = 0,
    previous: str | None = None,
) -> AdaptiveSuccessorProposal:
    return AdaptiveSuccessorProposal(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_proposal_digest=previous,
        proposer_campaign_digest=proposer_terminal.campaign_digest,
        proposer_node_digest=proposer.node_digest,
        proposer_node_terminal_digest=proposer_terminal.terminal_digest,
        proposer_step_terminal_digest=(
            proposer_terminal.final_step_terminal_digest or digest("impossible")
        ),
        proposer_input_digests=proposer_terminal.output_digests,
        proposal_check_digest=proposer_terminal.check_result_digests[0],
        proposed_node_digest=proposed.node_digest,
        rationale="The checked obstruction creates a distinct repair obligation.",
    ).with_digest()


def decision(
    spec: AdaptiveExplorationSpec,
    proposal_record: AdaptiveSuccessorProposal,
    disposition: AdaptiveExpansionDisposition,
    *,
    result: str | None,
    ordinal: int = 0,
    previous: str | None = None,
) -> AdaptiveExpansionDecision:
    return AdaptiveExpansionDecision(
        exploration_digest=spec.exploration_digest,
        ordinal=ordinal,
        previous_decision_digest=previous,
        proposal_digest=proposal_record.proposal_digest,
        disposition=disposition,
        result_node_digest=result,
        coordinator_identity_digest=spec.coordinator_policy_digest,
        reason_codes=(f"fixture-{disposition.value.replace('_', '-')}",),
    ).with_digest()


class AdaptiveModelTests(unittest.TestCase):
    def test_operational_retry_requires_exact_failed_task_and_separate_evidence(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        active = activation(spec, root, ordinal=0, previous=None, campaign=digest("failed-campaign"))
        failed = AdaptiveNodeTerminal(exploration_digest=spec.exploration_digest, ordinal=0,
            node_digest=root.node_digest, activation_digest=active.activation_digest,
            campaign_digest=active.node_campaign_digest, campaign_terminal_digest=digest("failed-terminal"),
            final_step_terminal_digest=None, checked_packet_digest=None, check_result_digests=(), output_digests=(),
            disposition=AdaptiveNodeTerminalDisposition.FAILED, actual_wall_time_ms=1000,
            actual_tool_calls=10, actual_search_events=2, actual_output_bytes=0).with_digest()
        retry = replace(child_node(spec, root), node_digest="", kind=AdaptiveNodeKind.CONTINUE_RESEARCH,
            objective=root.objective, expected_output=root.expected_output,
            checker_identity_digest=digest("other-checker")).with_digest()
        check = adaptive_retry_check_digest(root, failed, retry, spec.coordinator_policy_digest)
        proposed = AdaptiveSuccessorProposal(profile=ADAPTIVE_RETRY_PROPOSAL_PROFILE,
            exploration_digest=spec.exploration_digest, ordinal=0, proposer_campaign_digest=failed.campaign_digest,
            proposer_node_digest=root.node_digest, proposer_node_terminal_digest=failed.terminal_digest,
            proposer_step_terminal_digest=None, proposer_input_digests=(failed.terminal_digest,),
            proposal_check_digest=check, proposed_node_digest=retry.node_digest,
            rationale="Retry the exact failed task on another approved profile.").with_digest()
        state = reduce_adaptive_records(spec, (root, retry), (proposed,), (), (active,), (failed,))
        self.assertEqual(state.pending_proposals, (proposed,))
        same_profile = replace(retry, node_digest="", checker_identity_digest=root.checker_identity_digest).with_digest()
        self.assertNotEqual(check, adaptive_retry_check_digest(root, failed, same_profile, spec.coordinator_policy_digest))
        for changes in ({"checker_identity_digest": None},
                        {"objective": "A different task"}, {"requested_budget": node_budget(wall=500)},
                        {"kind": AdaptiveNodeKind.FORMALIZE}):
            with self.subTest(changes=changes), self.assertRaises(AdaptiveReplayIntegrityError):
                adaptive_retry_check_digest(root, failed, replace(retry, node_digest="", **changes).with_digest(),
                    spec.coordinator_policy_digest)
        for changes in ({"proposal_check_digest": digest("forged-check")},
                        {"proposer_input_digests": (digest("invented-packet"),)}):
            changed = replace(proposed, proposal_digest="", **changes).with_digest()
            with self.subTest(changes=changes), self.assertRaises(AdaptiveReplayIntegrityError):
                reduce_adaptive_records(spec, (root, retry), (changed,), (), (active,), (failed,))

    def test_optional_handoff_reserve_preserves_legacy_budget_bytes(self) -> None:
        legacy = exploration_budget()
        legacy_bytes = (
            b'{"max_children_per_node":3,"max_concurrent_nodes":2,'
            b'"max_depth":4,"max_nodes":8,'
            b'"max_total_requested_output_bytes":100000,'
            b'"max_total_requested_search_events":100,'
            b'"max_total_requested_tool_calls":1000,'
            b'"max_total_requested_wall_time_ms":20000,"schema_version":1}'
        )
        self.assertEqual(canonical_json_bytes(legacy.to_dict()), legacy_bytes)
        self.assertNotIn("handoff_reserve_nodes", legacy.to_dict())
        self.assertEqual(
            AdaptiveExplorationBudget.from_dict(legacy.to_dict()).to_dict(),
            legacy.to_dict(),
        )
        self.assertEqual(
            exploration_spec(budget=legacy).exploration_digest,
            "sha256:223304bc2c682764eb7031b78570f454b97de2ce796ada3a992591a0c9fae7b9",
        )

        reserved = exploration_budget(handoff_reserve=3)
        self.assertEqual(reserved.handoff_reserve_nodes, 3)
        self.assertEqual(
            AdaptiveExplorationBudget.from_dict(reserved.to_dict()),
            reserved,
        )
        for invalid in (0, 8):
            with self.subTest(invalid=invalid):
                with self.assertRaises(SchemaValidationError):
                    exploration_budget(handoff_reserve=invalid)
        with self.assertRaisesRegex(SchemaValidationError, "ordinary nodes"):
            exploration_budget(
                max_nodes=8,
                max_concurrent=6,
                handoff_reserve=3,
            )

    def test_deadline_governed_budget_omits_graph_wide_ceilings(self) -> None:
        unbounded = AdaptiveExplorationBudget(
            max_children_per_node=8,
            max_concurrent_nodes=3,
        )
        expected = (
            b'{"max_children_per_node":8,"max_concurrent_nodes":3,'
            b'"schema_version":1}'
        )
        self.assertEqual(canonical_json_bytes(unbounded.to_dict()), expected)
        self.assertEqual(
            AdaptiveExplorationBudget.from_dict(unbounded.to_dict()),
            unbounded,
        )
        self.assertIsNone(unbounded.max_nodes)
        self.assertIsNone(unbounded.max_depth)

        with self.assertRaisesRegex(SchemaValidationError, "omit optional"):
            AdaptiveExplorationBudget.from_dict(
                {**unbounded.to_dict(), "max_nodes": None}
            )
        with self.assertRaisesRegex(SchemaValidationError, "finite together"):
            AdaptiveExplorationBudget(
                max_nodes=8,
                max_children_per_node=8,
                max_concurrent_nodes=3,
            )
        with self.assertRaisesRegex(SchemaValidationError, "requires finite"):
            AdaptiveExplorationBudget(
                max_children_per_node=8,
                max_concurrent_nodes=3,
                handoff_reserve_nodes=1,
            )

    def test_strict_round_trip_and_authority_inert_constants(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        self.assertEqual(
            AdaptiveExplorationSpec.from_dict(spec.to_dict()),
            spec,
        )
        self.assertEqual(AdaptiveNodeSpec.from_dict(root.to_dict()), root)
        self.assertEqual(spec.authority_effect, "none")
        self.assertFalse(spec.closure_created)
        self.assertFalse(spec.authoritative_status_created)

        with self.assertRaises(SchemaValidationError):
            replace(root, authority_effect="proof")
        with self.assertRaises(SchemaValidationError):
            AdaptiveNodeSpec.from_dict({**root.to_dict(), "unknown": True})
        with self.assertRaises(SchemaValidationError):
            replace(root, objective=" " + root.objective)
        with self.assertRaises(SchemaValidationError):
            replace(root, semantic_dedup_key="not-a-digest")

    def test_root_and_budget_shapes_are_closed_and_bounded(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        with self.assertRaises(SchemaValidationError):
            replace(root, depth=1)
        with self.assertRaises(SchemaValidationError):
            replace(root, parent_node_digests=(digest("parent"),))
        with self.assertRaises(SchemaValidationError):
            exploration_budget(max_nodes=1, max_concurrent=2)
        with self.assertRaises(SchemaValidationError):
            replace(node_budget(), max_wall_time_ms=0)

    def test_terminal_and_decision_dispositions_bind_required_fields(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        root_activation = activation(
            spec,
            root,
            ordinal=0,
            previous=None,
            campaign=digest("root-campaign"),
        )
        root_terminal = terminal(
            spec,
            root,
            root_activation,
            ordinal=0,
            previous=None,
            campaign_terminal=digest("root-campaign-terminal"),
            step=digest("root-step-terminal"),
            packet=digest("root-packet"),
            check=digest("root-check"),
            output=digest("root-output"),
        )
        with self.assertRaises(SchemaValidationError):
            replace(root_terminal, checked_packet_digest=None)
        with self.assertRaises(SchemaValidationError):
            replace(
                root_terminal,
                output_digests=(digest("root-output"),),
            )

        child = child_node(spec, root)
        successor = proposal(spec, root, root_terminal, child)
        materialized = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=child.node_digest,
        )
        with self.assertRaises(SchemaValidationError):
            replace(materialized, result_node_digest=None)
        rejected = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.REJECTED,
            result=None,
        )
        with self.assertRaises(SchemaValidationError):
            replace(rejected, result_node_digest=root.node_digest)


class AdaptiveReducerTests(unittest.TestCase):
    def root_run(
        self,
        spec: AdaptiveExplorationSpec,
        root: AdaptiveNodeSpec,
    ) -> tuple[AdaptiveNodeActivation, AdaptiveNodeTerminal]:
        root_activation = activation(
            spec,
            root,
            ordinal=0,
            previous=None,
            campaign=digest("root-campaign"),
        )
        root_terminal = terminal(
            spec,
            root,
            root_activation,
            ordinal=0,
            previous=None,
            campaign_terminal=digest("root-campaign-terminal"),
            step=digest("root-step-terminal"),
            packet=digest("root-packet"),
            check=digest("root-check"),
            output=digest("root-output"),
        )
        return root_activation, root_terminal

    def test_materialize_activate_terminal_and_aggregate_replay(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        child = child_node(spec, root)
        successor = proposal(spec, root, root_terminal, child)
        expansion = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=child.node_digest,
        )
        child_activation = activation(
            spec,
            child,
            ordinal=1,
            previous=root_activation.activation_digest,
            campaign=digest("child-campaign"),
            prerequisites=(
                AdaptivePrerequisiteTerminal(
                    node_digest=root.node_digest,
                    campaign_digest=root_activation.node_campaign_digest,
                    campaign_terminal_digest=root_terminal.campaign_terminal_digest,
                ),
            ),
        )
        child_terminal = terminal(
            spec,
            child,
            child_activation,
            ordinal=1,
            previous=root_terminal.terminal_digest,
            campaign_terminal=digest("child-campaign-terminal"),
            step=digest("child-step-terminal"),
            packet=digest("child-packet"),
            check=digest("child-check"),
            output=digest("child-output"),
        )
        state = reduce_adaptive_records(
            spec,
            (child, root),
            (successor,),
            (expansion,),
            (child_activation, root_activation),
            (child_terminal, root_terminal),
        )
        self.assertEqual(
            tuple(item.node_digest for item in state.materialized_nodes),
            (root.node_digest, child.node_digest),
        )
        self.assertEqual(state.pending_proposals, ())
        self.assertEqual(state.active_node_digests, ())
        self.assertEqual(state.total_requested_wall_time_ms, 2_000)
        self.assertEqual(state.total_actual_tool_calls, 14)
        self.assertEqual(state.authority_effect, "none")

    def test_pending_proposal_is_valid_suffix_and_reserves_no_budget(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        child = child_node(spec, root)
        successor = proposal(spec, root, root_terminal, child)
        state = reduce_adaptive_records(
            spec,
            (root, child),
            (successor,),
            (),
            (root_activation,),
            (root_terminal,),
        )
        self.assertEqual(state.pending_proposals, (successor,))
        self.assertEqual(state.materialized_nodes, (root,))
        self.assertEqual(state.total_requested_wall_time_ms, 1_000)

    def test_semantic_duplicate_must_resolve_to_existing_node(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        duplicate = child_node(
            spec,
            root,
            label="duplicate",
            semantic_key=root.semantic_dedup_key,
        )
        successor = proposal(spec, root, root_terminal, duplicate)
        deduplicated = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.DEDUPLICATED,
            result=root.node_digest,
        )
        state = reduce_adaptive_records(
            spec,
            (root, duplicate),
            (successor,),
            (deduplicated,),
            (root_activation,),
            (root_terminal,),
        )
        self.assertEqual(state.materialized_nodes, (root,))

        wrong = replace(
            deduplicated,
            decision_digest="",
            disposition=AdaptiveExpansionDisposition.MATERIALIZED,
            result_node_digest=duplicate.node_digest,
        ).with_digest()
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "semantic duplicate",
        ):
            reduce_adaptive_records(
                spec,
                (root, duplicate),
                (successor,),
                (wrong,),
                (root_activation,),
                (root_terminal,),
            )

    def test_budget_exhaustion_is_derived_not_asserted(self) -> None:
        spec = exploration_spec(
            budget=exploration_budget(max_nodes=1, max_concurrent=1),
        )
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        child = child_node(spec, root)
        successor = proposal(spec, root, root_terminal, child)
        exhausted = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
            result=None,
        )
        state = reduce_adaptive_records(
            spec,
            (root, child),
            (successor,),
            (exhausted,),
            (root_activation,),
            (root_terminal,),
        )
        self.assertEqual(state.materialized_nodes, (root,))

        roomy = exploration_spec()
        roomy_root = root_node(roomy)
        roomy_activation, roomy_terminal = self.root_run(roomy, roomy_root)
        roomy_child = child_node(roomy, roomy_root)
        roomy_proposal = proposal(roomy, roomy_root, roomy_terminal, roomy_child)
        false_exhaustion = decision(
            roomy,
            roomy_proposal,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
            result=None,
        )
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "no exhausted budget",
        ):
            reduce_adaptive_records(
                roomy,
                (roomy_root, roomy_child),
                (roomy_proposal,),
                (false_exhaustion,),
                (roomy_activation,),
                (roomy_terminal,),
            )

    def test_replay_rejects_depth_one_materialization_across_handoff_boundary(
        self,
    ) -> None:
        spec = exploration_spec(
            budget=exploration_budget(
                max_nodes=4,
                max_concurrent=1,
                handoff_reserve=2,
            ),
        )
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        ordinary = child_node(spec, root, label="ordinary")
        ordinary_proposal = proposal(spec, root, root_terminal, ordinary)
        ordinary_decision = decision(
            spec,
            ordinary_proposal,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=ordinary.node_digest,
        )
        blocked = child_node(spec, root, label="blocked ordinary")
        blocked_proposal = proposal(
            spec,
            root,
            root_terminal,
            blocked,
            ordinal=1,
            previous=ordinary_proposal.proposal_digest,
        )
        forged = decision(
            spec,
            blocked_proposal,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=blocked.node_digest,
            ordinal=1,
            previous=ordinary_decision.decision_digest,
        )
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "exceeds adaptive budget",
        ):
            reduce_adaptive_records(
                spec,
                (root, ordinary, blocked),
                (ordinary_proposal, blocked_proposal),
                (ordinary_decision, forged),
                (root_activation,),
                (root_terminal,),
            )

        exhausted = replace(
            forged,
            decision_digest="",
            disposition=AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
            result_node_digest=None,
            reason_codes=("handoff_capacity_reserved",),
        ).with_digest()
        state = reduce_adaptive_records(
            spec,
            (root, ordinary, blocked),
            (ordinary_proposal, blocked_proposal),
            (ordinary_decision, exhausted),
            (root_activation,),
            (root_terminal,),
        )
        self.assertEqual(state.handoff_reserve_used, 0)
        self.assertEqual(state.handoff_reserve_source_counts, ())

        wrong_reason = replace(
            exhausted,
            decision_digest="",
            reason_codes=("max_nodes",),
        ).with_digest()
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "reasons differ from replay",
        ):
            reduce_adaptive_records(
                spec,
                (root, ordinary, blocked),
                (ordinary_proposal, blocked_proposal),
                (ordinary_decision, wrong_reason),
                (root_activation,),
                (root_terminal,),
            )

    def test_depth_policy_and_ordinal_provenance_fail_closed(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        wrong_depth = child_node(spec, root, depth=2)
        successor = proposal(spec, root, root_terminal, wrong_depth)
        with self.assertRaisesRegex(AdaptiveReplayIntegrityError, "wrong depth"):
            reduce_adaptive_records(
                spec,
                (root, wrong_depth),
                (successor,),
                (),
                (root_activation,),
                (root_terminal,),
            )

        child = child_node(spec, root)
        skipped = proposal(
            spec,
            root,
            root_terminal,
            child,
            ordinal=1,
        )
        with self.assertRaisesRegex(AdaptiveReplayIntegrityError, "ordinal chain"):
            reduce_adaptive_records(
                spec,
                (root, child),
                (skipped,),
                (),
                (root_activation,),
                (root_terminal,),
            )

        valid = proposal(spec, root, root_terminal, child)
        wrong_policy = replace(
            decision(
                spec,
                valid,
                AdaptiveExpansionDisposition.MATERIALIZED,
                result=child.node_digest,
            ),
            decision_digest="",
            coordinator_identity_digest=digest("other-policy"),
        ).with_digest()
        with self.assertRaisesRegex(AdaptiveReplayIntegrityError, "policy identity"):
            reduce_adaptive_records(
                spec,
                (root, child),
                (valid,),
                (wrong_policy,),
                (root_activation,),
                (root_terminal,),
            )

    def test_activation_and_checked_proposal_bind_exact_terminals(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        child = child_node(spec, root)
        successor = proposal(spec, root, root_terminal, child)
        expansion = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=child.node_digest,
        )
        missing_prerequisite = activation(
            spec,
            child,
            ordinal=1,
            previous=root_activation.activation_digest,
            campaign=digest("child-campaign"),
        )
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "exactly cover prerequisites",
        ):
            reduce_adaptive_records(
                spec,
                (root, child),
                (successor,),
                (expansion,),
                (root_activation, missing_prerequisite),
                (root_terminal,),
            )

        duplicate_campaign = activation(
            spec,
            child,
            ordinal=1,
            previous=root_activation.activation_digest,
            campaign=root_activation.node_campaign_digest,
            prerequisites=(
                AdaptivePrerequisiteTerminal(
                    node_digest=root.node_digest,
                    campaign_digest=root_activation.node_campaign_digest,
                    campaign_terminal_digest=root_terminal.campaign_terminal_digest,
                ),
            ),
        )
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "campaign is bound to multiple nodes",
        ):
            reduce_adaptive_records(
                spec,
                (root, child),
                (successor,),
                (expansion,),
                (root_activation, duplicate_campaign),
                (root_terminal,),
            )

        substituted = replace(
            successor,
            proposal_digest="",
            proposer_step_terminal_digest=digest("substituted-step"),
        ).with_digest()
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "provenance differs",
        ):
            reduce_adaptive_records(
                spec,
                (root, child),
                (substituted,),
                (),
                (root_activation,),
                (root_terminal,),
            )

    def test_terminal_counters_and_pending_fanout_obey_frozen_budgets(self) -> None:
        spec = exploration_spec(
            budget=exploration_budget(max_children=1),
        )
        root = root_node(spec)
        root_activation, root_terminal = self.root_run(spec, root)
        oversized = replace(
            root_terminal,
            terminal_digest="",
            actual_tool_calls=root.requested_budget.max_tool_calls + 1,
        ).with_digest()
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "exceeds its requested node budget",
        ):
            reduce_adaptive_records(
                spec,
                (root,),
                (),
                (),
                (root_activation,),
                (oversized,),
            )
        failed_oversized = replace(
            oversized,
            terminal_digest="",
            disposition=AdaptiveNodeTerminalDisposition.FAILED,
        ).with_digest()
        failed_state = reduce_adaptive_records(
            spec,
            (root,),
            (),
            (),
            (root_activation,),
            (failed_oversized,),
        )
        self.assertEqual(
            failed_state.total_actual_tool_calls,
            root.requested_budget.max_tool_calls + 1,
        )

        first_child = child_node(spec, root, label="first")
        second_child = child_node(spec, root, label="second")
        first = proposal(spec, root, root_terminal, first_child)
        second = proposal(
            spec,
            root,
            root_terminal,
            second_child,
            ordinal=1,
            previous=first.proposal_digest,
        )
        with self.assertRaisesRegex(
            AdaptiveReplayIntegrityError,
            "too many pending successors",
        ):
            reduce_adaptive_records(
                spec,
                (root, first_child, second_child),
                (first, second),
                (),
                (root_activation,),
                (root_terminal,),
            )

    def test_exactly_one_root_and_one_decision_per_proposal(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        second_root = replace(
            root,
            node_digest="",
            semantic_dedup_key=digest("second-root"),
            display_label="Second root",
        ).with_digest()
        with self.assertRaisesRegex(AdaptiveReplayIntegrityError, "exactly one root"):
            reduce_adaptive_records(spec, (root, second_root), (), (), (), ())

        root_activation, root_terminal = self.root_run(spec, root)
        child = child_node(spec, root)
        successor = proposal(spec, root, root_terminal, child)
        first = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=child.node_digest,
        )
        second = replace(
            first,
            decision_digest="",
            reason_codes=("fixture-second",),
        ).with_digest()
        with self.assertRaisesRegex(AdaptiveReplayIntegrityError, "ordinal chain"):
            reduce_adaptive_records(
                spec,
                (root, child),
                (successor,),
                (first, second),
                (root_activation,),
                (root_terminal,),
            )


class AdaptiveJournalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "adaptive.sqlite3"
        self.ledger = SQLiteLedger(self.path)
        self.addCleanup(self.ledger.close)
        self.journal = AdaptiveJournal(self.ledger)

    def test_append_pending_resume_complete_and_reopen(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        self.assertEqual(self.journal.append_exploration(spec), spec)
        self.assertEqual(self.journal.append_exploration(spec), spec)
        self.assertEqual(self.journal.append_node(root), root)
        self.assertEqual(self.journal.append_node(root), root)

        root_activation = activation(
            spec,
            root,
            ordinal=0,
            previous=None,
            campaign=digest("root-campaign"),
        )
        self.journal.append_activation(root_activation)
        root_terminal = terminal(
            spec,
            root,
            root_activation,
            ordinal=0,
            previous=None,
            campaign_terminal=digest("root-campaign-terminal"),
            step=digest("root-step-terminal"),
            packet=digest("root-packet"),
            check=digest("root-check"),
            output=digest("root-output"),
        )
        self.journal.append_node_terminal(root_terminal)

        child = child_node(spec, root)
        self.journal.append_node(child)
        successor = proposal(spec, root, root_terminal, child)
        self.journal.append_proposal(successor)
        self.journal.append_proposal(successor)
        pending = self.journal.resume(spec.exploration_digest)
        self.assertEqual(pending.pending_proposals, (successor,))

        expansion = decision(
            spec,
            successor,
            AdaptiveExpansionDisposition.MATERIALIZED,
            result=child.node_digest,
        )
        self.journal.append_decision(expansion)
        child_activation = activation(
            spec,
            child,
            ordinal=1,
            previous=root_activation.activation_digest,
            campaign=digest("child-campaign"),
            prerequisites=(
                AdaptivePrerequisiteTerminal(
                    node_digest=root.node_digest,
                    campaign_digest=root_activation.node_campaign_digest,
                    campaign_terminal_digest=root_terminal.campaign_terminal_digest,
                ),
            ),
        )
        self.journal.append_activation(child_activation)
        child_terminal = terminal(
            spec,
            child,
            child_activation,
            ordinal=1,
            previous=root_terminal.terminal_digest,
            campaign_terminal=digest("child-campaign-terminal"),
            step=digest("child-step-terminal"),
            packet=digest("child-packet"),
            check=digest("child-check"),
            output=digest("child-output"),
        )
        self.journal.append_node_terminal(child_terminal)
        state = self.journal.resume(spec.exploration_digest)
        self.assertEqual(len(state.materialized_nodes), 2)
        self.assertEqual(state.active_node_digests, ())
        self.assertEqual(self.journal.load_node(child.node_digest), child)
        self.assertEqual(
            self.journal.load_node_terminal(child_terminal.terminal_digest),
            child_terminal,
        )

        self.ledger.close()
        reopened = SQLiteLedger(self.path)
        self.addCleanup(reopened.close)
        self.ledger = reopened
        self.journal = AdaptiveJournal(reopened)
        replayed = self.journal.resume(spec.exploration_digest)
        self.assertEqual(replayed, state)

    def test_journal_rejects_invalid_append_without_durable_record(self) -> None:
        spec = exploration_spec()
        root = root_node(spec)
        self.journal.append_exploration(spec)
        self.journal.append_node(root)
        root_activation = activation(
            spec,
            root,
            ordinal=0,
            previous=None,
            campaign=digest("root-campaign"),
        )
        wrong = replace(
            root_activation,
            activation_digest="",
            ordinal=1,
        ).with_digest()
        before = len(self.ledger.records())
        with self.assertRaisesRegex(AdaptiveReplayIntegrityError, "ordinal chain"):
            self.journal.append_activation(wrong)
        self.assertEqual(len(self.ledger.records()), before)


if __name__ == "__main__":
    unittest.main()
