from __future__ import annotations

import unittest

from proofgraph_research.adaptive import (
    AdaptiveExpansionDisposition,
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
)
from proofgraph_research.adaptive_node_campaign import (
    AdaptiveCodexNodeCampaignFactory,
)
from proofgraph_research.adaptive_runtime import (
    AdaptiveRuntimeError,
    adaptive_semantic_dedup_key,
)

from tests import test_research_adaptive_distributed as distributed_fixtures
from tests import test_research_adaptive_node_campaign as campaign_fixtures


class AdaptiveNodeCampaignAdversarialTests(unittest.TestCase):
    """Regressions at the concrete campaign/adaptive-fleet seam."""

    def _campaign_harness(self):  # type: ignore[no-untyped-def]
        harness = campaign_fixtures.AdaptiveNodeCampaignTests(methodName="runTest")
        harness.setUp()

        def cleanup() -> None:
            harness.doCleanups()

        self.addCleanup(cleanup)
        return harness

    def _distributed_harness(self):  # type: ignore[no-untyped-def]
        harness = distributed_fixtures.AdaptiveDistributedFleetTests(
            methodName="runTest"
        )
        harness.setUp()

        def cleanup() -> None:
            harness.tearDown()
            harness.doCleanups()

        self.addCleanup(cleanup)
        return harness

    def test_active_campaign_rejects_changed_sandbox_execution_profile(self) -> None:
        """An activation must not silently replay as a different action."""

        harness = self._campaign_harness()
        activated = harness.coordinator.activate_ready(
            harness.spec.exploration_digest,
            harness.factory,
        )
        self.assertEqual(len(activated), 1)
        original_action = activated[0].slot.adapter.action

        changed_factory = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=harness.adaptive_journal,
            research_journal=harness.research_journal,
            toolchain=harness.factory.toolchain,
            worker_identity_digest=harness.worker_identity,
            checker_implementation_identity_digest=harness.checker_implementation,
            sandbox_policy_digest=campaign_fixtures.digest(
                "changed-adaptive-sandbox-policy"
            ),
            execution_implementation_identity_digest=(
                harness.factory.execution_implementation_identity_digest
            ),
        )
        changed = changed_factory.materialize_with_context(harness.root_node, ())
        self.assertNotEqual(
            activated[0].slot.campaign_digest,
            changed.slot.campaign_digest,
        )
        self.assertNotEqual(
            original_action.binding.action_digest,
            changed.action.binding.action_digest,
        )

        # The exact execution profile is an initial-graph observation, so a
        # restart reconstructing another sandbox also reconstructs another
        # campaign and must fail closed against the durable activation.
        with self.assertRaises(AdaptiveRuntimeError):
            harness.coordinator.runnable_slots(
                harness.spec.exploration_digest,
                changed_factory,
            )

    def test_budget_denied_local_sibling_does_not_abort_dependent_projection(
        self,
    ) -> None:
        """An inert critic may prune dependants, but cannot crash the tick."""

        harness = self._distributed_harness()
        projector = distributed_fixtures._OrderedDependencyProjector(
            harness.node_budget
        )
        harness._use_projector(projector)

        # The root consumes the complete node inventory.  Its first projected
        # critic is therefore recorded as budget-exhausted, while the repair
        # and join depend on that now-inert packet-local sibling.
        spec = AdaptiveExplorationSpec(
            root_question_digest=harness.root_question_digest,
            coordinator_policy_digest=harness.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=1,
                max_depth=5,
                max_children_per_node=4,
                max_concurrent_nodes=1,
                max_total_requested_wall_time_ms=(
                    harness.node_budget.max_wall_time_ms
                ),
                max_total_requested_tool_calls=(
                    harness.node_budget.max_tool_calls
                ),
                max_total_requested_search_events=(
                    harness.node_budget.max_search_events
                ),
                max_total_requested_output_bytes=(
                    harness.node_budget.max_output_bytes
                ),
            ),
        ).with_digest()
        objective = "Establish a checked adaptive root analysis."
        expected = "Return one checked root research packet."
        root = AdaptiveNodeSpec(
            exploration_digest=spec.exploration_digest,
            root_node_digest=None,
            parent_node_digests=(),
            dependency_node_digests=(),
            depth=0,
            semantic_dedup_key=adaptive_semantic_dedup_key(
                kind=AdaptiveNodeKind.ROOT,
                objective=objective,
                expected_output=expected,
                prerequisite_node_digests=(),
                checker_capability="durable-check",
                checker_identity_digest=distributed_fixtures.digest(
                    "durable-checker"
                ),
                coordinator_policy_digest=harness.policy.identity_digest,
            ),
            objective=objective,
            display_label="Root",
            kind=AdaptiveNodeKind.ROOT,
            expected_output=expected,
            checker_capability="durable-check",
            checker_identity_digest=distributed_fixtures.digest(
                "durable-checker"
            ),
            priority=1_000,
            requested_budget=harness.node_budget,
        ).with_digest()
        harness.adaptive_coordinator.initialize(spec, root)

        harness.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(harness._complete_pending()), 1)

        # Closing the root must be a total, replayable operation even though
        # later local intents refer to a sibling that policy did not admit.
        closed = harness.dynamic_fleet.tick(spec.exploration_digest)
        state = harness.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(len(closed.recorded_terminals), 1)
        self.assertGreaterEqual(len(state.decisions), 1)
        self.assertIs(
            state.decisions[0].disposition,
            AdaptiveExpansionDisposition.BUDGET_EXHAUSTED,
        )
        self.assertEqual(state.materialized_nodes, (root,))


if __name__ == "__main__":
    unittest.main()
