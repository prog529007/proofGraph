from __future__ import annotations

from dataclasses import replace
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import ResearchNodeTelemetry, wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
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
    AdaptiveNodeTerminalDisposition,
)
from proofgraph_research.adaptive_distributed import (
    AdaptiveCampaignOutcome,
    AdaptiveDistributedError,
    AdaptiveProjectedSuccessor,
    ExperimentalAdaptiveDistributedFleet,
)
from proofgraph_research.adaptive_runtime import (
    AdaptiveExpansionPolicy,
    AdaptiveExplorationCoordinator,
    AdaptiveRuntimeError,
    adaptive_semantic_dedup_key,
)
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.distributed_campaign_fleet import (
    DistributedCampaignSlot,
    ExperimentalDistributedCampaignFleet,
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
from proofgraph_research.distributed_static import StaticWorkerEnrollment
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    RawResearchCheckOutcome,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    bind_check_outcome,
)

from tests import test_research_experimental_sqlite_broker as broker_fixtures


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _OneActionAdapter(broker_fixtures.DurableFixtureAdapter):
    def __init__(self, fixture) -> None:  # type: ignore[no-untyped-def]
        self.fixture = fixture

    def propose_actions(  # type: ignore[no-untyped-def]
        self,
        state,
        resolved_observations,
    ):
        del resolved_observations
        return (
            self.fixture._action(
                frontier_digest=state.frontier_digest,
                include_new_inputs=True,
            ),
        )


class _NodeFactory:
    def __init__(
        self,
        journal: ResearchJournal,
        store: FilesystemContentAddressedStore,
        root_question_digest: str,
        adapter: _OneActionAdapter,
    ) -> None:
        self.journal = journal
        self.store = store
        self.root_question_digest = root_question_digest
        self.adapter = adapter

    def materialize(self, node, prerequisites):  # type: ignore[no-untyped-def]
        context = canonical_json_bytes(
            {
                "node": node.to_dict(),
                "prerequisites": [item.to_dict() for item in prerequisites],
            }
        )
        context_digest = self.store.put(context)
        initial = ResearchInitialGraph(
            root_question_digest=self.root_question_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(context_digest,),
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


class _SiblingProjector:
    identity_digest = digest("adaptive-sibling-projector-v1")

    def __init__(self, budget: AdaptiveNodeBudget) -> None:
        self.budget = budget
        self.calls: list[str] = []

    def project(self, node, result):  # type: ignore[no-untyped-def]
        self.calls.append(node.node_digest)
        successors = ()
        if node.kind is AdaptiveNodeKind.ROOT:
            successors = (
                AdaptiveProjectedSuccessor(
                    ordinal=0,
                    kind=AdaptiveNodeKind.ALTERNATIVE,
                    objective="Investigate the first independent proof route.",
                    display_label="Route A",
                    expected_output="Return a checked dossier for route A.",
                    checker_capability="durable-check",
                    checker_identity_digest=digest("durable-checker"),
                    priority=800,
                    requested_budget=self.budget,
                    rationale=(
                        "The checked root result requests an independent route A."
                    ),
                ),
                AdaptiveProjectedSuccessor(
                    ordinal=1,
                    kind=AdaptiveNodeKind.COUNTEREXAMPLE,
                    objective="Investigate the second independent proof route.",
                    display_label="Route B",
                    expected_output="Return a checked dossier for route B.",
                    checker_capability="durable-check",
                    checker_identity_digest=digest("durable-checker"),
                    priority=700,
                    requested_budget=self.budget,
                    rationale=(
                        "The checked root result requests an independent route B."
                    ),
                ),
            )
        return AdaptiveCampaignOutcome(
            projector_identity_digest=self.identity_digest,
            node_digest=node.node_digest,
            campaign_digest=result.spec.campaign_digest,
            campaign_terminal_digest=result.terminal.campaign_terminal_digest,
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
            checked_packet_digest=sha256_digest(b"durable-candidate"),
            successors=successors,
        )


class _FailureAwareSiblingProjector(_SiblingProjector):
    identity_digest = digest("adaptive-failure-aware-sibling-projector-v1")

    def project(self, node, result):  # type: ignore[no-untyped-def]
        if result.journal_state.failed_steps:
            self.calls.append(node.node_digest)
            return AdaptiveCampaignOutcome(
                projector_identity_digest=self.identity_digest,
                node_digest=node.node_digest,
                campaign_digest=result.spec.campaign_digest,
                campaign_terminal_digest=result.terminal.campaign_terminal_digest,
                disposition=AdaptiveNodeTerminalDisposition.FAILED,
                checked_packet_digest=None,
                successors=(),
            )
        return super().project(node, result)


class _OrderedDependencyProjector:
    """Translate three packet-local intents into exact declaration-order nodes."""

    identity_digest = digest("adaptive-ordered-dependency-projector-v1")

    def __init__(self, budget: AdaptiveNodeBudget) -> None:
        self.budget = budget
        self.coordinator_policy_digest: str | None = None
        self.calls: list[str] = []

    def bind_policy(self, coordinator_policy_digest: str) -> None:
        self.coordinator_policy_digest = coordinator_policy_digest

    def _node(
        self,
        source: AdaptiveNodeSpec,
        successor: AdaptiveProjectedSuccessor,
        dependency_depths: dict[str, int],
    ) -> AdaptiveNodeSpec:
        if self.coordinator_policy_digest is None:
            raise RuntimeError("ordered dependency projector is not policy-bound")
        parents = (source.node_digest,)
        references = tuple(
            sorted({source.node_digest, *successor.dependency_node_digests})
        )
        depths = {source.node_digest: source.depth, **dependency_depths}
        return AdaptiveNodeSpec(
            exploration_digest=source.exploration_digest,
            root_node_digest=source.node_digest,
            parent_node_digests=parents,
            dependency_node_digests=successor.dependency_node_digests,
            depth=1 + max(depths[item] for item in references),
            semantic_dedup_key=adaptive_semantic_dedup_key(
                kind=successor.kind,
                objective=successor.objective,
                expected_output=successor.expected_output,
                prerequisite_node_digests=references,
                checker_capability=successor.checker_capability,
                checker_identity_digest=successor.checker_identity_digest,
                coordinator_policy_digest=self.coordinator_policy_digest,
            ),
            objective=successor.objective,
            display_label=successor.display_label,
            kind=successor.kind,
            expected_output=successor.expected_output,
            checker_capability=successor.checker_capability,
            checker_identity_digest=successor.checker_identity_digest,
            priority=successor.priority,
            requested_budget=successor.requested_budget,
        ).with_digest()

    def project(self, node, result):  # type: ignore[no-untyped-def]
        self.calls.append(node.node_digest)
        successors: tuple[AdaptiveProjectedSuccessor, ...] = ()
        if node.kind is AdaptiveNodeKind.ROOT:
            critic = AdaptiveProjectedSuccessor(
                ordinal=0,
                kind=AdaptiveNodeKind.VERIFY,
                objective="Critically test the root argument and isolate one gap.",
                display_label="Critic",
                expected_output=(
                    "Return a checked critique with an exact repair target."
                ),
                checker_capability="durable-check",
                checker_identity_digest=digest("durable-checker"),
                priority=900,
                requested_budget=self.budget,
                rationale="The root packet requests an adversarial critic pass.",
            )
            critic_node = self._node(node, critic, {})
            repair = AdaptiveProjectedSuccessor(
                ordinal=1,
                kind=AdaptiveNodeKind.REPAIR,
                objective="Repair the exact gap isolated by the critic.",
                display_label="Repair",
                expected_output="Return a checked repaired argument.",
                checker_capability="durable-check",
                checker_identity_digest=digest("durable-checker"),
                priority=800,
                requested_budget=self.budget,
                rationale="The repair is causally downstream of the local critic.",
                dependency_node_digests=(critic_node.node_digest,),
            )
            repair_node = self._node(
                node,
                repair,
                {critic_node.node_digest: critic_node.depth},
            )
            join = AdaptiveProjectedSuccessor(
                ordinal=2,
                kind=AdaptiveNodeKind.JOIN,
                objective="Synthesize the critic and repaired argument.",
                display_label="Join",
                expected_output="Return one checked synthesis of critique and repair.",
                checker_capability="durable-check",
                checker_identity_digest=digest("durable-checker"),
                priority=700,
                requested_budget=self.budget,
                rationale="The join must wait for both local predecessors.",
                dependency_node_digests=tuple(
                    sorted((critic_node.node_digest, repair_node.node_digest))
                ),
            )
            # Constructing the join here proves its packet-local references can
            # be translated before the coordinator processes the outcome.
            self._node(
                node,
                join,
                {
                    critic_node.node_digest: critic_node.depth,
                    repair_node.node_digest: repair_node.depth,
                },
            )
            successors = (critic, repair, join)
        return AdaptiveCampaignOutcome(
            projector_identity_digest=self.identity_digest,
            node_digest=node.node_digest,
            campaign_digest=result.spec.campaign_digest,
            campaign_terminal_digest=result.terminal.campaign_terminal_digest,
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
            checked_packet_digest=sha256_digest(b"durable-candidate"),
            successors=successors,
        )


class AdaptiveDistributedFleetTests(unittest.TestCase):
    OPERATOR_TOKEN = "O" * 64

    def setUp(self) -> None:
        self.fixture = broker_fixtures.ExperimentalSQLiteBrokerTests(
            methodName="runTest"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.ledger_path = self.fixture.root / "adaptive-journal.sqlite3"
        self.ledger = SQLiteLedger(self.ledger_path)
        self.addCleanup(self.ledger.close)
        self.root_question_digest = digest("adaptive-distributed-question")
        self.node_budget = AdaptiveNodeBudget(
            max_wall_time_ms=10_000,
            max_tool_calls=100,
            max_search_events=20,
            max_output_bytes=100_000,
        )
        self.projector = _SiblingProjector(self.node_budget)
        self.policy = AdaptiveExpansionPolicy(
            outcome_projection_identity_digest=self.projector.identity_digest,
        )
        self.adapter = _OneActionAdapter(self.fixture)
        self.controls: list[ExperimentalDistributedControlPlane] = []
        self.fences: list[CoordinatorFence] = []
        self.fence = self._new_fence()
        (
            self.adaptive_coordinator,
            self.factory,
            self.distributed_coordinator,
            self.control,
            self.dynamic_fleet,
        ) = self._runtime(self.fence, self.projector)

    def tearDown(self) -> None:
        for control in reversed(self.controls):
            control.close()
        for fence in reversed(self.fences):
            fence.close()

    def _new_fence(self) -> CoordinatorFence:
        fence = CoordinatorFence.acquire(self.fixture.root / "adaptive-fence")
        self.fences.append(fence)
        return fence

    def _runtime(self, fence, projector):  # type: ignore[no-untyped-def]
        research_journal = ResearchJournal(self.ledger, self.fixture.store)
        adaptive_coordinator = AdaptiveExplorationCoordinator(
            AdaptiveJournal(self.ledger),
            research_journal,
            self.policy,
        )
        factory = _NodeFactory(
            research_journal,
            self.fixture.store,
            self.root_question_digest,
            self.adapter,
        )
        distributed_coordinator = FencedDistributedResearchCoordinator(
            ExperimentalDistributedResearchCoordinator(
                ResearchCampaignRunner(
                    research_journal,
                    broker_fixtures.UnusedAttemptExecutor(),
                ),
                self.fixture.broker,
            ),
            fence,
        )
        credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="operator",
                scopes=tuple(sorted(CONTROL_SCOPES)),
            ),
            self.OPERATOR_TOKEN,
        )
        control = ExperimentalDistributedControlPlane(
            coordinator_id="adaptive-coordinator",
            fence=fence,
            operator_credentials=(credential,),
            static_enrollments=(
                StaticWorkerEnrollment(
                    principal_id="adaptive-worker",
                    bootstrap_manifest_digest=digest("adaptive-worker-bootstrap"),
                    client_certificate_digest=digest("adaptive-worker-certificate"),
                    capabilities=(
                        (
                            self.fixture.action.binding.worker_identity_digest,
                            self.fixture.action.binding.checker_identity_digest,
                        ),
                    ),
                ),
            ),
            static_worker_credentials={"adaptive-worker": "S" * 64},
            campaign_digests=(),
            database_path=self.fixture.database,
        )
        self.controls.append(control)
        dynamic_fleet = ExperimentalAdaptiveDistributedFleet(
            adaptive_coordinator,
            factory,
            distributed_coordinator,
            control,
            projector,
        )
        return (
            adaptive_coordinator,
            factory,
            distributed_coordinator,
            control,
            dynamic_fleet,
        )

    def _exploration(self):  # type: ignore[no-untyped-def]
        spec = AdaptiveExplorationSpec(
            root_question_digest=self.root_question_digest,
            coordinator_policy_digest=self.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=10,
                max_depth=5,
                max_children_per_node=4,
                max_concurrent_nodes=2,
                max_total_requested_wall_time_ms=100_000,
                max_total_requested_tool_calls=1_000,
                max_total_requested_search_events=200,
                max_total_requested_output_bytes=1_000_000,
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
                checker_identity_digest=digest("durable-checker"),
                coordinator_policy_digest=self.policy.identity_digest,
            ),
            objective=objective,
            display_label="Root",
            kind=AdaptiveNodeKind.ROOT,
            expected_output=expected,
            checker_capability="durable-check",
            checker_identity_digest=digest("durable-checker"),
            priority=1_000,
            requested_budget=self.node_budget,
        ).with_digest()
        self.adaptive_coordinator.initialize(spec, root)
        return spec, root

    def _complete_pending(self) -> tuple[str, ...]:
        completed: list[str] = []
        index = 0
        while True:
            lease = self.fixture.broker.claim_durable_controlled(
                "adaptive-worker",
                f"adaptive-worker-{index}",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
                coordinator_id="adaptive-coordinator",
                coordinator_epoch=self.fence.epoch.epoch,
            )
            if lease is None:
                break
            self.fixture.broker.complete(
                lease,
                self.fixture._attempt(lease.action),
            )
            completed.append(lease.work.work_digest)
            index += 1
        return tuple(completed)

    def _partially_unmeasured_tool_limit_attempt(
        self,
        action,  # type: ignore[no-untyped-def]
        *,
        verdict: ResearchCheckVerdict,
    ) -> CheckedResearchAttempt:
        """Retain measured wall/search while the tool counter is unavailable."""

        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"durable-candidate"),),
        )
        checked_outputs = (
            (submission.outputs[0].payload_digest,)
            if verdict is ResearchCheckVerdict.VALID_CANDIDATE
            else ()
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                verdict,
                checked_outputs,
                ("resource-budget-tool-calls",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "resource-budget:tool_calls",
            "partially_measured_budget_exceeded",
            5,
            None,
            None,
            3,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)

    def _use_projector(self, projector) -> None:  # type: ignore[no-untyped-def]
        self.control.close()
        self.projector = projector
        self.policy = AdaptiveExpansionPolicy(
            outcome_projection_identity_digest=projector.identity_digest,
        )
        if type(projector) is _OrderedDependencyProjector:
            projector.bind_policy(self.policy.identity_digest)
        (
            self.adaptive_coordinator,
            self.factory,
            self.distributed_coordinator,
            self.control,
            self.dynamic_fleet,
        ) = self._runtime(self.fence, projector)

    def _restart(self):  # type: ignore[no-untyped-def]
        self.control.close()
        self.fence.close()
        self.ledger.close()
        self.ledger = SQLiteLedger(self.ledger_path)
        self.addCleanup(self.ledger.close)
        self.fence = self._new_fence()
        projector = type(self.projector)(self.node_budget)
        if type(projector) is _OrderedDependencyProjector:
            projector.bind_policy(self.policy.identity_digest)
        runtime = self._runtime(self.fence, projector)
        (
            self.adaptive_coordinator,
            self.factory,
            self.distributed_coordinator,
            self.control,
            self.dynamic_fleet,
        ) = runtime
        return projector

    def test_root_materializes_two_registered_published_siblings_and_restarts(
        self,
    ) -> None:
        spec, root = self._exploration()
        root_opened = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(root_opened.authority_effect, "none")
        self.assertFalse(root_opened.closure_created)
        self.assertFalse(root_opened.authoritative_status_created)
        self.assertEqual(len(root_opened.activated_before_tick), 1)
        self.assertIsNotNone(root_opened.fleet_tick)
        if root_opened.fleet_tick is None:  # pragma: no cover
            self.fail("root campaign did not produce a fleet tick")
        self.assertEqual(len(root_opened.fleet_tick.published), 1)
        root_campaign = root_opened.registered_campaign_digests[0]
        self.assertTrue(self.control.campaign_may_claim(root_campaign))
        self.assertEqual(self.control.snapshot().campaign_count, 1)

        self.assertEqual(len(self._complete_pending()), 1)
        root_closed = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(root_closed.recorded_terminals), 1)
        self.assertEqual(
            root_closed.recorded_terminals[0].node_digest,
            root.node_digest,
        )
        self.assertEqual(len(root_closed.ensured_successor_proposals), 2)
        self.assertEqual(len(root_closed.resolved_after_tick), 2)
        self.assertEqual(len(root_closed.activated_after_tick), 2)
        self.assertEqual(self.control.snapshot().campaign_count, 1)

        siblings_opened = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(siblings_opened.fleet_tick)
        if siblings_opened.fleet_tick is None:  # pragma: no cover
            self.fail("sibling campaigns did not produce a fleet tick")
        self.assertEqual(len(siblings_opened.fleet_tick.published), 2)
        sibling_campaigns = tuple(
            item.campaign_digest for item in siblings_opened.fleet_tick.published
        )
        self.assertEqual(
            sibling_campaigns,
            siblings_opened.registered_campaign_digests,
        )
        self.assertEqual(self.control.snapshot().campaign_count, 3)

        exact_retry = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(exact_retry.fleet_tick)
        if exact_retry.fleet_tick is None:  # pragma: no cover
            self.fail("exact retry did not reconstruct the child fleet")
        self.assertEqual(
            exact_retry.fleet_tick.published,
            siblings_opened.fleet_tick.published,
        )
        # Historical terminals are replayed once per coordinator process to
        # repair crash seams, not on every hot polling tick.
        self.assertEqual(self.projector.calls, [root.node_digest])
        state_before_restart = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        projector = self._restart()
        restarted = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(restarted.fleet_tick)
        if restarted.fleet_tick is None:  # pragma: no cover
            self.fail("restart did not reconstruct the child fleet")
        self.assertEqual(
            restarted.fleet_tick.published,
            siblings_opened.fleet_tick.published,
        )
        self.assertEqual(self.control.snapshot().campaign_count, 3)
        self.assertEqual(
            self.adaptive_coordinator.adaptive_journal.resume(
                spec.exploration_digest
            ),
            state_before_restart,
        )
        self.assertEqual(projector.calls, [root.node_digest])

    def test_recorded_terminal_replays_projector_after_proposal_crash(self) -> None:
        spec, root = self._exploration()
        self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(self._complete_pending()), 1)
        active = self.adaptive_coordinator.runnable_slots(
            spec.exploration_digest,
            self.factory,
        )
        settled = ExperimentalDistributedCampaignFleet(
            self.distributed_coordinator,
            tuple(item.slot for item in active),
        ).tick()
        self.assertEqual(len(settled.terminal_results), 1)
        result = settled.terminal_results[0]
        outcome = self.projector.project(root, result)
        terminal = self.adaptive_coordinator.record_campaign_result(
            spec.exploration_digest,
            root.node_digest,
            result,
            disposition=outcome.disposition,
            checked_packet_digest=outcome.checked_packet_digest,
        )
        crashed_state = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(crashed_state.node_terminals, (terminal,))
        self.assertEqual(crashed_state.proposals, ())

        projector = self._restart()
        recovered = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNone(recovered.fleet_tick)
        self.assertEqual(len(recovered.projected_outcomes), 1)
        self.assertEqual(len(recovered.ensured_successor_proposals), 2)
        self.assertEqual(len(recovered.resolved_after_tick), 2)
        self.assertEqual(len(recovered.activated_after_tick), 2)
        self.assertEqual(projector.calls, [root.node_digest])

        siblings = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(siblings.fleet_tick)
        if siblings.fleet_tick is None:  # pragma: no cover
            self.fail("recovered sibling campaigns were not scheduled")
        self.assertEqual(len(siblings.fleet_tick.published), 2)
        final = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(len(final.proposals), 2)
        self.assertEqual(len(final.decisions), 2)
        self.assertEqual(len(final.activations), 3)

    def test_same_process_retry_repairs_successor_ensure_failure(self) -> None:
        spec, root = self._exploration()
        self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(self._complete_pending()), 1)

        with mock.patch.object(
            self.dynamic_fleet,
            "_ensure_successors",
            side_effect=AdaptiveDistributedError("synthetic ensure interruption"),
        ):
            with self.assertRaisesRegex(
                AdaptiveDistributedError,
                "synthetic ensure interruption",
            ):
                self.dynamic_fleet.tick(spec.exploration_digest)

        interrupted = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(
            tuple(item.node_digest for item in interrupted.node_terminals),
            (root.node_digest,),
        )
        self.assertEqual(interrupted.proposals, ())

        repaired = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(repaired.projected_outcomes), 1)
        self.assertEqual(len(repaired.ensured_successor_proposals), 2)
        final = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(len(final.proposals), 2)

    def test_admission_closing_during_tick_retains_only_pending_successors(
        self,
    ) -> None:
        spec, root = self._exploration()
        opened = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(opened.fleet_tick)
        self.assertEqual(len(self._complete_pending()), 1)

        observed_gate_states: list[bool] = []

        def admission_open() -> bool:
            # The tick begins inside the admission window. Importing and
            # recording the completed root flips this exact predicate while
            # the same tick is still in progress, modeling a wall deadline
            # crossed between fleet reconciliation and successor scheduling.
            state = self.adaptive_coordinator.adaptive_journal.resume(
                spec.exploration_digest
            )
            allowed = not state.node_terminals
            observed_gate_states.append(allowed)
            return allowed

        closed = self.dynamic_fleet.tick(
            spec.exploration_digest,
            admission_open=admission_open,
        )
        self.assertEqual(len(closed.recorded_terminals), 1)
        self.assertEqual(closed.recorded_terminals[0].node_digest, root.node_digest)
        self.assertEqual(len(closed.ensured_successor_proposals), 2)
        self.assertEqual(closed.resolved_after_tick, ())
        self.assertEqual(closed.activated_after_tick, ())
        self.assertIn(True, observed_gate_states)
        self.assertIn(False, observed_gate_states)

        retained = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(len(retained.materialized_nodes), 1)
        self.assertEqual(len(retained.activations), 1)
        self.assertEqual(len(retained.node_terminals), 1)
        self.assertEqual(len(retained.pending_proposals), 2)
        self.assertEqual(retained.decisions, ())

    def test_reconcile_completed_does_not_open_unstarted_campaign_decision(
        self,
    ) -> None:
        spec, root = self._exploration()
        activated = self.adaptive_coordinator.activate_ready(
            spec.exploration_digest,
            self.factory,
            max_new_activations=1,
        )
        self.assertEqual(len(activated), 1)
        self.assertEqual(activated[0].activation.node_digest, root.node_digest)
        campaign_digest = activated[0].slot.campaign_digest
        before = self.factory.journal.resume(campaign_digest)
        self.assertEqual(before.decisions, ())
        self.assertIsNone(before.campaign_terminal)

        recorded = self.dynamic_fleet.reconcile_completed(spec.exploration_digest)
        self.assertEqual(recorded, ())

        after = self.factory.journal.resume(campaign_digest)
        self.assertEqual(after, before)
        self.assertEqual(self.control.snapshot().campaign_count, 0)
        adaptive = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(adaptive.node_terminals, ())
        self.assertEqual(self.fixture.broker.counts.pending, 0)
        self.assertEqual(self.fixture.broker.counts.completed, 0)

    def test_failed_per_counter_fallback_does_not_block_later_result(self) -> None:
        projector = _FailureAwareSiblingProjector(self.node_budget)
        self._use_projector(projector)
        spec, _root = self._exploration()

        self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(self._complete_pending()), 1)
        self.dynamic_fleet.tick(spec.exploration_digest)
        siblings_opened = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(siblings_opened.fleet_tick)
        if siblings_opened.fleet_tick is None:  # pragma: no cover
            self.fail("sibling campaigns were not published")
        self.assertEqual(len(siblings_opened.fleet_tick.published), 2)

        state = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        siblings = state.materialized_nodes[1:]
        self.assertEqual(len(siblings), 2)
        campaign_by_node = {
            item.node_digest: item.node_campaign_digest for item in state.activations
        }
        failed_campaign = campaign_by_node[siblings[0].node_digest]
        completed_campaigns: set[str] = set()
        for index in range(2):
            lease = self.fixture.broker.claim_durable_controlled(
                "adaptive-worker",
                f"adaptive-worker-tool-limit-{index}",
                self.fixture.action.binding.worker_identity_digest,
                self.fixture.action.binding.checker_identity_digest,
                coordinator_id="adaptive-coordinator",
                coordinator_epoch=self.fence.epoch.epoch,
            )
            self.assertIsNotNone(lease)
            if lease is None:  # pragma: no cover
                self.fail("sibling work was not claimable")
            attempt = (
                self._partially_unmeasured_tool_limit_attempt(
                    lease.action,
                    verdict=ResearchCheckVerdict.INVALID_CANDIDATE,
                )
                if lease.work.campaign_digest == failed_campaign
                else self.fixture._attempt(lease.action)
            )
            self.fixture.broker.complete(lease, attempt)
            completed_campaigns.add(lease.work.campaign_digest)
        self.assertEqual(
            completed_campaigns,
            {campaign_by_node[item.node_digest] for item in siblings},
        )

        closed = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(closed.recorded_terminals), 2)
        failed, later = closed.recorded_terminals
        self.assertEqual(failed.node_digest, siblings[0].node_digest)
        self.assertIs(failed.disposition, AdaptiveNodeTerminalDisposition.FAILED)
        self.assertIsNone(failed.checked_packet_digest)
        self.assertEqual(
            (
                failed.actual_wall_time_ms,
                failed.actual_tool_calls,
                failed.actual_search_events,
            ),
            (
                5,
                siblings[0].requested_budget.max_tool_calls,
                3,
            ),
        )
        self.assertEqual(later.node_digest, siblings[1].node_digest)
        self.assertIs(later.disposition, AdaptiveNodeTerminalDisposition.PROGRESS)
        self.assertEqual(
            (later.actual_tool_calls, later.actual_search_events),
            (0, 0),
        )
        replayed = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertEqual(
            tuple(item.node_digest for item in replayed.node_terminals[-2:]),
            tuple(item.node_digest for item in siblings),
        )

    def test_progress_still_requires_measured_tool_and_search_telemetry(self) -> None:
        spec, _root = self._exploration()
        self.dynamic_fleet.tick(spec.exploration_digest)
        lease = self.fixture.broker.claim_durable_controlled(
            "adaptive-worker",
            "adaptive-worker-unmeasured-progress",
            self.fixture.action.binding.worker_identity_digest,
            self.fixture.action.binding.checker_identity_digest,
            coordinator_id="adaptive-coordinator",
            coordinator_epoch=self.fence.epoch.epoch,
        )
        self.assertIsNotNone(lease)
        if lease is None:  # pragma: no cover
            self.fail("root work was not claimable")
        self.fixture.broker.complete(
            lease,
            self._partially_unmeasured_tool_limit_attempt(
                lease.action,
                verdict=ResearchCheckVerdict.VALID_CANDIDATE,
            ),
        )

        with self.assertRaisesRegex(
            AdaptiveRuntimeError,
            "adaptive full-research nodes require measured",
        ):
            self.dynamic_fleet.tick(spec.exploration_digest)

    def test_ordered_local_dependencies_materialize_wait_and_replay(self) -> None:
        projector = _OrderedDependencyProjector(self.node_budget)
        self._use_projector(projector)
        spec, root = self._exploration()

        self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(self._complete_pending()), 1)
        root_closed = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(len(root_closed.ensured_successor_proposals), 3)
        self.assertEqual(len(root_closed.resolved_after_tick), 3)
        self.assertTrue(
            all(
                item.disposition is AdaptiveExpansionDisposition.MATERIALIZED
                for item in root_closed.resolved_after_tick
            )
        )

        state = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        by_label = {item.display_label: item for item in state.materialized_nodes}
        critic = by_label["Critic"]
        repair = by_label["Repair"]
        join = by_label["Join"]
        self.assertEqual(
            tuple(item.display_label for item in state.materialized_nodes),
            ("Root", "Critic", "Repair", "Join"),
        )
        self.assertEqual(
            tuple(item.result_node_digest for item in state.decisions),
            (critic.node_digest, repair.node_digest, join.node_digest),
        )
        self.assertEqual((critic.depth, critic.dependency_node_digests), (1, ()))
        self.assertEqual(
            (repair.depth, repair.dependency_node_digests),
            (2, (critic.node_digest,)),
        )
        self.assertEqual(
            (join.depth, join.dependency_node_digests),
            (
                3,
                tuple(sorted((critic.node_digest, repair.node_digest))),
            ),
        )
        self.assertEqual(
            {item.node_digest for item in root_closed.activated_after_tick},
            {critic.node_digest},
        )

        # Reopening before the critic is published must replay the three root
        # intents exactly, without another proposal, decision, or activation.
        state_before_restart = state
        restarted_projector = self._restart()
        critic_opened = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(critic_opened.fleet_tick)
        if critic_opened.fleet_tick is None:  # pragma: no cover
            self.fail("critic was not reconstructed after restart")
        self.assertEqual(len(critic_opened.fleet_tick.published), 1)
        self.assertEqual(
            critic_opened.fleet_tick.published[0].campaign_digest,
            next(
                item.node_campaign_digest
                for item in state.activations
                if item.node_digest == critic.node_digest
            ),
        )
        self.assertEqual(
            self.adaptive_coordinator.adaptive_journal.resume(
                spec.exploration_digest
            ),
            state_before_restart,
        )
        self.assertEqual(restarted_projector.calls, [root.node_digest])

        self.assertEqual(len(self._complete_pending()), 1)
        critic_closed = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(
            {item.node_digest for item in critic_closed.recorded_terminals},
            {critic.node_digest},
        )
        self.assertEqual(
            {item.node_digest for item in critic_closed.activated_after_tick},
            {repair.node_digest},
        )
        after_critic = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self.assertNotIn(
            join.node_digest,
            {item.node_digest for item in after_critic.activations},
        )

        repair_opened = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(repair_opened.fleet_tick)
        if repair_opened.fleet_tick is None:  # pragma: no cover
            self.fail("repair was not scheduled after the critic terminal")
        self.assertEqual(len(repair_opened.fleet_tick.published), 1)
        self.assertEqual(len(self._complete_pending()), 1)
        repair_closed = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertEqual(
            {item.node_digest for item in repair_closed.recorded_terminals},
            {repair.node_digest},
        )
        self.assertEqual(
            {item.node_digest for item in repair_closed.activated_after_tick},
            {join.node_digest},
        )
        join_activation = repair_closed.activated_after_tick[0]
        self.assertEqual(
            tuple(
                item.node_digest
                for item in join_activation.prerequisite_terminals
            ),
            tuple(sorted((root.node_digest, critic.node_digest, repair.node_digest))),
        )

        # A second real reopen at the deepest waiting seam reconstructs only
        # the join campaign and leaves the adaptive DAG byte-for-byte stable.
        before_join_restart = self.adaptive_coordinator.adaptive_journal.resume(
            spec.exploration_digest
        )
        self._restart()
        join_opened = self.dynamic_fleet.tick(spec.exploration_digest)
        self.assertIsNotNone(join_opened.fleet_tick)
        if join_opened.fleet_tick is None:  # pragma: no cover
            self.fail("join was not reconstructed after restart")
        self.assertEqual(len(join_opened.fleet_tick.published), 1)
        self.assertEqual(
            join_opened.fleet_tick.published[0].campaign_digest,
            join_activation.node_campaign_digest,
        )
        self.assertEqual(
            self.adaptive_coordinator.adaptive_journal.resume(
                spec.exploration_digest
            ),
            before_join_restart,
        )

    def test_projected_records_are_strict_and_authority_inert(self) -> None:
        successor = AdaptiveProjectedSuccessor(
            ordinal=0,
            kind=AdaptiveNodeKind.DEEPEN,
            objective="Deepen the checked route.",
            display_label="Deepen",
            expected_output="Return a checked deeper dossier.",
            checker_capability="durable-check",
            checker_identity_digest=digest("durable-checker"),
            priority=500,
            requested_budget=self.node_budget,
            rationale="The checked packet exposes a precise missing lemma.",
        )
        outcome = AdaptiveCampaignOutcome(
            projector_identity_digest=self.projector.identity_digest,
            node_digest=digest("strict-node"),
            campaign_digest=digest("strict-campaign"),
            campaign_terminal_digest=digest("strict-terminal"),
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS,
            checked_packet_digest=digest("strict-packet"),
            successors=(successor,),
        )
        self.assertEqual(outcome.authority_effect, "none")
        with self.assertRaises(AdaptiveDistributedError):
            replace(outcome, authority_effect="proof")
        with self.assertRaises(AdaptiveDistributedError):
            replace(outcome, successors=(replace(successor, ordinal=1),))
        retry = replace(successor, kind=AdaptiveNodeKind.CONTINUE_RESEARCH, operational_retry=True)
        failed = replace(outcome, disposition=AdaptiveNodeTerminalDisposition.FAILED,
            checked_packet_digest=None, successors=(retry,))
        self.assertEqual(failed.authority_effect, "none")
        for changes in ({"successors": (successor,)},
                        {"successors": (retry, replace(retry, ordinal=1))},
                        {"disposition": AdaptiveNodeTerminalDisposition.BLOCKED}):
            with self.subTest(changes=changes), self.assertRaises(AdaptiveDistributedError):
                replace(failed, **changes)
        with self.assertRaises(AdaptiveDistributedError):
            replace(outcome, successors=(retry,))


if __name__ == "__main__":
    unittest.main()
