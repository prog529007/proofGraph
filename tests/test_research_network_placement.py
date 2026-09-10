from dataclasses import replace
import json
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.adaptive import ADAPTIVE_RETRY_PROPOSAL_PROFILE, AdaptiveNodeKind
from proofgraph_research.adaptive_codex_worker import AdaptiveCodexWorkerBoundary
from proofgraph_research.adaptive_packet import AdaptiveSuccessorIntentKind
from proofgraph_research.network_placement import NetworkProfilePool, NetworkRetryPolicy, NetworkRoutingPlan
from proofgraph_research.distributed_http import DistributedHTTPError
from proofgraph_research.distributed_control import DistributedControlRequest, PauseCampaignCommand, ResumeCampaignCommand
from proofgraph_research.distributed_recovery import CoordinatorRecoveryFailed
from proofgraph_research.distributed_wire import CompletionBundle
from proofgraph_research.network_portability import PortableCheckpointContract, validate_worker_handoff
from tests import test_research_network_runtime as runtime_tests
from tests import test_research_network_profiles as profile_tests
from tests.network_runtime_fixture import CheckedPacketFixture


class FailedPacketFixture(CheckedPacketFixture):
    fail = True

    def run(self, envelope, inputs):
        result = super().run(envelope, inputs)
        if not self.fail:
            return result
        return replace(result, outputs=(), telemetry=replace(result.telemetry, status="failed", exit_code=1,
            diagnostic="Deterministic worker failure fixture.", output_files=0, output_bytes=0))


@unittest.skipUnless(runtime_tests.DEPENDENCIES and runtime_tests.DSN_FILE, "real PostgreSQL and network optional dependencies required")
class NetworkPlacementTests(unittest.TestCase):
    setUp = profile_tests.NetworkProfileTests.setUp
    open_store = profile_tests.NetworkProfileTests.open_store
    runtime = profile_tests.NetworkProfileTests.runtime
    cleanup_database = profile_tests.NetworkProfileTests.cleanup_database
    server = profile_tests.NetworkProfileTests.server
    client = profile_tests.NetworkProfileTests.client
    invitation = profile_tests.NetworkProfileTests.invitation
    enroll = profile_tests.NetworkProfileTests.enroll
    worker_client = profile_tests.NetworkProfileTests.worker_client
    enrolled_worker = profile_tests.NetworkProfileTests.enrolled_worker

    def use_plan(self, plan):
        self.cleanup_database()
        self.second = replace(self.second, platform="linux-x86_64")
        self.config = replace(self.config, execution=replace(self.config.execution, platform="linux-arm64"),
            additional_executions=(self.second,), node_routes=(), routing_plan=plan)
        self.store = self.open_store()
        self.store.initialize()

    def test_pool_spreads_siblings_and_portable_restore_is_rechecked_on_worker_and_replay(self):
        members = tuple(sorted(((self.config.execution.checker_identity_digest, 1), (self.second.checker_identity_digest, 1))))
        contract = PortableCheckpointContract(self.config.execution.checker_identity_digest, self.second.checker_identity_digest)
        self.use_plan(NetworkRoutingPlan((NetworkProfilePool(AdaptiveNodeKind.FORMALIZE, members),), (contract,)))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        root_intent = profile_tests.intent(AdaptiveSuccessorIntentKind.FORMALIZATION)
        boundary = CheckedPacketFixture(successor_intents=(replace(root_intent, local_id="first_lane"),
            replace(root_intent, local_id="second_lane", objective="Independent second formalization.")))
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first", boundary=boundary)
        second, _ = self.enrolled_worker(api, workers, self.second, "second")
        self.assertTrue(second._control_may_claim())
        self.assertEqual(first.run_once().status, "completed")
        boundary.successor_intents = ()
        runtime.step()
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            children = [item for item in state.materialized_nodes if item.kind is AdaptiveNodeKind.FORMALIZE]
            self.assertEqual({item.checker_identity_digest for item in children}, {item[0] for item in members})
            frozen_receipts = tuple(composition.state.metadata["placements"])
            cross = next(item for item in children if item.checker_identity_digest == self.second.checker_identity_digest)
            activation = next(item for item in state.activations if item.node_digest == cross.node_digest)
            material = composition.factory.materialize_with_context(cross, activation.prerequisite_terminals)
            inputs = {item: composition.state.objects.get(item) for item in (
                material.action.envelope.target_digest, *material.action.envelope.context_digests)}
            checkpoint = AdaptiveCodexWorkerBoundary._checkpoint_from_inputs(material.action.envelope, inputs)
            handoff = validate_worker_handoff(material.action.envelope, inputs, checkpoint, material.execution_binding)
            self.assertEqual(json.loads(handoff.record)["workspace_mode"], "portable_checkpoint")
            self.assertIsNotNone(handoff.checkpoint)
            certificate_binding = next(item for item in material.context_manifest.contexts if item.semantic_role == "portability_certificate")
            changed = json.loads(inputs[certificate_binding.payload_digest])
            changed["target_checker_identity_digest"] = self.config.execution.checker_identity_digest
            with self.assertRaises(ValueError):
                validate_worker_handoff(material.action.envelope,
                    {**inputs, certificate_binding.payload_digest: canonical_json_bytes(changed)}, checkpoint, material.execution_binding)
        self.assertEqual(first.run_once().status, "completed")
        self.assertEqual(second.run_once().status, "completed")
        runtime.step()
        runtime.close()
        replacement = self.runtime()
        replacement.step()
        with replacement.session() as composition:
            self.assertEqual(tuple(composition.state.metadata["placements"]), frozen_receipts)
            self.assertEqual(composition.status()["terminals"], 3)
            composition.factory.validate_state(composition.manifest.exploration_digest)
            changed = json.loads(composition.state.objects.get(frozen_receipts[-1]))
            for score in changed["scores"]:
                if score[0] == changed["target_checker_identity_digest"]:
                    score[3] = 2  # Rehashing a receipt cannot authorize a new owner weight.
            composition.state.metadata["placements"][-1] = composition.state.objects.put(canonical_json_bytes(changed))
        replacement.close()
        with self.assertRaises(CoordinatorRecoveryFailed):
            self.runtime().step()

    def test_continuation_pool_without_transfer_contract_retains_source(self):
        self.use_plan(NetworkRoutingPlan((NetworkProfilePool(AdaptiveNodeKind.CONTINUE_RESEARCH,
            ((self.second.checker_identity_digest, 1),)),)))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        boundary = CheckedPacketFixture(successor_intents=(profile_tests.intent(AdaptiveSuccessorIntentKind.CONTINUATION),))
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first", boundary=boundary)
        self.assertEqual(first.run_once().status, "completed")
        boundary.successor_intents = ()
        runtime.step()
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            child = next(item for item in state.materialized_nodes if item.kind is AdaptiveNodeKind.CONTINUE_RESEARCH)
            self.assertEqual(child.checker_identity_digest, self.config.execution.checker_identity_digest)
            self.assertEqual(composition.factory.placement.by_node[child.node_digest][1]["workspace_mode"], "same_profile")
        self.assertEqual(first.run_once().status, "completed")

    def test_weighted_continuation_pool_can_transfer_a_certified_checkpoint(self):
        members = tuple(sorted(((self.config.execution.checker_identity_digest, 1), (self.second.checker_identity_digest, 2))))
        contract = PortableCheckpointContract(self.config.execution.checker_identity_digest, self.second.checker_identity_digest)
        self.use_plan(NetworkRoutingPlan((NetworkProfilePool(AdaptiveNodeKind.CONTINUE_RESEARCH, members),), (contract,)))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        boundary = CheckedPacketFixture(successor_intents=(profile_tests.intent(AdaptiveSuccessorIntentKind.CONTINUATION),))
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first", boundary=boundary)
        second, _ = self.enrolled_worker(api, workers, self.second, "second")
        self.assertTrue(second._control_may_claim())
        self.assertEqual(first.run_once().status, "completed")
        runtime.step()
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            child = state.materialized_nodes[1]
            self.assertEqual(child.checker_identity_digest, self.second.checker_identity_digest)
            receipt = composition.factory.placement.by_node[child.node_digest][1]
            self.assertEqual(receipt["workspace_mode"], "portable_checkpoint")
            self.assertEqual({item[0]: item[1:] for item in receipt["scores"]}, {
                self.config.execution.checker_identity_digest: [1, 0, 1], self.second.checker_identity_digest: [1, 0, 2]})
            composition.factory.validate_state(composition.manifest.exploration_digest)
        self.assertEqual(second.run_once().status, "completed")
        runtime.step()

    def test_pool_uses_active_profile_before_an_unavailable_higher_weight(self):
        members = tuple(sorted(((self.config.execution.checker_identity_digest, 1), (self.second.checker_identity_digest, 64))))
        self.use_plan(NetworkRoutingPlan((NetworkProfilePool(AdaptiveNodeKind.FORMALIZE, members),)))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        boundary = CheckedPacketFixture(successor_intents=(profile_tests.intent(AdaptiveSuccessorIntentKind.FORMALIZATION),))
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first", boundary=boundary)
        self.assertEqual(first.run_once().status, "completed")
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual(state.materialized_nodes[1].checker_identity_digest, self.config.execution.checker_identity_digest)
            self.assertEqual(composition.factory.placement.receipts[0][1]["workspace_mode"], "same_profile")

    def test_failed_attempt_creates_one_distinct_bounded_cross_profile_retry(self):
        self.use_plan(NetworkRoutingPlan(retry=NetworkRetryPolicy((self.second.checker_identity_digest,))))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first", boundary=FailedPacketFixture())
        second, _ = self.enrolled_worker(api, workers, self.second, "second", boundary=FailedPacketFixture())
        self.assertEqual(first.run_once().status, "completed")
        runtime.step()
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual(len(state.materialized_nodes), 2)
            retry = next(item for item in state.materialized_nodes if item.kind is not AdaptiveNodeKind.ROOT)
            self.assertEqual(retry.checker_identity_digest, self.second.checker_identity_digest)
            self.assertEqual(retry.objective, state.root_node.objective)
            self.assertEqual(retry.requested_budget, state.root_node.requested_budget)
            self.assertEqual(state.proposals[0].profile, ADAPTIVE_RETRY_PROPOSAL_PROFILE)
            self.assertIsNone(state.node_terminals[0].checked_packet_digest)
        self.assertEqual(second.run_once().status, "completed")
        runtime.step()
        runtime.close()
        replacement = self.runtime()
        replacement.step()
        with replacement.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual(len(state.materialized_nodes), 2, "retry bound must survive coordinator replacement")
            self.assertEqual(len(state.node_terminals), 2)
            self.assertTrue(all(item.disposition.value == "failed" for item in state.node_terminals))
            self.assertEqual(composition.broker.counts.acknowledged, 2)

    def test_expired_worker_is_retired_and_late_result_cannot_complete_new_attempt(self):
        self.use_plan(NetworkRoutingPlan(retry=NetworkRetryPolicy((self.second.checker_identity_digest,), retire_after_ms=121_000)))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first")
        second, _ = self.enrolled_worker(api, workers, self.second, "second")
        self.assertTrue(first._control_may_claim())
        original = first.client.claim("consumer-first", *self.config.execution.route)
        self.assertIsNotNone(original)
        attempt = first.attempt_executor.execute(original.work_bundle.action, first._resolve_inputs(original))
        late_completion = CompletionBundle.bind(original.work_bundle, attempt)
        runtime.step()
        with self.assertRaisesRegex(RuntimeError, "rollback fixture"), runtime.session() as composition:
            started = composition.state.metadata["work_first_seen"][original.credential.work_digest]
            future = started + 121_001
            composition.now_ms = lambda: future
            composition.broker._clock_ns = lambda: future * 1_000_000
            composition.retire_unavailable_work()
            self.assertEqual(composition.broker.counts.dead_letter, 1)
            raise RuntimeError("rollback fixture")
        with runtime.session() as composition:
            self.assertEqual(composition.broker.counts.leased, 1)
            self.assertEqual(composition.state.metadata["retired_work"], {})
            started = composition.state.metadata["work_first_seen"][original.credential.work_digest]
            future = started + 121_001
            composition.now_ms = lambda: future
            composition.broker._clock_ns = lambda: future * 1_000_000
            composition.retire_unavailable_work()
            self.assertEqual(composition.broker.state(original.credential.work_digest).status, "dead_letter")
        with self.assertRaises(DistributedHTTPError):
            first.client.heartbeat(original)
        with self.assertRaises(DistributedHTTPError):
            first.client.complete(original, late_completion)
        runtime.step()
        runtime.step()
        self.assertEqual(second.run_once().status, "completed")
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual([item.disposition.value for item in state.node_terminals], ["failed", "progress"])
            self.assertEqual(state.node_terminals[0].actual_wall_time_ms, self.config.node_budget.max_wall_time_ms)
            self.assertEqual(state.node_terminals[0].actual_tool_calls, self.config.node_budget.max_tool_calls)
            self.assertEqual(composition.broker.counts.acknowledged, 1)
            self.assertEqual(len(composition.state.metadata["retired_work"]), 1)
            composition.validate_retirement_state()
        runtime.close()
        replacement = self.runtime()
        replacement.step()
        with replacement.session() as composition:
            self.assertEqual(composition.status()["terminals"], 2)
            self.assertEqual(len(composition.status()["retired_work"]), 1)
            composition.state.metadata["retired_work"] = {}
        replacement.close()
        with self.assertRaises(CoordinatorRecoveryFailed):
            self.runtime().step()

    def test_retry_does_not_bypass_exploration_budget(self):
        self.config = replace(self.config, exploration_budget=replace(self.config.exploration_budget,
            max_nodes=1, max_concurrent_nodes=1))
        self.use_plan(NetworkRoutingPlan(retry=NetworkRetryPolicy((self.second.checker_identity_digest,))))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first", boundary=FailedPacketFixture())
        self.assertEqual(first.run_once().status, "completed")
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual(len(state.materialized_nodes), 1)
            self.assertEqual(state.decisions[0].disposition.value, "budget_exhausted")

    def checked_prerequisite_then_failed_child(self, *, contracts):
        self.use_plan(NetworkRoutingPlan(contracts=contracts, retry=NetworkRetryPolicy(
            (self.second.checker_identity_digest,), workspace_mode="portable_checkpoint")))
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        boundary = FailedPacketFixture(successor_intents=(profile_tests.intent(AdaptiveSuccessorIntentKind.CONTINUATION),))
        boundary.fail = False
        first, _ = self.enrolled_worker(api, workers, self.config.execution, "first", boundary=boundary)
        second, _ = self.enrolled_worker(api, workers, self.second, "second")
        self.assertEqual(first.run_once().status, "completed")
        boundary.fail = True
        boundary.successor_intents = ()
        runtime.step()
        runtime.step()
        self.assertEqual(first.run_once().status, "completed")
        runtime.step()
        runtime.step()
        return runtime, second

    def test_retirement_waits_for_operator_resume_of_paused_work(self):
        self.use_plan(NetworkRoutingPlan(retry=NetworkRetryPolicy((self.second.checker_identity_digest,), retire_after_ms=121_000)))
        runtime = self.runtime()
        runtime.step()
        runtime.step()  # Observe the published root before pausing it.
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            campaign = state.activations[0].node_campaign_digest

            def steer(command, key):
                now = composition.now_ms()
                request = DistributedControlRequest.bind(coordinator_id=self.config.coordinator.coordinator_id,
                    coordinator_epoch=composition.fence.epoch.epoch, operator_principal_id=self.config.operator_id,
                    idempotency_key=key, expected_revision=composition.control.snapshot(audit_limit=0).revision,
                    issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000, command=command)
                composition.control.apply_operator_request(request, bearer_token=self.token)

            steer(PauseCampaignCommand(campaign_digest=campaign), "pause-before-retirement")
            observed = next(iter(composition.state.metadata["work_first_seen"].values()))
            composition.now_ms = lambda: observed + 121_001
            composition.retire_unavailable_work()
            self.assertEqual(composition.broker.counts.pending, 1)
            self.assertIsNotNone(composition.research.resume(campaign).open_decision)
            self.assertEqual(composition.state.metadata["retired_work"], {})
            steer(ResumeCampaignCommand(campaign_digest=campaign), "resume-after-retirement-timeout")
            composition.retire_unavailable_work()
            self.assertEqual(composition.broker.counts.dead_letter, 1)
            self.assertIsNone(composition.research.resume(campaign).open_decision)
            composition.validate_retirement_state()

    def test_retry_restores_last_checked_prerequisite_under_directional_contract(self):
        contract = PortableCheckpointContract(self.config.execution.checker_identity_digest, self.second.checker_identity_digest)
        runtime, second = self.checked_prerequisite_then_failed_child(contracts=(contract,))
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual(len(state.materialized_nodes), 3)
            retry = state.materialized_nodes[-1]
            self.assertEqual(retry.checker_identity_digest, self.second.checker_identity_digest)
            self.assertEqual(retry.dependency_node_digests, (state.root_node.node_digest,))
            self.assertEqual(retry.parent_node_digests, (state.materialized_nodes[1].node_digest,))
            activation = next(item for item in state.activations if item.node_digest == retry.node_digest)
            material = composition.factory.materialize_with_context(retry, activation.prerequisite_terminals)
            inputs = {item: composition.state.objects.get(item) for item in (
                material.action.envelope.target_digest, *material.action.envelope.context_digests)}
            checkpoint = AdaptiveCodexWorkerBoundary._checkpoint_from_inputs(material.action.envelope, inputs)
            handoff = validate_worker_handoff(material.action.envelope, inputs, checkpoint, material.execution_binding)
            self.assertEqual(checkpoint.manifest.source_node_digest, state.root_node.node_digest)
            self.assertEqual(json.loads(handoff.record)["workspace_mode"], "portable_checkpoint")
            self.assertTrue(any(item.semantic_role == "prerequisite_terminal" for item in material.context_manifest.contexts))
        self.assertEqual(second.run_once().status, "completed")
        runtime.step()
        runtime.close()
        replacement = self.runtime()
        replacement.step()
        with replacement.session() as composition:
            self.assertEqual(composition.status()["terminals"], 3)
            composition.factory.validate_state(composition.manifest.exploration_digest)

    def test_portable_retry_without_contract_stops_with_retained_no_candidate_receipt(self):
        runtime, second = self.checked_prerequisite_then_failed_child(contracts=())
        self.assertEqual(second.run_once().status, "idle")
        runtime.close()
        replacement = self.runtime()
        replacement.step()
        with replacement.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual(len(state.materialized_nodes), 2)
            self.assertEqual(len(state.node_terminals), 2)
            receipt = composition.factory.placement.receipts[-1][1]
            self.assertTrue(receipt["retry"])
            self.assertEqual(receipt["scores"], [])
            self.assertIsNone(receipt["proposed_node_digest"])
