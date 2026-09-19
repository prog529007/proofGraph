"""Real PostgreSQL/mTLS routing tests with explicitly synthetic worker profiles."""

from dataclasses import replace
import json
import time
import unittest

from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import AdaptiveNodeKind
from proofgraph_research.adaptive_node_campaign import AdaptiveNodeCampaignError
from proofgraph_research.adaptive_packet import AdaptiveResearchPacketChecker, AdaptiveSuccessorIntent, AdaptiveSuccessorIntentKind
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.distributed_enrollment import DistributedWorkerEnrollmentReceipt
from proofgraph_research.distributed_http import DistributedHTTPError
from proofgraph_research.distributed_wire import CompletionBundle
from proofgraph_research.distributed_worker import DistributedWorkerAgent, DistributedWorkerRetryableError
from proofgraph_research.network_routing import NetworkNodeRoute
from tests import test_research_network_http as http_tests
from tests import test_research_network_process as process_tests
from tests import test_research_network_runtime as runtime_tests
from tests.network_runtime_fixture import CheckedPacketFixture


def intent(kind, *, siblings=()):
    return AdaptiveSuccessorIntent(local_id=kind.value + '_lane', kind=kind,
        objective='Exercise the ' + kind.value + ' route.', expected_output='Return a checked research packet.',
        rationale='Test owner-assigned execution profiles.', priority_hint=700,
        local_sibling_dependency_ids=siblings, budget_hint=None)


@unittest.skipUnless(runtime_tests.DEPENDENCIES and runtime_tests.DSN_FILE, 'real PostgreSQL and network optional dependencies required')
class NetworkProfileTests(unittest.TestCase):
    open_store = runtime_tests.NetworkRuntimeTests.open_store
    runtime = runtime_tests.NetworkRuntimeTests.runtime
    cleanup_database = runtime_tests.NetworkRuntimeTests.cleanup_database
    server = http_tests.NetworkHTTPTests.server
    client = http_tests.NetworkHTTPTests.client
    invitation = http_tests.NetworkHTTPTests.invitation
    enroll = http_tests.NetworkHTTPTests.enroll
    worker_client = http_tests.NetworkHTTPTests.worker_client
    activate = http_tests.NetworkHTTPTests.activate
    write_owner = process_tests.NetworkProcessTests.write_owner
    process = process_tests.NetworkProcessTests.process
    wait_ready = process_tests.NetworkProcessTests.wait_ready

    def setUp(self):
        runtime_tests.NetworkRuntimeTests.setUp(self)
        self.cleanup_database()  # Replace only this test's empty configuration.
        self.second = replace(runtime_tests.execution_profile('second'), platform='darwin-arm64')
        budget = self.config.node_budget
        self.config = replace(self.config, execution=replace(self.config.execution, platform='linux-x86_64'),
            additional_executions=(self.second,), node_routes=(
            NetworkNodeRoute(AdaptiveNodeKind.FORMALIZE, *self.second.route),
            NetworkNodeRoute(AdaptiveNodeKind.VERIFY, *self.config.execution.route)),
            exploration_budget=replace(self.config.exploration_budget, max_nodes=5, max_concurrent_nodes=2,
                max_total_requested_wall_time_ms=5 * budget.max_wall_time_ms,
                max_total_requested_tool_calls=5 * budget.max_tool_calls,
                max_total_requested_search_events=5 * budget.max_search_events,
                max_total_requested_output_bytes=5 * budget.max_output_bytes))
        self.store = self.open_store()
        self.store.initialize()

    def enrolled_worker(self, operator_endpoint, worker_endpoint, profile, suffix, *, alternates=(), boundary=None):
        invitation = self.invitation(self.client(operator_endpoint), suffix, execution=profile)
        enrolled = self.enroll(operator_endpoint, invitation)
        receipt = DistributedWorkerEnrollmentReceipt.from_dict(enrolled['receipt'])
        client = self.worker_client(worker_endpoint, enrolled, invitation[3], alternate_endpoints=alternates)
        cache = FilesystemContentAddressedStore(self.root / ('cache-' + suffix))
        boundary = CheckedPacketFixture() if boundary is None else boundary
        checker = AdaptiveResearchPacketChecker(implementation_identity_digest=profile.checker_implementation_identity_digest,
            expected_worker_identity_digest=profile.worker_identity_digest)
        executor = CodexCliResearchExecutor(boundary, worker_identity_digest=profile.worker_identity_digest, store=cache,
            checkers={profile.checker_identity_digest: checker}, peak_memory_resolver=lambda _result: 1024 * 1024)
        agent = DistributedWorkerAgent(client, consumer_id='consumer-' + suffix, capabilities=(profile.route,),
            attempt_executor=executor, cache=cache, spool_directory=self.root / ('outbox-' + suffix),
            control_principal_id=receipt.worker_principal_id, control_enrollment_digest=receipt.control_join_command.enrollment_digest,
            completion_attempts=1, heartbeat_interval_seconds=0.25)
        return agent, boundary

    def test_mixed_dag_handoffs_and_inherited_continuations_use_exact_profiles(self):
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        root_boundary = CheckedPacketFixture(successor_intents=(intent(AdaptiveSuccessorIntentKind.FORMALIZATION),
            intent(AdaptiveSuccessorIntentKind.VERIFY)), additional_outputs=(('text/plain', b'Retained portable research result.'),))
        first, _ = self.enrolled_worker(api, workers, self.config.execution, 'first', boundary=root_boundary)
        self.assertEqual(first.run_once().status, 'completed')
        root_boundary.successor_intents = ()
        runtime.step()
        runtime.step()  # Enqueue campaigns materialized at the end of the prior tick.
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            self.assertEqual(len(state.active_node_digests), 2)
            nodes = {item.kind: item for item in state.materialized_nodes}
            activations = {item.node_digest: item for item in state.activations}
            materials = {kind: composition.factory.materialize_with_context(node, activations[node.node_digest].prerequisite_terminals)
                         for kind, node in nodes.items() if kind is not AdaptiveNodeKind.ROOT}
            cross = materials[AdaptiveNodeKind.FORMALIZE]
            same = materials[AdaptiveNodeKind.VERIFY]
            self.assertEqual(cross.action.binding.worker_identity_digest, self.second.worker_identity_digest)
            self.assertIsNone(cross.context_manifest.checkpoint_manifest_digest)
            self.assertIsNotNone(same.context_manifest.checkpoint_manifest_digest)
            roles = {item.semantic_role for item in cross.context_manifest.contexts}
            self.assertTrue({'execution_handoff', 'checked_parent_packet', 'prerequisite_auxiliary_output'} <= roles)
            self.assertFalse({'workspace_checkpoint', 'checkpoint_blob'} & roles)
            handoff = next(item for item in cross.context_manifest.contexts if item.semantic_role == 'execution_handoff')
            payload = json.loads(composition.state.objects.get(handoff.payload_digest))
            self.assertEqual(payload['workspace_mode'], 'fresh')
            self.assertEqual(payload['source_checker_identity_digest'], self.config.execution.checker_identity_digest)
            self.assertEqual(payload['target_checker_identity_digest'], self.second.checker_identity_digest)
            with self.assertRaises(AdaptiveNodeCampaignError):
                composition.factory.default.materialize(nodes[AdaptiveNodeKind.FORMALIZE],
                    activations[nodes[AdaptiveNodeKind.FORMALIZE].node_digest].prerequisite_terminals)
        self.assertEqual(first.run_once().status, 'completed')
        runtime.step()
        self.assertIsNone(first.client.claim('consumer-first', *self.config.execution.route),
            'pending second-profile work must wait for an eligible worker')
        with self.assertRaises(DistributedHTTPError) as rejected:
            first.client.claim('consumer-first', *self.second.route)
        self.assertEqual(rejected.exception.status, 403)
        with self.assertRaises(DistributedHTTPError):
            self.invitation(self.client(api), 'unknown', execution=runtime_tests.execution_profile('unknown'))
        second_boundary = CheckedPacketFixture(successor_intents=(intent(AdaptiveSuccessorIntentKind.CONTINUATION),
            intent(AdaptiveSuccessorIntentKind.DEEPEN)))
        second, _ = self.enrolled_worker(api, workers, self.second, 'second', boundary=second_boundary)
        self.assertEqual(second.run_once().status, 'completed')
        second_boundary.successor_intents = ()
        runtime.step()
        runtime.step()
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            for node in state.materialized_nodes:
                if node.kind not in (AdaptiveNodeKind.CONTINUE_RESEARCH, AdaptiveNodeKind.DEEPEN):
                    continue
                self.assertEqual(node.checker_identity_digest, self.second.checker_identity_digest)
                activation = next(item for item in state.activations if item.node_digest == node.node_digest)
                material = composition.factory.materialize_with_context(node, activation.prerequisite_terminals)
                self.assertIsNotNone(material.context_manifest.checkpoint_manifest_digest)
        for _ in range(2):
            self.assertEqual(second.run_once().status, 'completed')
            runtime.step()
        with runtime.session() as composition:
            before = composition.status()
            self.assertEqual((before['materialized_nodes'], before['activations'], before['terminals']), (5, 5, 5))
            self.assertEqual(composition.broker.counts.acknowledged, 5)
            self.assertTrue(all(item.disposition.value == 'progress' for item in
                composition.adaptive.resume(composition.manifest.exploration_digest).node_terminals))
            assignments = before['execution_routing']['node_assignments']
        runtime.close()
        replacement = self.runtime()
        replacement.step()
        with replacement.session() as composition:
            after = composition.status()
            self.assertEqual(after['execution_routing']['node_assignments'], assignments)
            self.assertEqual(after['deployment'], before['deployment'])
            self.assertEqual(after['terminals'], 5)
            self.assertEqual(composition.broker.counts.acknowledged, 5)

    def test_sibling_dependencies_include_assigned_profiles_and_retry_keeps_route(self):
        runtime = self.runtime()
        runtime.step()
        _, api = self.server(runtime, operator=True)
        _, workers = self.server(runtime, operator=False)
        # The later formalization must depend on the exact materialized critic.
        boundary = CheckedPacketFixture(successor_intents=(intent(AdaptiveSuccessorIntentKind.CRITIC),
            intent(AdaptiveSuccessorIntentKind.FORMALIZATION, siblings=('critic_lane',))))
        first, _ = self.enrolled_worker(api, workers, self.config.execution, 'first', boundary=boundary)
        self.assertEqual(first.run_once().status, 'completed')
        boundary.successor_intents = ()
        runtime.step()
        runtime.step()
        self.assertEqual(first.run_once().status, 'completed')
        runtime.step()
        runtime.step()
        second, _ = self.enrolled_worker(api, workers, self.second, 'second')
        # Activate without consuming a work lease.
        self.assertTrue(second._control_may_claim())
        original = second.client.claim('consumer-second', *self.second.route)
        self.assertIsNotNone(original)
        with runtime.session() as composition:
            state = composition.adaptive.resume(composition.manifest.exploration_digest)
            nodes = {item.kind: item for item in state.materialized_nodes}
            self.assertEqual(nodes[AdaptiveNodeKind.FORMALIZE].dependency_node_digests, (nodes[AdaptiveNodeKind.VERIFY].node_digest,))
            future = composition.now_ms() * 1_000_000 + 121_000_000_000
            composition.broker._clock_ns = lambda: future
            self.assertEqual(composition.broker.counts.leased, 0)
        self.assertIsNone(first.client.claim('consumer-first', *self.config.execution.route))
        retried = second.client.claim('consumer-second', *self.second.route)
        self.assertEqual(retried.credential.work_digest, original.credential.work_digest)
        self.assertEqual(retried.credential.generation, original.credential.generation + 1)
        self.assertEqual(retried.work_bundle.action, original.work_bundle.action)
        with self.assertRaises(DistributedHTTPError):
            second.client.heartbeat(original)
        attempt = second.attempt_executor.execute(retried.work_bundle.action, second._resolve_inputs(retried))
        completion = CompletionBundle.bind(retried.work_bundle, attempt)
        with self.assertRaises(DistributedHTTPError) as rejected:
            first.client.complete(retried, completion)
        self.assertEqual(rejected.exception.status, 403)
        receipt = second.client.complete(retried, completion)
        self.assertEqual(second.client.complete(retried, completion), receipt)
        runtime.step()
        with runtime.session() as composition:
            self.assertEqual(composition.status()['terminals'], 3)
            self.assertEqual(composition.broker.counts.acknowledged, 3)

    def test_sigkill_during_second_profile_execution_replays_its_outbox_on_standby(self):
        owner = self.write_owner()
        active, active_api, active_workers = self.process(owner)
        self.wait_ready(active, active_api, 1)
        standby, standby_api, standby_workers = self.process(owner)
        first, _ = self.enrolled_worker(active_api, active_workers, self.config.execution, 'first',
            boundary=CheckedPacketFixture(successor_intents=(intent(AdaptiveSuccessorIntentKind.FORMALIZATION),)))
        self.assertEqual(first.run_once().status, 'completed')
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = self.client(active_api).call('/network/status', {})
            if status['activations'] == 2:
                break
            time.sleep(0.1)
        self.assertEqual(status['activations'], 2)
        before = status['execution_routing']
        def crash():
            active.kill()
            active.wait(timeout=5)
        second, boundary = self.enrolled_worker(active_api, active_workers, self.second, 'second',
            alternates=(standby_workers,), boundary=CheckedPacketFixture(on_execute=crash))
        with self.assertRaises(DistributedWorkerRetryableError):
            second.run_once()
        self.assertEqual(boundary.executions, 1)
        pending = self.root / 'outbox-second/pending'
        self.assertTrue(tuple(pending.glob('*.completion-outbox.json')))
        self.wait_ready(standby, standby_api, 2)
        replay = None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                replay = second.run_once(admission_open=lambda: False)
                break
            except DistributedWorkerRetryableError:
                time.sleep(0.1)
        self.assertIsNotNone(replay)
        self.assertEqual(replay.status, 'completed')
        self.assertEqual(boundary.executions, 1)
        self.assertFalse(tuple(pending.glob('*.completion-outbox.json')))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = self.client(standby_api).call('/network/status', {})
            if status['terminals'] == 2:
                break
            time.sleep(0.1)
        self.assertEqual((status['activations'], status['terminals']), (2, 2))
        self.assertEqual(status['execution_routing'], before)
