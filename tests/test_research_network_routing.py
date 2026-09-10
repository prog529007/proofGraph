from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive import AdaptiveNodeKind
from proofgraph_research.adaptive_local import AdaptiveLocalLaunchConfig
from proofgraph_research.adaptive_network import (
    ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE, AdaptiveNetworkConfigurationError,
    AdaptiveNetworkDeployment, AdaptiveNetworkHost, AdaptiveNetworkWorkerBootstrap,
    validate_adaptive_network_worker_binding,
)
from proofgraph_research.distributed_control import ControlWorkerCapability, JoinWorkerCommand
from proofgraph_research.distributed_static import StaticCoordinatorEndpoint
from proofgraph_research.network_cli import _execution_selection, invite, parser
from proofgraph_research.network_pki import write_private_new
from proofgraph_research.network_routing import INHERITED_PROFILE_NODE_KINDS, NetworkNodeRoute
from proofgraph_research.network_runtime import NetworkRunConfiguration
from tests.test_research_network_runtime import execution_profile


def configuration(*, multiple=True):
    launch = AdaptiveLocalLaunchConfig(run_root=Path('/unused'), problem_path=None, max_nodes=5, max_concurrent_nodes=2)
    first, second = execution_profile(), execution_profile('second')
    digest = sha256_digest(b'configuration-test')
    return NetworkRunConfiguration(
        StaticCoordinatorEndpoint(coordinator_id='test-coordinator', base_url='https://localhost:8443',
            coordinator_identity_digest=digest, server_certificate_digest=digest),
        first, launch.node_budget, launch.exploration_budget, b'Test exact execution routing.', 'operator',
        digest, digest, digest, digest, 2_000_000_000_000, 2_000_000_300_000,
        additional_executions=(second,) if multiple else (),
        node_routes=(NetworkNodeRoute(AdaptiveNodeKind.FORMALIZE, *second.route),) if multiple else ())


def deployment(config):
    digest = sha256_digest(b'deployment-test')
    return AdaptiveNetworkDeployment(
        coordinator=config.coordinator, exploration_digest=digest, coordinator_policy_digest=digest,
        worker_identity_digest=config.execution.worker_identity_digest,
        checker_identity_digest=config.execution.checker_identity_digest,
        broker_backend_identity_digest=digest, object_service_identity_digest=digest,
        created_at_unix_ms=config.created_at_unix_ms, deadline_unix_ms=config.deadline_unix_ms,
        profile=ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE,
        additional_routes=tuple(item.route for item in config.additional_executions))


class NetworkRoutingDeclarationTests(unittest.TestCase):
    def test_single_profile_format_stays_v1_and_multiple_uses_strict_v2(self):
        for multiple in (False, True):
            config = configuration(multiple=multiple)
            self.assertEqual(NetworkRunConfiguration.from_bytes(config.to_bytes()), config)
            self.assertEqual(config.to_dict()['profile'], 'proofgraph.research.network-run-configuration/' + ('2' if multiple else '1'))
            self.assertEqual('additional_executions' in config.to_dict(), multiple)
            value = config.to_dict()
            value['unexpected'] = True
            with self.assertRaises(ValueError):
                NetworkRunConfiguration.from_bytes(canonical_json_bytes(value))
        config = configuration()
        for field, bad in (('profile', 'proofgraph.research.network-run-configuration/1'),
                           ('additional_executions', {}), ('node_routes', {})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                NetworkRunConfiguration.from_bytes(canonical_json_bytes({**config.to_dict(), field: bad}))

    def test_profiles_and_routes_are_bounded_exact_and_unambiguous(self):
        config = configuration()
        other = config.additional_executions[0]
        for extra in ((config.execution,), (other, other), tuple(execution_profile(str(i)) for i in range(8)),
                      (replace(other, worker_identity_digest=config.execution.worker_identity_digest),),
                      (replace(other, checker_identity_digest=config.execution.checker_identity_digest),)):
            with self.subTest(extra=len(extra)), self.assertRaises(ValueError):
                replace(config, additional_executions=extra)
        unapproved = NetworkNodeRoute(AdaptiveNodeKind.VERIFY, *execution_profile('unknown').route)
        for routes in ((unapproved,), config.node_routes * 2):
            with self.assertRaises(ValueError):
                replace(config, node_routes=routes)
        for kind in (*INHERITED_PROFILE_NODE_KINDS, AdaptiveNodeKind.ROOT):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                NetworkNodeRoute(kind, *other.route)
        route = config.node_routes[0]
        with self.assertRaises(ValueError):
            NetworkNodeRoute.from_dict({**route.to_dict(), 'architecture': 'any'})

    def test_multi_deployment_binding_selects_only_one_approved_worker_route(self):
        config = configuration()
        record = deployment(config)
        self.assertEqual(AdaptiveNetworkDeployment.from_bytes(record.to_bytes()), record)
        with self.assertRaises(AdaptiveNetworkConfigurationError):
            AdaptiveNetworkDeployment.from_bytes(b' ' + record.to_bytes())
        with self.assertRaises(AdaptiveNetworkConfigurationError):
            replace(record, additional_routes=())
        with self.assertRaises(AdaptiveNetworkConfigurationError):
            replace(record, additional_routes=(record.route,))
        host = AdaptiveNetworkHost(deployment_digest=record.deployment_digest, host_id='host-second',
            host_identity_digest=sha256_digest(b'host'), runtime_identity_digest=sha256_digest(b'runtime'))
        selected = config.additional_executions[0]
        bootstrap = AdaptiveNetworkWorkerBootstrap(deployment_digest=record.deployment_digest, host_digest=host.host_digest,
            host_id=host.host_id, worker_principal_id='worker-second', consumer_id='consumer-second',
            worker_identity_digest=selected.worker_identity_digest, checker_identity_digest=selected.checker_identity_digest)
        join = JoinWorkerCommand(principal_id=bootstrap.worker_principal_id,
            bootstrap_manifest_digest=bootstrap.bootstrap_manifest_digest, client_certificate_digest=sha256_digest(b'certificate'),
            capabilities=(ControlWorkerCapability(worker_identity_digest=selected.worker_identity_digest,
                checker_identity_digest=selected.checker_identity_digest),))
        validate_adaptive_network_worker_binding(record, host, bootstrap, join,
            installed_host_identity_digest=host.host_identity_digest, installed_runtime_identity_digest=host.runtime_identity_digest)
        wrong = replace(bootstrap, checker_identity_digest=config.execution.checker_identity_digest)
        with self.assertRaises(AdaptiveNetworkConfigurationError):
            validate_adaptive_network_worker_binding(record, host, wrong, join,
                installed_host_identity_digest=host.host_identity_digest, installed_runtime_identity_digest=host.runtime_identity_digest)

    def test_cli_approves_and_routes_exact_profiles_before_creating_owner_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first, second = execution_profile(), execution_profile('second')
            for name, value in (('first', first), ('second', second)):
                write_private_new(root / name, canonical_json_bytes({'execution': value.to_dict()}))
            chosen = _execution_selection(root / 'first', [root / 'second'],
                ['verify=' + str(root / 'first'), 'formalize=' + str(root / 'second')])
            self.assertEqual(chosen[:2], (first, (second,)))
            self.assertEqual([item.kind.value for item in chosen[2]], ['formalize', 'verify'])
            for specifications in (['repair=' + str(root / 'second')], ['formalize'],
                                   ['verify=' + str(root / 'first')] * 2):
                with self.assertRaises(ValueError):
                    _execution_selection(root / 'first', [], specifications)
            write_private_new(root / 'drifted', canonical_json_bytes({'execution': replace(
                second, max_peak_memory_bytes=second.max_peak_memory_bytes * 2).to_dict()}))
            with self.assertRaisesRegex(ValueError, 'disagree'):
                _execution_selection(root / 'first', [root / 'second', root / 'drifted'], [])

    def test_invitation_bundle_contains_selected_profile_and_capability(self):
        config = configuration()
        selected = config.additional_executions[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_private_new(root / 'configuration.json', config.to_bytes())
            write_private_new(root / 'ca.pem', b'fixture certificate bytes')
            write_private_new(root / 'second', canonical_json_bytes({'execution': selected.to_dict(),
                'host_identity_digest': sha256_digest(b'host'), 'runtime_identity_digest': sha256_digest(b'runtime')}))
            args = parser().parse_args(['invite', '--owner-root', str(root), '--bundle', str(root / 'bundle'),
                '--worker-profile', str(root / 'second'), '--host-id', 'host-second', '--host-label', 'Second host',
                '--principal-id', 'worker-second'])
            client = Mock()
            client.transport.endpoint = config.coordinator
            client.call.return_value = {'deployment': deployment(config).to_dict()}
            with patch('proofgraph_research.network_cli.operator_client', return_value=client), \
                 patch('proofgraph_research.network_cli.time.time_ns', return_value=config.created_at_unix_ms * 1_000_000):
                invite(args)
            self.assertEqual((root / 'bundle/execution.json').read_bytes(), canonical_json_bytes(selected.to_dict()))
            body = client.call.call_args.args[1]
            self.assertEqual((body['bootstrap']['worker_identity_digest'], body['bootstrap']['checker_identity_digest']), selected.route)
            self.assertEqual(body['invitation']['capability_ceiling'], [{
                'schema_version': 1, 'worker_identity_digest': selected.worker_identity_digest,
                'checker_identity_digest': selected.checker_identity_digest}])
