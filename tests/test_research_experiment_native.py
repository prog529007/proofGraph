from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.adaptive import AdaptiveNodeBudget
from proofgraph_research.adaptive_codex import (
    adaptive_codex_restricted_worker_config, adaptive_codex_allowed_tools,
    adaptive_codex_network_policy, adaptive_codex_tool_policy,
)
from proofgraph_research.adaptive_node_campaign import _node_resource_budget
from proofgraph_research.codex_worker import CodexSystemdScopeConfig, CODEX_WEB_SEARCH_TOOL
from tests import test_research_adaptive_codex as fixtures


class RestrictedNativeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.AdaptiveCodexFixture()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_restricted_profile_preserves_isolation_and_removes_search(self):
        f = self.fixture
        config = adaptive_codex_restricted_worker_config(codex_executable=f.codex,
            scratch_root=f.scratch, filesystem_isolation=f.isolation, toolchain=f.toolchain)
        self.assertFalse(config.internet_access)
        self.assertEqual(config.model, 'gpt-6.1-sol')
        self.assertEqual(config.filesystem_isolation, f.isolation)
        self.assertEqual(config.inherited_environment_names, ())
        settings = dict(config.effective_config)
        self.assertEqual(settings['web_search'], '"disabled"')
        self.assertTrue(any(key.endswith('.network.enabled') and value == 'false'
                            for key, value in settings.items()))
        self.assertNotIn(CODEX_WEB_SEARCH_TOOL, adaptive_codex_allowed_tools('disabled'))
        self.assertEqual(adaptive_codex_network_policy('disabled').mode, 'disabled')
        policy = adaptive_codex_tool_policy(sha256_digest(b'sandbox'), 'disabled')
        self.assertNotIn(CODEX_WEB_SEARCH_TOOL, policy.allowed_tool_ids)

    def test_restricted_envelope_requires_zero_research_network_budget(self):
        budget = AdaptiveNodeBudget(max_wall_time_ms=100, max_tool_calls=2,
                                    max_search_events=0, max_output_bytes=1000)
        self.assertEqual(_node_resource_budget(budget, research_network='disabled').max_network_requests, 0)
        with self.assertRaises(ValueError):
            _node_resource_budget(budget)
        with self.assertRaises(ValueError):
            _node_resource_budget(replace(budget, max_search_events=1), research_network='disabled')

    def test_systemd_owns_the_final_runtime_bound(self):
        f = self.fixture
        scope = CodexSystemdScopeConfig(systemd_run_executable=f.codex,
            systemctl_executable=f.bwrap, memory_high_bytes=64*1024**2,
            memory_max_bytes=128*1024**2, memory_swap_max_bytes=0, tasks_max=16)
        wrapped = scope.wrap_argv(('/bin/true',), f.scratch, max_runtime_ms=1234)
        self.assertIn('--property=RuntimeMaxSec=1234ms', wrapped)
        self.assertIn('--property=KillMode=control-group', wrapped)
        self.assertIn('--property=KillSignal=SIGKILL', wrapped)
        self.assertIn('--property=RuntimeRandomizedExtraSec=0', wrapped)
        with self.assertRaises(ValueError):
            scope.wrap_argv(('/bin/true',), f.scratch, max_runtime_ms=0)

    def test_restricted_profile_has_a_distinct_retained_identity(self):
        from proofgraph_research.adaptive_node_campaign import AdaptiveNodeExecutionProfile
        digest = sha256_digest(b'fixture')
        opened = AdaptiveNodeExecutionProfile(execution_implementation_identity_digest=digest,
            worker_identity_digest=digest, checker_implementation_identity_digest=digest,
            checker_identity_digest=digest, sandbox_policy_digest=digest, packet_contract_digest=digest,
            packet_emitter_digest=digest, toolchain=self.fixture.toolchain)
        closed = replace(opened, research_network='disabled')
        self.assertNotEqual(opened.to_dict(),closed.to_dict())
        self.assertEqual(closed.to_dict()['network_policy']['mode'],'disabled')
        self.assertNotIn(CODEX_WEB_SEARCH_TOOL, closed.to_dict()['allowed_tool_ids'])

    def test_local_config_and_experiment_adapter_preserve_the_profile(self):
        from proofgraph_research.adaptive_local import AdaptiveLocalLaunchConfig, AdaptiveLocalLaunchError
        from proofgraph_research.experiment_adapters import producer_argv
        config = AdaptiveLocalLaunchConfig(run_root=self.fixture.root / 'run',problem_path=None,
                                          research_network='disabled',node_search_events=0)
        self.assertEqual(config.node_budget.max_search_events,0)
        with self.assertRaises(AdaptiveLocalLaunchError):
            replace(config,research_network='open')
        arm={'adapter':'adaptive-single','workers':1,'node_limit':1,'command':{'argv':['/bin/true']},'options':[]}
        request={'inputs':str(self.fixture.root),'artifacts':str(self.fixture.scratch),'network':'disabled',
                 'allocation':{'instance_wall_time_ms':1000},'output_bytes':1000}
        argv=producer_argv(arm,{'problem':'problem.txt'},Path('request.json'),request)
        self.assertEqual(argv[argv.index('--research-network')+1],'disabled')

    def test_frozen_experiment_runs_the_restricted_native_preset_with_a_fixture(self):
        from tests import test_research_experiment as experiment_fixtures
        fixture=experiment_fixtures.ExperimentTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        arm=fixture.spec['arms'][0]
        arm.update(adapter='adaptive-single',model='gpt-6.1-sol',
                   command=fixture.command([str(fixture.producer),'native']))
        result=fixture.execute()
        self.assertTrue(result['trials'][0]['success'],result['trials'][0])
