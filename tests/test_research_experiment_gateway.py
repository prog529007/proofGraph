from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from proofgraph_research.experiment_budget import ModelBudget
from proofgraph_research.experiment_gateway import ModelGateway, cost_bound, prepare_request
from proofgraph_research.experiment_spec import ExperimentError
from proofgraph_research.adaptive_codex import adaptive_codex_restricted_worker_config
from tests.test_research_adaptive_codex import AdaptiveCodexFixture

CONFIG = {'endpoint':'https://api.openai.com/v1','api_key_env':'PROOFGRAPH_TEST_PROVIDER_KEY',
          'max_input_tokens':100,'max_output_tokens':20,'input_microusd_per_million':2_000_000,
          'output_microusd_per_million':10_000_000}


class FakeProvider:
    def __init__(self):
        self.calls = []
        self.usage = {'input_tokens':40,'output_tokens':8}
        self.count = 40
        self.fail = False
        self.missing = False

    @contextmanager
    def post(self, route, body, timeout):
        self.calls.append((route,body))
        if route.endswith('input_tokens'):
            value = json.dumps({'input_tokens':self.count}).encode()
        elif self.fail:
            raise OSError('lost connection')
        else:
            result = {'status':'completed','usage':self.usage}
            value = json.dumps(result).encode()
            if body.get('stream'):
                value = b'data: '+json.dumps({'type':'response.completed','response':result}).encode()+b'\n\n'
            if self.missing:
                value = b'data: [DONE]\n\n'
        yield io.BytesIO(value)


class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ledger = ModelBudget.create(self.root/'budget.sqlite', {'input_tokens':100,'output_tokens':20,'cost_microusd':400,'model_requests':1})
        self.provider = FakeProvider()
        self.gateway = ModelGateway(self.ledger, CONFIG, 'gpt-5.6-sol', 10_000, transport=self.provider)
        self.request = {'model':'gpt-5.6-sol','input':'Prove True.','stream':True}

    def test_preflight_caps_and_complete_usage_settlement(self):
        self.gateway.invoke(self.request,lambda *args:None)
        self.assertEqual(self.provider.calls[0][0],'/responses/input_tokens')
        self.assertEqual(self.provider.calls[1][1]['max_output_tokens'],20)
        self.assertFalse(self.provider.calls[1][1]['store'])
        self.assertEqual(self.ledger.snapshot()['charged'],{'input_tokens':40,'output_tokens':8,'cost_microusd':160,'model_requests':1})
        with self.assertRaises(ExperimentError):
            self.gateway.invoke(self.request,lambda *args:None)
        self.assertEqual(len(self.provider.calls),2)

    def test_concurrent_workers_share_one_admission(self):
        def call(_):
            try:
                self.gateway.invoke(self.request,lambda *args:None)
                return True
            except ExperimentError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(call,range(4))),1)
        self.assertEqual(len(self.provider.calls),2)

    def test_unknown_usage_or_disconnect_retains_full_reservation(self):
        self.provider.fail = True
        with self.assertRaises(OSError):
            self.gateway.invoke(self.request,lambda *args:None)
        reopened = ModelBudget(self.ledger.path).snapshot()
        self.assertEqual(reopened['charged']['cost_microusd'],400)
        self.assertEqual(reopened['calls'][0]['state'],'reserved')

    def test_oversized_input_never_reaches_generation(self):
        self.provider.count = 101
        with self.assertRaises(ValueError):
            self.gateway.invoke(self.request,lambda *args:None)
        self.assertEqual(len(self.provider.calls),1)

    def test_unmetered_routes_tools_and_model_changes_are_rejected(self):
        for change in ({'model':'other'},{'previous_response_id':'hidden'},{'background':True},
                       {'tools':[{'type':'web_search'}]}, {'input':[{'type':'input_image','image_url':'https://example.com'}]},
                       {'input':[{'type':'future_unmetered_modality'}]}, {'max_output_tokens':21}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.gateway.invoke({**self.request,**change},lambda *args:None)
        self.assertEqual(self.provider.calls,[])

    def test_truncated_stream_keeps_reservation(self):
        self.provider.missing = True
        with self.assertRaises(ExperimentError):
            self.gateway.invoke(self.request,lambda *args:None)
        self.assertEqual(self.ledger.snapshot()['calls'][0]['state'],'reserved')

    def test_provider_overrun_permanently_breaches_ledger(self):
        self.provider.usage['output_tokens'] = 21
        with self.assertRaises(ExperimentError):
            self.gateway.invoke(self.request,lambda *args:None)
        self.assertEqual(self.ledger.snapshot()['calls'][0]['state'],'breached')

    def test_http_gateway_and_unapproved_route(self):
        with self.gateway:
            request = Request(self.gateway.url+'/responses',data=json.dumps(self.request).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer never-forward-this'})
            with urlopen(request,timeout=3) as response:
                self.assertIn(b'response.completed',response.read())
            with self.assertRaises(HTTPError) as rejected:
                urlopen(Request(self.gateway.url+'/responses/compact',data=b'{}'),timeout=3)
            rejected.exception.close()
        self.assertNotIn('never-forward-this',repr(self.provider.calls))

    def test_expired_gateway_never_dispatches(self):
        self.gateway.stopped.set()
        with self.assertRaises(ExperimentError):
            self.gateway.invoke(self.request,lambda *args:None)
        self.assertEqual(self.provider.calls,[])

    def test_native_route_uses_empty_auth_and_cannot_enable_network(self):
        f = AdaptiveCodexFixture()
        f.setUp()
        self.addCleanup(f.doCleanups)
        home = f.isolation.codex_home
        (home/'auth.json').write_bytes(b'{}\n')
        config = adaptive_codex_restricted_worker_config(codex_executable=f.codex,scratch_root=f.scratch,
                 filesystem_isolation=f.isolation,toolchain=f.toolchain)
        config = replace(config,model_gateway_url='http://127.0.0.1:12345/v1/'+'a'*32)
        self.assertEqual(dict(config.effective_config)['model_provider'],'"proofgraph_budget"')
        with self.assertRaises(ValueError):
            replace(config,internet_access=True)
        (home/'auth.json').write_text('{"OPENAI_API_KEY":"ambient"}')
        with self.assertRaises(ValueError):
            replace(config)

    def native_experiment_fixture(self):
        from tests.test_research_experiment import ExperimentTests
        from proofgraph_research.experiment_spec import validate
        fixture = ExperimentTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.producer.write_text(fixture.producer.read_text().replace('    output = args.run_root',
            '    import urllib.request\n'
            '    request_body = json.dumps({"model":"gpt-6.1-sol","input":"fixture","stream":True}).encode()\n'
            '    with urllib.request.urlopen(urllib.request.Request(args.model_gateway_url+"/responses", data=request_body)) as response:\n'
            '        response.read()\n'
            '    output = args.run_root'))
        fixture.spec['schema_version'] = 2
        fixture.spec['controls'] = {'isolation':'declared','read_paths':[],'faults':[],
            'model_gateway':CONFIG,'admission_budget':{'input_tokens':100,'output_tokens':20,'cost_microusd':400,'model_requests':1},
            'candidate_files':['campaign/root.json']}
        fixture.spec['arms'][0].update(adapter='adaptive-single',model='gpt-6.1-sol',
                                      command=fixture.command([str(fixture.producer),'native']))
        validate(fixture.spec)
        return fixture

    def test_frozen_native_experiment_routes_calls_through_gateway(self):
        from unittest.mock import patch
        fixture = self.native_experiment_fixture()
        with patch('proofgraph_research.experiment_gateway.ResponsesTransport',return_value=self.provider), \
             patch.dict('os.environ',{CONFIG['api_key_env']:'fixture-not-a-real-key'}):
            result = fixture.execute()
        trial = result['trials'][0]
        self.assertTrue(trial['success'],trial)
        self.assertEqual(trial['model_budget']['calls'][0]['state'],'settled')
        self.assertEqual(trial['usage']['output_tokens'],8)
        self.assertEqual(trial['usage']['cost_usd'],0.00016)
        self.assertEqual(trial['recovery_metrics']['observed_checked_artifacts'],1)
        self.assertNotIn('fixture-not-a-real-key',repr(result))

    def test_native_preparation_gateway_supervisor_and_launcher_share_one_window(self):
        from unittest.mock import patch
        from proofgraph_research import experiment_runner
        from proofgraph_research.experiment_spec import read_json
        fixture = self.native_experiment_fixture()
        gateways, supervised, prepared = [], [], []
        materialize = experiment_runner.materialize
        supervise = experiment_runner.supervise

        def gateway(*args, **kwargs):
            instance = ModelGateway(*args, **kwargs)
            gateways.append(instance)
            return instance

        def prepare(*args, **kwargs):
            if not prepared:
                time.sleep(0.05)  # Setup must consume the original allocation.
                prepared.append(time.monotonic_ns())
            return materialize(*args, **kwargs)

        def observe(jobs, *args, **kwargs):
            if 'deadline_monotonic_ns' in kwargs:
                supervised.append((jobs[0]['argv'], kwargs['deadline_monotonic_ns']))
                # Exact int/int division, as the runner computes it: converting
                # monotonic nanoseconds above 2**53 to float first can round.
                self.assertEqual(gateways[0].deadline, kwargs['deadline_monotonic_ns'] / 1_000_000_000)
                self.assertLess(kwargs['deadline_monotonic_ns'] - prepared[0], 3_950_000_000)
            return supervise(jobs, *args, **kwargs)

        with patch('proofgraph_research.experiment_gateway.ResponsesTransport', return_value=self.provider), \
             patch('proofgraph_research.experiment_gateway.ModelGateway', side_effect=gateway), \
             patch('proofgraph_research.experiment_runner.materialize', side_effect=prepare), \
             patch('proofgraph_research.experiment_runner.supervise', side_effect=observe), \
             patch.dict('os.environ', {CONFIG['api_key_env']: 'fixture-not-a-real-key'}):
            trial = fixture.execute()['trials'][0]
        self.assertTrue(trial['success'], trial)
        self.assertEqual(len(supervised), 1)  # The independent checker keeps its own budget.
        trial_root = fixture.root / 'trials' / trial['id']
        started = read_json(trial_root / 'started.json')['value']
        request = read_json(trial_root / 'instance-000' / 'request.json')
        outer = started['started_unix_ns'] // 1_000_000 + 4000
        self.assertEqual(started['deadline_unix_ms'], outer)
        self.assertEqual(request['deadline_unix_ms'], outer)
        self.assertEqual(request['native_export_headroom_ms'], 400)
        argv = supervised[0][0]
        self.assertEqual(int(argv[argv.index('--deadline-unix-ms') + 1]), outer - 400)

    def test_native_preparation_can_exhaust_window_without_starting_producer(self):
        from unittest.mock import patch
        from proofgraph_research import experiment_runner
        fixture = self.native_experiment_fixture()
        fixture.spec['budget']['wall_time_ms'] = 30
        materialize = experiment_runner.materialize
        prepared = []

        def prepare(*args, **kwargs):
            if not prepared:
                time.sleep(0.05)
                prepared.append(True)
            return materialize(*args, **kwargs)

        with patch('proofgraph_research.experiment_gateway.ResponsesTransport', return_value=self.provider), \
             patch('proofgraph_research.experiment_runner.materialize', side_effect=prepare), \
             patch.dict('os.environ', {CONFIG['api_key_env']: 'fixture-not-a-real-key'}):
            trial = fixture.execute()['trials'][0]
        self.assertEqual(trial['producer']['status'], 'timeout', trial)
        self.assertEqual(trial['producer']['processes'], [])
        self.assertEqual(self.provider.calls, [])
        self.assertFalse(trial['success'])

    def test_cutoffs_retain_only_complete_runner_owned_usage(self):
        from unittest.mock import patch
        for status in ('timeout', 'output_limit'):
            for complete in (True, False):
                with self.subTest(status=status, complete=complete):
                    fixture = self.native_experiment_fixture()
                    fixture.spec['budget']['wall_time_ms'] = 1000
                    if status == 'timeout':
                        tail = '\ntime.sleep(5)\n'
                    else:
                        fixture.spec['budget']['output_bytes'] = 8192
                        tail = '\nprint("x" * 10000, flush=True)\ntime.sleep(5)\n'
                    fixture.producer.write_text(fixture.producer.read_text() + tail)
                    provider = FakeProvider()
                    provider.missing = not complete
                    with patch('proofgraph_research.experiment_gateway.ResponsesTransport',return_value=provider), \
                         patch.dict('os.environ',{CONFIG['api_key_env']:'fixture-not-a-real-key'}):
                        trial = fixture.execute()['trials'][0]
                    self.assertEqual(trial['producer']['status'],status,trial)
                    self.assertEqual(trial['model_budget']['calls'][0]['state'],
                                     'settled' if complete else 'reserved')
                    expected = {'input_tokens':40,'output_tokens':8,'model_requests':1,'cost_usd':0.00016}
                    for field, value in expected.items():
                        self.assertEqual(trial['usage'][field],value if complete else None)
                    # The producer's last usage file is retained as partial
                    # evidence, never promoted to complete cutoff accounting.
                    self.assertEqual(trial['instance_usage'][0]['input_tokens'],100)
                    self.assertIsNone(trial['usage']['cached_input_tokens'])
                    self.assertEqual(trial['success'],status == 'timeout')
