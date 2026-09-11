from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from proofgraph_research.experiment_budget import ModelBudget
from proofgraph_research.experiment_isolation import offline_argv
from proofgraph_research.experiment_process import supervise
from proofgraph_research.experiment_spec import ExperimentError


def amount(n, calls=1):
    return dict(input_tokens=n, output_tokens=n, cost_microusd=n, model_requests=calls)


class ControlsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def test_concurrent_admission_and_crash_reservations(self):
        ledger = ModelBudget.create(self.root / 'budget.sqlite', amount(10, 10))
        def reserve(index):
            try:
                ModelBudget(ledger.path).reserve(f'call-{index}', 'critic', amount(3))
                return True
            except ExperimentError:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(reserve, range(12))), 3)
        snapshot = ModelBudget(ledger.path).snapshot()
        self.assertEqual(snapshot['charged'], amount(9, 3))
        self.assertTrue(all(call['state'] == 'reserved' for call in snapshot['calls']))
        with self.assertRaises(FileExistsError):
            ModelBudget.create(ledger.path, amount(100))

    def test_settlement_refunds_only_known_usage_once(self):
        ledger = ModelBudget.create(self.root / 'budget.sqlite', amount(10, 2))
        ledger.reserve('one', 'worker', amount(10))
        with self.assertRaises(ExperimentError):
            ledger.settle('one', amount(11))
        self.assertEqual(ledger.snapshot()['charged'], amount(10))
        ledger.settle('one', amount(4))
        ledger.reserve('two', 'critic', amount(6))
        for operation in (lambda: ledger.settle('one', amount(0)),
                          lambda: ledger.reserve('one', 'worker', amount(0)),
                          lambda: ledger.reserve('three', 'retry', amount(0))):
            with self.assertRaises(ExperimentError):
                operation()
        self.assertEqual(ledger.snapshot()['charged'], amount(10, 2))

    def test_missing_ledger_cannot_reset_budget(self):
        with self.assertRaises(sqlite3.OperationalError):
            ModelBudget(self.root / 'absent').snapshot()
        self.assertFalse((self.root / 'absent').exists())

    def test_fault_kills_at_frozen_offset_and_retains_outputs(self):
        script = 'import time; from pathlib import Path; Path("proof").write_text("candidate"); time.sleep(5)'
        job = dict(argv=[sys.executable, '-c', script], cwd=self.root,
                   env=dict(os.environ), output=self.root)
        result = supervise([job], 3000, 100000, faults=[dict(instance=0, after_ms=300)])
        self.assertEqual(result['status'], 'failed')
        self.assertTrue((self.root / 'proof').exists())
        self.assertIn('fault_kill', [event['kind'] for event in result['events']])
        self.assertLess(result['elapsed_ms'], 2000)

    @unittest.skipUnless(sys.platform == 'darwin' and Path('/Applications/Xcode.app/Contents/Developer/usr/bin/python3').exists(), 'macOS Xcode Python Seatbelt test')
    def test_offline_sandbox_denies_sibling_reads_network_fork_and_writes(self):
        work = self.root / 'work'
        work.mkdir()
        output = work / 'out'
        output.mkdir()
        secret = self.root / 'secret'
        secret.write_text('excluded')
        code = '''import os, socket, sys
from pathlib import Path
for name, operation in [
 ('read', lambda: Path(sys.argv[1]).read_text()),
 ('write', lambda: Path(sys.argv[1]).write_text('bad')),
 ('network', lambda: socket.create_connection(('127.0.0.1', int(sys.argv[3])), timeout=1)),
 ('fork', os.fork)]:
 try:
  operation()
 except OSError:
  continue
 raise SystemExit('unexpected permission: ' + name)
Path(sys.argv[2]).write_text('passed')
'''
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            argv = ['/Applications/Xcode.app/Contents/Developer/usr/bin/python3', '-B', '-c', code,
                    str(secret), str(output / 'result'), str(listener.getsockname()[1])]
            command = {'bindings': [argv[0]]}
            wrapped = offline_argv(argv, command, work, output, ['/Applications/Xcode.app'])
            result = subprocess.run(wrapped, cwd=work, capture_output=True, text=True,
                                    env={'HOME': str(output), 'TMPDIR': str(output)}, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual((output / 'result').read_text(), 'passed')
        self.assertEqual(secret.read_text(), 'excluded')

class ControlsIntegrationTests(unittest.TestCase):
    def setUp(self):
        from tests import test_research_experiment as fixtures
        self.fixture = fixtures.ExperimentTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.spec = self.fixture.spec
        self.spec.update(schema_version=2, controls=dict(
            isolation='declared', read_paths=[], admission_budget=None, faults=[]))

    def test_version_two_freeze_run_and_budget_receipt(self):
        self.spec['controls']['admission_budget'] = amount(100, 2)
        # Trusted fixture acts as a model adapter; no actual provider call.
        script = self.fixture.producer.read_text()
        script += '''
from proofgraph_research.experiment_budget import ModelBudget
ledger = ModelBudget(request['model_budget'])
ledger.reserve('worker-first', 'worker', dict(input_tokens=50,output_tokens=10,cost_microusd=20,model_requests=1))
ledger.settle('worker-first', dict(input_tokens=30,output_tokens=8,cost_microusd=10,model_requests=1))
'''
        self.fixture.producer.write_text(script)
        trial = self.fixture.execute()['trials'][0]
        self.assertTrue(trial['success'], trial)
        self.assertEqual(trial['model_budget']['charged']['input_tokens'], 30)
        self.assertEqual(trial['model_budget']['coverage'], 'admitted_calls_only')

    def test_native_adapters_reject_unimplemented_admission(self):
        from proofgraph_research.experiment_spec import validate
        self.spec['arms'][0]['adapter'] = 'adaptive-single'
        self.spec['controls']['admission_budget'] = amount(100)
        with self.assertRaisesRegex(ExperimentError, 'native adapters'):
            validate(self.spec)

    def test_fault_plan_cannot_silently_target_absent_worker(self):
        from proofgraph_research.experiment_spec import validate
        self.spec['controls']['faults'] = [dict(instance=1, after_ms=10)]
        with self.assertRaisesRegex(ExperimentError, 'outside an arm'):
            validate(self.spec)
