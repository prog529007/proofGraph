"""Test the plain CLI clock/logger without invoking a model or ProofGraph."""
import importlib.util
import json
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("vanilla_clock", ROOT / "tools/run_vanilla_codex_control.py")
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)


class VanillaControlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous = signal.getsignal(sig)
            self.addCleanup(signal.signal, sig, previous)
        self.executable = self.root / 'fake-codex'
        self.executable.write_text(f'''#!{sys.executable}
import json, sys
from pathlib import Path
prompt = sys.stdin.read()
args = sys.argv[1:]
assert args[0] == 'exec'
assert args[args.index('--model') + 1] == 'gpt-6.1-sol'
assert 'model_reasoning_effort="xhigh"' in args
assert args[args.index('--disable') + 1] == 'multi_agent'
if 'resume' in args:
    assert args[args.index('resume') + 1] == 'same-native-thread'
Path(args[args.index('--output-last-message') + 1]).write_text('READY')
print(json.dumps({{'type':'thread.started', 'thread_id':'same-native-thread'}}), flush=True)
print(json.dumps({{'type':'turn.started'}}), flush=True)
print(json.dumps({{'type':'turn.completed', 'usage':{{'input_tokens':10,'output_tokens':2}}}}), flush=True)
''')
        self.executable.chmod(0o700)

    def make_run(self, **kwargs):
        return clock.Run(self.root, kwargs.get('hours', 12), kwargs.get('writeup', 60),
                         str(self.executable), 'gpt-6.1-sol')

    def test_pinned_model_and_native_resume_without_framework(self):
        run = self.make_run()
        first = run.invoke('Connection test only.', 'research')
        second = run.invoke('Continue the same conversation.', 'research')
        for result in (first, second):
            self.assertEqual(result['exit_code'], 0)
            self.assertTrue(result['turn_completed'])
            self.assertIsNone(result['interruption'])
        self.assertNotIn('resume', first['argv'])
        self.assertIn('resume', second['argv'])
        self.assertEqual(run.state['thread_id'], 'same-native-thread')
        self.assertEqual(run.state['model'], 'gpt-6.1-sol')
        self.assertFalse(run.state['framework_imports'])
        self.assertEqual(len(run.state['usage_reports']), 2)
        self.assertAlmostEqual(run.deadline - run.start, 43200)
        self.assertAlmostEqual(run.deadline - run.writeup, 3600)
        with self.assertRaises(RuntimeError):
            self.make_run()

    def test_rejects_thread_switch(self):
        run = self.make_run()
        run.current = {'number': 1}
        run.event(json.dumps({'type': 'thread.started', 'thread_id': 'original'}).encode())
        with self.assertRaises(RuntimeError):
            run.event(json.dumps({'type': 'thread.started', 'thread_id': 'different'}).encode())

    def test_reporting_must_fit_original_deadline(self):
        with self.assertRaises(ValueError):
            self.make_run(hours=1, writeup=60)
        with self.assertRaises(ValueError):
            self.make_run(hours=12, writeup=0)

    def test_nonfinite_deadlines_are_rejected(self):
        for hours, minutes in ((float('inf'), 60), (float('nan'), 60),
                               (12, float('nan')), (12, float('inf'))):
            with self.subTest(hours=hours, minutes=minutes), self.assertRaises(ValueError):
                self.make_run(hours=hours, writeup=minutes)

    def test_prepare_same_problem_without_model_or_clock(self):
        problem = self.root / 'common.txt'
        payload = 'Find a cycle of length 4, 8, or 16.\n'.encode()
        problem.write_bytes(payload)
        destination = self.root / 'fresh-control'
        with patch.object(clock.subprocess, 'Popen') as popen:
            self.assertEqual(clock.main([
                '--root', str(destination), '--problem', str(problem), '--prepare-only',
                '--hours', '12', '--writeup-minutes', '90', '--model', 'gpt-6.1-sol']), 0)
        popen.assert_not_called()
        self.assertEqual((destination / 'problem.txt').read_bytes(), payload)
        prompt = (destination / 'research-prompt.txt').read_text()
        self.assertIn(payload.decode(), prompt)
        self.assertIn('{{DEADLINE_UTC}}', prompt)
        self.assertFalse((destination / 'logs/status.json').exists())
        receipt = json.loads((destination / 'preparation.json').read_text())
        self.assertEqual(receipt['problem_sha256'], clock.hashlib.sha256(payload).hexdigest())
        self.assertFalse(receipt['clock_started'])
        with self.assertRaises(FileExistsError):
            clock.prepare_problem(destination, problem)
        self.assertEqual((destination / 'research-prompt.txt').read_text(), prompt)

    def test_invalid_prepare_does_not_create_root(self):
        problem = self.root / 'empty.txt'
        problem.write_text('  ')
        destination = self.root / 'invalid-control'
        with self.assertRaises(ValueError):
            clock.prepare_problem(destination, problem)
        self.assertFalse(destination.exists())


if __name__ == '__main__':
    unittest.main()
