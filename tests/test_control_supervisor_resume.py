"""Restart the actual standalone supervisors; no inference or cloud needed."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import run_vanilla_codex_control as vanilla
import run_shared_codex_control as shared


class ResumeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.problem = self.base / 'problem.txt'
        self.problem.write_text('Test only: keep working until told to stop.')
        self.codex = self.base / 'fake-codex'
        self.codex.write_text('#!' + sys.executable + '\n' + '''
import json, pathlib, signal, sys, time
sys.stdin.read()
thread = 'thread-' + pathlib.Path.cwd().parent.name
if 'resume' in sys.argv:
    assert sys.argv[sys.argv.index('resume') + 1] == thread
print(json.dumps({'type': 'thread.started', 'thread_id': thread}), flush=True)
print(json.dumps({'type': 'item.completed', 'item': {'type': 'command_execution'}}), flush=True)
signal.signal(signal.SIGINT, lambda *args: sys.exit(0))
while True: time.sleep(0.05)
''')
        self.codex.chmod(0o700)
        for sig in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))

    def wait_state(self, path, predicate):
        until = time.monotonic() + 12
        while time.monotonic() < until:
            try:
                state = json.loads(path.read_text())
                if predicate(state):
                    return state
            except (FileNotFoundError, ValueError):
                pass
            time.sleep(0.05)
        self.fail('supervisor did not reach expected state: ' + str(path))

    def spawn(self, args):
        log = (self.base / f'supervisor-{time.time_ns()}.log').open('wb')
        self.addCleanup(log.close)
        process = subprocess.Popen([sys.executable, *map(str, args)], stdout=log, stderr=log)
        def stop():
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)
        self.addCleanup(stop)
        return process

    def restart_case(self, team):
        root = self.base / 'run'
        homes = []
        if team:
            shared.prepare(root, self.problem, 2)
            for i in range(2):
                home = self.base / f'auth-{i}'
                home.mkdir()
                (home / 'auth.json').write_text(json.dumps({'tokens': {'refresh_token': f'fake-{i}'}}))
                homes += ['--codex-home', str(home)]
            paths = [root / 'workers' / f'researcher-{i:02d}' / 'logs/status.json' for i in range(2)]
        else:
            vanilla.prepare_problem(root, self.problem)
            paths = [root / 'logs/status.json']
        script = TOOLS / ('run_shared_codex_control.py' if team else 'run_vanilla_codex_control.py')
        args = [script, '--root', root, '--hours', '0.05', '--writeup-minutes', '0.5',
                '--model', 'gpt-6.1-sol', '--codex', self.codex, '--resume', *homes]
        first = self.spawn(args)
        originals = [self.wait_state(p, lambda s: bool(s.get('thread_id'))) for p in paths]
        team_clock = json.loads((root / 'logs/status.json').read_text())['deadline_utc']
        first.terminate()
        self.assertEqual(first.wait(timeout=15), 75)
        logs = {str(p): p.read_bytes() for p in root.rglob('0001-research.events.jsonl')}
        second = self.spawn(args)
        resumed = [self.wait_state(p, lambda s: len(s.get('invocations', [])) >= 2) for p in paths]
        for old, new in zip(originals, resumed):
            for key in ('started_utc', 'writeup_utc', 'deadline_utc', 'thread_id'):
                self.assertEqual(old[key], new[key])
            self.assertEqual(new['invocations'][1]['argv'][1:3], ['exec', 'resume'])
            self.assertEqual(len(new['supervisor_restarts']), 1)
            self.assertGreaterEqual(new['tool_events'], 1)
        self.assertEqual(json.loads((root / 'logs/status.json').read_text())['deadline_utc'], team_clock)
        second.terminate()
        self.assertEqual(second.wait(timeout=15), 75)
        for path, content in logs.items():
            self.assertEqual(Path(path).read_bytes(), content)

    def test_solo_sigterm_restart_keeps_thread_clock_and_logs(self):
        self.restart_case(False)

    def test_team_sigterm_restart_keeps_all_threads_and_common_clock(self):
        self.restart_case(True)

    def prepared_run(self):
        root = self.base / 'run'
        vanilla.prepare_problem(root, self.problem)
        return root, vanilla.Run(root, 24, 90, str(self.codex), 'gpt-6.1-sol')

    def test_changed_configuration_or_problem_cannot_resume(self):
        root, run = self.prepared_run()
        with self.assertRaisesRegex(ValueError, 'configuration'):
            vanilla.Run(root, 48, 90, str(self.codex), 'gpt-6.1-sol', resume=True)
        (root / 'problem.txt').write_text('different question')
        with self.assertRaisesRegex(ValueError, 'changed'):
            vanilla.Run(root, 24, 90, str(self.codex), 'gpt-6.1-sol', resume=True)

    def test_expired_resume_does_not_make_a_model_call(self):
        root, run = self.prepared_run()
        with patch.object(vanilla.time, 'time', return_value=run.deadline + 10), \
             patch.object(vanilla.subprocess, 'Popen') as spawn:
            restored = vanilla.Run(root, 24, 90, str(self.codex), 'gpt-6.1-sol', resume=True)
            self.assertEqual(restored.run(), 0)
            spawn.assert_not_called()
        self.assertEqual(restored.state['status'], 'deadline_reached')

    def test_completed_run_is_not_reopened(self):
        root, run = self.prepared_run()
        run.state['status'] = 'completed'
        run.flush(True)
        with patch.object(vanilla.subprocess, 'Popen') as spawn:
            restored = vanilla.Run(root, 24, 90, str(self.codex), 'gpt-6.1-sol', resume=True)
            self.assertEqual(restored.run(), 0)
            spawn.assert_not_called()

    def test_duplicate_supervisor_rejected(self):
        root, _ = self.prepared_run()
        with vanilla.run_lock(root), self.assertRaisesRegex(ValueError, 'already owns'):
            with vanilla.run_lock(root):
                self.fail('second supervisor acquired the lock')

    def test_replay_recovers_native_id_from_unflushed_events(self):
        root, run = self.prepared_run()
        run.state['invocations'] = [{'number': 1, 'phase': 'research'}]
        run.flush(True)
        (root / 'logs/0001-research.events.jsonl').write_text(
            json.dumps({'type': 'thread.started', 'thread_id': 'durable-thread'}) + '\n' +
            json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 3}}) + '\n')
        restored = vanilla.Run(root, 24, 90, str(self.codex), 'gpt-6.1-sol', resume=True)
        self.assertEqual(restored.state['thread_id'], 'durable-thread')
        self.assertEqual(restored.state['usage_reports'], [{'invocation': 1, 'input_tokens': 3}])
        self.assertEqual(restored.state['invocations'][0]['interruption'], 'supervisor_restart')

    def test_orphan_native_process_must_exit_before_resume(self):
        root, run = self.prepared_run()
        run.state['invocations'] = [{'number': 1, 'phase': 'research', 'pid': os.getpid()}]
        run.flush(True)
        with self.assertRaisesRegex(ValueError, 'still be alive'):
            vanilla.Run(root, 24, 90, str(self.codex), 'gpt-6.1-sol', resume=True)


if __name__ == '__main__':
    unittest.main()
