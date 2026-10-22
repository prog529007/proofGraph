import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import run_shared_codex_control as shared


class SharedControlTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.problem = self.base / 'problem.txt'
        self.problem.write_text('Prove a finite mathematical statement.')
        self.root = self.base / 'run'
        for sig in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))

    def test_preparation_shared_notebook_private_workspaces_and_fixed_editor(self):
        receipt = shared.prepare(self.root, self.problem, 4)
        self.assertFalse(receipt['clock_started'])
        self.assertEqual(receipt['model_calls'], 0)
        for index in range(4):
            worker = self.root / 'workers' / f'researcher-{index:02d}'
            self.assertEqual((worker / 'problem.txt').read_bytes(), self.problem.read_bytes())
            prompt = (worker / 'research-prompt.txt').read_text()
            self.assertIn(str(self.root / 'workspace'), prompt)
            self.assertIn(f'researcher-{index:02d}', prompt)
            self.assertIn('group-readable and writable', prompt)
            self.assertEqual('You are also the final editor' in prompt, index == 0)
        with self.assertRaises(FileExistsError):
            shared.prepare(self.root, self.problem, 4)

    def test_native_continuation_preserves_permission_to_collaborate(self):
        shared.prepare(self.root, self.problem, 2)
        run = shared.TeamResearcher(self.root, 0, 2, time.time() + 60, 0.2, 'codex', 'gpt-6.1-sol')
        with patch.object(shared.vanilla.Run, 'invoke', return_value={'exit_code': 0}) as invoke:
            run.invoke('Continue. Do not delegate to other AI researchers.', 'research')
        prompt = invoke.call_args.args[0]
        self.assertNotIn('Do not delegate to other AI researchers.', prompt)
        self.assertIn('Coordinate only with your existing fixed team.', prompt)
        self.assertIn('Do not start additional AI agents', prompt)

    def test_real_two_process_clock_and_shared_visibility(self):
        shared.prepare(self.root, self.problem, 2)
        homes = []
        for index in range(2):
            home = self.base / f'auth-{index}'
            home.mkdir()
            (home / 'auth.json').write_text(json.dumps({'tokens': {'refresh_token': f'fake-{index}'}}))
            homes.extend(['--codex-home', str(home)])
        executable = self.base / 'fake-codex'
        executable.write_text('#!' + sys.executable + '\n' + '''
import json, pathlib, sys
prompt = sys.stdin.read()
cwd = pathlib.Path.cwd()
worker = cwd.parent.name
shared = cwd.parents[2] / 'workspace'
(shared / worker / 'contribution.md').write_text(worker)
(cwd / 'final-report.md').write_text('Candidate report only')
if worker == 'researcher-00':
    (shared / 'final-report.md').write_text('Team candidate report')
print(json.dumps({'type':'thread.started','thread_id':'thread-' + worker}))
print(json.dumps({'type':'turn.completed','usage':{'input_tokens':1,'output_tokens':1}}))
''')
        executable.chmod(0o700)
        result = shared.main(['--root', str(self.root), '--hours', '0.004',
            '--writeup-minutes', '0.1', '--model', 'gpt-6.1-sol',
            '--codex', str(executable), *homes])
        self.assertEqual(result, 0)
        state = json.loads((self.root / 'logs/status.json').read_text())
        self.assertEqual(state['status'], 'completed')
        self.assertTrue(state['final_report_present'])
        self.assertFalse(state['framework_imports'])
        self.assertTrue(state['clock_started'])
        self.assertNotIn('model_calls', state)
        for index in range(2):
            self.assertTrue((self.root / 'workspace' / f'researcher-{index:02d}/contribution.md').exists())
            worker = json.loads((self.root / 'workers' / f'researcher-{index:02d}/logs/status.json').read_text())
            self.assertEqual(worker['deadline_utc'], state['deadline_utc'])
            self.assertEqual(worker['thread_id'], f'thread-researcher-{index:02d}')
            self.assertGreaterEqual(len(worker['invocations']), 2)
            self.assertIn('resume', worker['invocations'][1]['argv'])

    def launch_arguments(self):
        shared.prepare(self.root, self.problem, 2)
        args = ['--root', str(self.root), '--hours', '0.004',
                '--writeup-minutes', '0.1', '--model', 'gpt-6.1-sol']
        for index in range(2):
            home = self.base / f'auth-{index}'
            home.mkdir()
            (home / 'auth.json').write_text(json.dumps({'tokens': {'refresh_token': f'fake-{index}'}}))
            args.extend(['--codex-home', str(home)])
        return args

    def test_spawn_failure_is_terminal_and_never_left_running(self):
        args = self.launch_arguments()
        with patch.object(shared.subprocess, 'Popen', side_effect=FileNotFoundError('fixture missing executable')):
            self.assertEqual(shared.main(args), 1)
        state = json.loads((self.root / 'logs/status.json').read_text())
        self.assertEqual(state['status'], 'failed')
        self.assertIn('FileNotFoundError', state['failure_reason'])
        self.assertTrue(state['clock_started'])
        with self.assertRaisesRegex(ValueError, 'already started'):
            shared.main(args)

    def test_new_team_continuation_preserves_threads_and_original_clock(self):
        args = self.launch_arguments()
        executable = self.base / 'fake-codex'
        executable.write_text('#!' + sys.executable + '\n' + '''
import json,pathlib,sys
sys.stdin.read()
worker=pathlib.Path.cwd().parent.name
thread='thread-'+worker
if 'resume' in sys.argv:
    assert sys.argv[sys.argv.index('resume')+1]==thread
print(json.dumps({'type':'thread.started','thread_id':thread}))
print(json.dumps({'type':'turn.completed','usage':{'input_tokens':1,'output_tokens':1}}))
''')
        executable.chmod(0o700)
        args.extend(['--codex', str(executable)])
        self.assertEqual(shared.main(args), 0)
        original = (self.root / 'logs/status.json').read_bytes()
        target = self.base / 'continued'
        shared.prepare(target, self.problem, 2)
        args[args.index('--root')+1] = str(target)
        args.extend(['--continue-from', str(self.root)])
        self.assertEqual(shared.main(args), 0)
        current = json.loads((target / 'logs/status.json').read_text())
        self.assertEqual(current['continuation']['source_root'], str(self.root))
        for i in range(2):
            state = json.loads((target/'workers'/f'researcher-{i:02d}'/'logs/status.json').read_text())
            self.assertEqual(state['thread_id'], f'thread-researcher-{i:02d}')
            self.assertIn('resume', state['invocations'][0]['argv'])
        self.assertEqual((self.root / 'logs/status.json').read_bytes(), original)

    def test_team_recovery_retains_common_deadline_and_worker_threads(self):
        args = self.launch_arguments()
        with patch.object(shared.subprocess, 'Popen', side_effect=FileNotFoundError('fixture')):
            self.assertEqual(shared.main(args), 1)
        original = json.loads((self.root / 'logs/status.json').read_text())
        # A process that died before spawning a worker can recover that same
        # fixed team. The failed launch still consumed part of its allocation.
        with patch.object(shared.subprocess, 'Popen', side_effect=FileNotFoundError('fixture')):
            self.assertEqual(shared.main(args + ['--resume']), 1)
        recovered = json.loads((self.root / 'logs/status.json').read_text())
        self.assertEqual(recovered['started_utc'], original['started_utc'])
        self.assertEqual(recovered['deadline_utc'], original['deadline_utc'])
        self.assertEqual(recovered['deadline_unix_seconds'], original['deadline_unix_seconds'])
        self.assertEqual(len(recovered['recoveries']), 1)

    def test_team_recovery_rejects_new_allocation_and_changed_login_paths(self):
        args = self.launch_arguments()
        with patch.object(shared.subprocess, 'Popen', side_effect=FileNotFoundError('fixture')):
            self.assertEqual(shared.main(args), 1)
        changed = list(args)
        changed[changed.index('--hours') + 1] = '0.008'
        with self.assertRaisesRegex(ValueError, 'original team'):
            shared.main(changed + ['--resume'])

    def test_worker_recovery_reuses_thread_and_common_deadline(self):
        shared.prepare(self.root, self.problem, 2)
        deadline = time.time() + 300
        worker = shared.TeamResearcher(self.root, 0, 2, deadline, 1, 'codex', 'gpt-6.1-sol')
        worker.state['thread_id'] = 'existing-team-thread'
        worker.flush(True)
        worker.close()
        recovered = shared.TeamResearcher(self.root, 0, 2, deadline, 1, 'codex', 'gpt-6.1-sol', resume=True)
        self.addCleanup(recovered.close)
        self.assertEqual(recovered.state['thread_id'], 'existing-team-thread')
        self.assertEqual(recovered.deadline, deadline)

    def test_worker_user_lookup_includes_sbin_with_minimal_service_path(self):
        args = self.launch_arguments() + ['--worker-user', 'first', '--worker-user', 'second']
        account = SimpleNamespace(pw_name='first', pw_dir='/home/first')
        with patch.dict(os.environ, {'PATH': '/usr/bin:/bin'}), \
             patch.object(shared.os, 'geteuid', return_value=0), \
             patch.object(shared.pwd, 'getpwnam', return_value=account), \
             patch.object(shared.shutil, 'which', return_value='/usr/sbin/runuser') as lookup, \
             patch.object(shared.subprocess, 'Popen', side_effect=FileNotFoundError('fixture')) as spawn:
            self.assertEqual(shared.main(args), 1)
        self.assertIn('/usr/sbin', lookup.call_args.kwargs['path'].split(':'))
        self.assertEqual(spawn.call_args.args[0][:4], ['/usr/sbin/runuser', '-u', 'first', '--'])


if __name__ == '__main__':
    unittest.main()
