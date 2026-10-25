"""Restart the actual standalone supervisors; no inference or cloud needed."""
import json
import os
from pathlib import Path
import signal
import shutil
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

    def restart_case(self, team, resources=False):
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
        if resources:
            args += ['--worker-systemd-slice', 'proofgraph-control-unit-test.slice',
                     '--worker-memory-mib', '128', '--worker-memory-high-mib', '96',
                     '--worker-unit-prefix', 'proofgraph-control-unit-test']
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

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0 and shutil.which('systemd-run'),
                         'real worker scope recovery requires Linux root and systemd')
    def test_team_memory_scopes_resume_each_thread_without_moving_clock(self):
        probe = subprocess.run(['systemd-run', '--scope', '--quiet', '--collect',
            '--unit', f'proofgraph-control-probe-{os.getpid()}-{time.time_ns()}',
            '--property', 'MemoryMax=128M', '--property', 'OOMPolicy=continue',
            '--', '/bin/true'], capture_output=True)
        if probe.returncode:
            self.skipTest('the systemd manager is unavailable')
        self.restart_case(True, resources=True)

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

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('bwrap') and shutil.which('cc'),
                         'closed process recovery requires Linux, Bubblewrap and a C compiler')
    def test_closed_supervisor_sigkill_recovers_native_state_with_real_namespace(self):
        # A static fake native client exercises the real namespace and process
        # lifecycle without authenticating or consuming inference. Network denial
        # of mathematical commands is qualified separately with the stock client.
        probe = subprocess.run(['bwrap', '--unshare-all', '--share-net', '--ro-bind', '/', '/',
                                '--', '/bin/true'], capture_output=True)
        if probe.returncode:
            self.skipTest('Bubblewrap namespaces are unavailable in this environment')
        temporary = tempfile.TemporaryDirectory(prefix='.closed-native-recovery-', dir=Path.home())
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        source = self.base / 'native-canary.c'
        source.write_text(r'''
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void finish(int sig) { (void)sig; _exit(0); }
int main(int argc,char **argv) {
  while (getchar()!=EOF) {}
  for(int i=1;i+1<argc;i++) {
    if(!strcmp(argv[i],"resume") && strcmp(argv[i+1],"closed-native-canary")) return 2;
    if(!strcmp(argv[i],"--output-last-message")) {
      FILE *f=fopen(argv[i+1],"w");if(!f)return 3;fputs("canary",f);fclose(f);
    }
  }
  signal(SIGINT,finish);signal(SIGTERM,finish);
  puts("{\"type\":\"thread.started\",\"thread_id\":\"closed-native-canary\"}");
  puts("{\"type\":\"item.completed\",\"item\":{\"type\":\"command_execution\"}}");
  fflush(stdout);for(;;)pause();
}
''')
        native = self.base / 'native-canary'
        compiled = subprocess.run(['cc', '-static', '-O2', str(source), '-o', str(native)], capture_output=True)
        if compiled.returncode:
            self.skipTest('a static C runtime is unavailable')
        shutil.copy2(native, native.with_name('codex-code-mode-host'))
        tools = self.base / 'declared-runtime'
        tools.mkdir()
        home = self.base / 'closed-source-auth'
        home.mkdir()
        (home / 'auth.json').write_text('{"tokens":{"refresh_token":"synthetic-only"}}')
        root = self.base / 'closed-run'
        vanilla.prepare_problem(root, self.problem, 'disabled')
        path = root / 'logs/status.json'
        args = [TOOLS / 'run_vanilla_codex_control.py', '--root', root,
                '--hours', '0.05', '--writeup-minutes', '0.5', '--model', 'gpt-6.1-sol',
                '--codex', native, '--research-network', 'disabled', '--codex-home', home,
                '--bubblewrap', shutil.which('bwrap'), '--read-only-path', tools,
                '--command-search-path', tools, '--resume']
        first = self.spawn(args)
        original = self.wait_state(path, lambda s: bool(s.get('thread_id')))
        first.kill()
        self.assertEqual(first.wait(timeout=10), -signal.SIGKILL)
        old_pid = original['invocations'][0]['pid']
        until = time.monotonic() + 10
        while time.monotonic() < until:
            try:
                os.kill(old_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(.05)
        second = self.spawn(args)
        restored = self.wait_state(path, lambda s: len(s.get('invocations', [])) >= 2)
        for key in ('thread_id', 'started_utc', 'writeup_utc', 'deadline_utc'):
            self.assertEqual(original[key], restored[key])
        self.assertEqual(restored['invocations'][0]['interruption'], 'supervisor_restart')
        self.assertEqual(restored['closed_access']['hosted_search'], 'disabled')
        self.assertEqual(restored['closed_access']['model_transport'], 'enabled')
        self.assertEqual(len(restored['supervisor_restarts']), 1)
        second.terminate()
        self.assertEqual(second.wait(timeout=15), 75)


if __name__ == '__main__':
    unittest.main()
