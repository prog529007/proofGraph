"""Test the plain CLI clock/logger without invoking a model or ProofGraph."""
import importlib.util
import json
from pathlib import Path
import signal
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("vanilla_clock", ROOT / "tools/run_vanilla_codex_control.py")
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)


class VanillaControlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='.proofgraph-control-test-', dir=Path.home())
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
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

    def test_large_or_nonobject_lines_do_not_hide_the_next_event(self):
        run = self.make_run()
        run.current = {"number": 1}
        with patch.object(clock, "MAX_EVENT_BYTES", 128):
            lines = clock.EventLines(run.event)
            lines.feed(b'[]\n{"type":"item.completed","item":null}\n' + b'x' * 100)
            lines.feed(b'x' * 30 + b'\n{"type":"thread.')
            lines.feed(b'started","thread_id":"retained-thread"}')
            lines.finish()
        self.assertEqual(run.state["unparsed_event_lines"], 3)
        self.assertEqual(run.state["thread_id"], "retained-thread")

    def test_launch_error_is_retained_with_the_attempt(self):
        run = self.make_run()
        self.executable.unlink()
        attempt = run.invoke("Check launch failure handling.", "research")
        self.assertIsNone(attempt["exit_code"])
        self.assertIn("Could not start Codex", attempt["reported_error"])
        self.assertIn("finished_utc", attempt)
        status = json.loads((self.root / "logs" / "status.json").read_text())
        self.assertEqual(status["invocations"], [attempt])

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

    def closed_fixture(self, **overrides):
        native = self.root / 'native-codex'
        native.write_bytes(b'\x7fELF-not-a-real-client')
        native.chmod(0o700)
        helper = native.with_name('codex-code-mode-host')
        helper.write_bytes(b'\x7fELF-not-a-real-helper')
        helper.chmod(0o700)
        home = self.root / 'operator-home'
        home.mkdir(exist_ok=True)
        (home / 'auth.json').write_text('{"synthetic": "private"}')
        (home / 'config.toml').write_text('web_search="live"\n')
        tools = self.root / 'tools'
        tools.mkdir(exist_ok=True)
        destination = self.root / 'closed-run'
        problem = self.root / 'problem.txt'
        problem.write_text('Prove a statement using the supplied background.\n')
        if not destination.exists():
            clock.prepare_problem(destination, problem, 'disabled')
        arguments = dict(root=destination, executable=native, codex_home=home,
                         bubblewrap=self.executable, read_only_paths=[tools],
                         command_search_paths=[tools])
        arguments.update(overrides)
        with patch.object(clock.sys, 'platform', 'linux'):
            access = clock.ClosedAccess(**arguments)
        self.addCleanup(access.close)
        return destination, native, access

    def test_closed_preparation_freezes_information_profile(self):
        root, native, access = self.closed_fixture()
        prompt = (root / 'research-prompt.txt').read_text()
        self.assertIn('Research internet access is disabled', prompt)
        self.assertNotIn('proof tools and internet', prompt)
        with self.assertRaisesRegex(ValueError, 'differs from the prepared'):
            clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol')
        with self.assertRaisesRegex(ValueError, 'explicit closed sandbox'):
            clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled')
        self.assertFalse((root / 'logs/status.json').exists())

    def test_closed_preparation_detects_modified_inputs(self):
        root, native, access = self.closed_fixture()
        (root / 'research-prompt.txt').write_text('A different problem')
        with self.assertRaisesRegex(ValueError, 'was changed'):
            clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        self.assertFalse(access.state_directory.exists())

    def test_closed_native_resume_uses_same_private_state_and_no_search(self):
        root, native, access = self.closed_fixture()
        run = clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        commands = []

        def fake_namespace(command):
            commands.append(list(command))
            command = [str(self.executable), *command[1:]]
            output_index = command.index('--output-last-message') + 1
            command[output_index] = str(root / 'logs' / Path(command[output_index]).name)
            return command

        with patch.object(access, 'wrap', side_effect=fake_namespace):
            for prompt in ('Test only.', 'Continue the same test.'):
                self.assertEqual(run.invoke(prompt, 'research')['exit_code'], 0)
        self.assertEqual(run.state['thread_id'], 'same-native-thread')
        self.assertNotIn('resume', commands[0])
        self.assertIn('resume', commands[1])
        self.assertFalse((access.state_directory / 'config.toml').exists())
        self.assertEqual((access.state_directory / 'auth.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual(access.state_directory.stat().st_mode & 0o777, 0o700)
        for command in commands:
            self.assertNotIn('--dangerously-bypass-approvals-and-sandbox', command)
            self.assertIn('--ignore-user-config', command)
            self.assertIn('--ignore-rules', command)
            self.assertIn('--strict-config', command)
            configs = tomllib.loads('\n'.join(command[index + 1] for index, item in
                                            enumerate(command) if item == '--config'))
            self.assertEqual(configs['web_search'], 'disabled')
            self.assertFalse(configs['permissions']['closed_research']['network']['enabled'])
            self.assertEqual(configs['shell_environment_policy']['inherit'], 'none')
            self.assertEqual(configs['model_reasoning_effort'], 'xhigh')
            for feature in clock.DISABLED_HOSTED_FEATURES:
                self.assertFalse(configs['features'][feature])
        self.assertEqual(run.state['closed_access']['linux_live_qualification'], 'required')
        self.assertIn('may remain readable', run.state['closed_access']['proc_metadata'])
        self.assertEqual(run.state['closed_access']['native_sandbox_alias'], clock.SANDBOX_EXECUTABLE)

    def test_closed_namespace_mounts_only_declared_inputs_and_private_state(self):
        root, native, access = self.closed_fixture()
        argv = access.wrap([str(native), 'exec'])
        triples = list(zip(argv, argv[1:], argv[2:]))
        self.assertIn(('--ro-bind', str(native), clock.SANDBOX_EXECUTABLE), triples)
        self.assertIn(('--ro-bind', str(access.code_mode_host), str(access.code_mode_host)), triples)
        self.assertIn(('--bind', str(root / 'workspace'), '/workspace'), triples)
        self.assertIn(('--bind', str(access.state_directory), clock.STATE_MOUNT), triples)
        self.assertNotIn(str(access.auth.parent), argv)
        for flag in ('--bind', '--ro-bind'):
            self.assertNotIn((flag, str(root.parent)), list(zip(argv, argv[1:])))
        self.assertIn('--clearenv', argv)
        self.assertIn('--share-net', argv)  # Only the trusted client keeps model transport.
        policy = tomllib.loads('policy=' + access.configuration()['permissions.closed_research.filesystem'])['policy']
        for denied in ('/proc', clock.STATE_MOUNT, clock.LOG_MOUNT, clock.RUNTIME_MOUNT):
            self.assertEqual(policy[denied], 'deny')
        self.assertEqual(policy[str(native)], 'read')
        self.assertEqual(policy[clock.SANDBOX_EXECUTABLE], 'read')
        command_path = json.loads(access.configuration()['shell_environment_policy.set.PATH'])
        self.assertEqual(command_path.split(':')[0], clock.RUNTIME_MOUNT)
        path_index = next(index for index, item in enumerate(argv) if item == 'PATH')
        self.assertEqual(argv[path_index + 1], command_path)
        for name in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
            self.assertEqual(json.loads(access.configuration()['shell_environment_policy.set.' + name]), '2')
            self.assertEqual(argv[argv.index(name) + 1], '2')
        self.assertEqual(policy['/workspace'], 'write')

    def test_closed_rejects_broad_or_private_mounts_and_symlink_aliases(self):
        self.closed_fixture()
        alias = self.root / 'credential-alias'
        alias.symlink_to(self.root / 'operator-home', target_is_directory=True)
        for path in (Path('/'), self.root, self.root / 'operator-home', alias,
                     Path('/proc'), self.root / 'closed-run'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'overlaps private'):
                self.closed_fixture(read_only_paths=[path])

    def test_closed_rejects_missing_tools_wrappers_and_unsupported_hosts(self):
        for override in ({'read_only_paths': []}, {'command_search_paths': []},
                         {'executable': self.executable}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                self.closed_fixture(**override)
        root, native, access = self.closed_fixture()
        with patch.object(clock.sys, 'platform', 'darwin'), self.assertRaisesRegex(ValueError, 'requires Linux'):
            clock.ClosedAccess(root, native, access.auth.parent, self.executable,
                               access.read_only_paths, access.command_search_paths)

    def test_closed_rejects_missing_command_host_before_model_launch(self):
        root, native, access = self.closed_fixture()
        access.code_mode_host.unlink()
        with self.assertRaisesRegex(ValueError, 'codex-code-mode-host'):
            clock.ClosedAccess(root, native, access.auth.parent, self.executable,
                               access.read_only_paths, access.command_search_paths)

    def test_closed_returns_rotated_authentication_to_exclusive_source(self):
        root, native, access = self.closed_fixture()
        clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        rotated = '{"synthetic": "rotated-private"}'
        (access.state_directory / 'auth.json').write_text(rotated)
        access.close()
        self.assertEqual(access.auth.read_text(), rotated)
        self.assertEqual(access.auth.stat().st_mode & 0o777, 0o600)
        access.close()

    def test_closed_supervisor_resume_preserves_thread_clock_and_rotated_grant(self):
        root, native, access = self.closed_fixture()
        run = clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)

        def fake_namespace(command):
            command = [str(self.executable), *command[1:]]
            output_index = command.index('--output-last-message') + 1
            command[output_index] = str(root / 'logs' / Path(command[output_index]).name)
            return command

        with patch.object(access, 'wrap', side_effect=fake_namespace):
            self.assertEqual(run.invoke('Test only.', 'research')['exit_code'], 0)
        original = {key: run.state[key] for key in ('thread_id', 'started_utc', 'writeup_utc', 'deadline_utc')}
        run.state['status'] = 'interrupted'
        run.flush(True)
        rotated = '{"synthetic":"rotated-during-first-supervisor"}'
        (access.state_directory / 'auth.json').write_text(rotated)
        access.close()
        restored_access = clock.ClosedAccess(root, native, access.auth.parent, self.executable,
            access.read_only_paths, access.command_search_paths, resume=True)
        self.addCleanup(restored_access.close)
        restored = clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', restored_access, resume=True)
        self.assertEqual({key: restored.state[key] for key in original}, original)
        with patch.object(restored_access, 'wrap', side_effect=fake_namespace):
            self.assertEqual(restored.invoke('Continue the same test.', 'research')['exit_code'], 0)
        self.assertEqual(restored.state['thread_id'], 'same-native-thread')
        self.assertEqual(len(restored.state['invocations']), 2)
        self.assertEqual(len(restored.state['supervisor_restarts']), 1)
        self.assertEqual((restored_access.state_directory / 'auth.json').read_text(), rotated)
        self.assertEqual(access.auth.read_text(), rotated)

    def test_closed_resume_rejects_changed_runtime_before_leasing_authentication(self):
        root, native, access = self.closed_fixture()
        run = clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        run.state['status'] = 'interrupted'
        run.flush(True)
        access.close()
        native.write_bytes(b'\x7fELF-changed-native-runtime')
        restored = clock.ClosedAccess(root, native, access.auth.parent, self.executable,
            access.read_only_paths, access.command_search_paths, resume=True)
        with self.assertRaisesRegex(ValueError, 'configuration'):
            clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', restored, resume=True)
        self.assertIsNone(restored._auth_lock)

    def test_closed_resume_rejects_external_grant_change_and_releases_lock(self):
        root, native, access = self.closed_fixture()
        run = clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        run.state['status'] = 'interrupted'
        run.flush(True)
        access.close()
        access.auth.write_text('{"synthetic":"externally-replaced"}')
        restored = clock.ClosedAccess(root, native, access.auth.parent, self.executable,
            access.read_only_paths, access.command_search_paths, resume=True)
        with self.assertRaisesRegex(ValueError, 'outside its exclusive'):
            clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', restored, resume=True)
        self.assertIsNone(restored._auth_lock)

    def test_closed_shared_mount_is_exact_and_does_not_expose_other_workers(self):
        _, native, original = self.closed_fixture()
        team = self.root / 'team'
        shared = team / 'workspace'
        worker = team / 'workers/researcher-00'
        shared.mkdir(parents=True)
        worker.mkdir(parents=True)
        access = clock.ClosedAccess(worker, native, original.auth.parent, self.executable,
            original.read_only_paths, original.command_search_paths, shared_workspace=shared)
        triples = list(zip(access.wrap([str(native)]), access.wrap([str(native)])[1:],
                           access.wrap([str(native)])[2:]))
        self.assertIn(('--bind', str(shared), '/shared'), triples)
        policy = tomllib.loads('policy=' + access.configuration()['permissions.closed_research.filesystem'])['policy']
        self.assertEqual(policy['/shared'], 'write')
        self.assertEqual(policy['/workspace'], 'write')
        self.assertNotIn(str(team), policy)
        sibling = team / 'workers/researcher-01'
        sibling.mkdir()
        with self.assertRaisesRegex(ValueError, 'overlaps private'):
            clock.ClosedAccess(worker, native, original.auth.parent, self.executable,
                [sibling], [sibling], shared_workspace=shared)
        with self.assertRaisesRegex(ValueError, 'dedicated sibling notebook'):
            clock.ClosedAccess(worker, native, original.auth.parent, self.executable,
                original.read_only_paths, original.command_search_paths, shared_workspace=team)
    def test_closed_stops_if_forbidden_hosted_tool_appears(self):
        root, native, access = self.closed_fixture()
        run = clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        run.event(json.dumps({'type': 'item.started', 'item': {'type': 'web_search'}}).encode())
        self.assertTrue(run.stop_requested)
        self.assertEqual(run.state['status'], 'failed')

    def test_closed_configuration_matches_adaptive_disabled_hosted_features(self):
        # The control itself stays standalone. This test catches policy drift.
        from proofgraph_research.codex_worker import CODEX_DISABLED_HOSTED_FEATURES
        self.assertEqual(clock.DISABLED_HOSTED_FEATURES, CODEX_DISABLED_HOSTED_FEATURES)

    def test_closed_checkpoints_capture_drafts_without_native_authentication_state(self):
        from proofgraph_research.research_checkpoints import CheckpointCollector
        root, native, access = self.closed_fixture()
        run = clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        run.flush(True)
        draft = root / 'workspace' / 'proof.md'
        draft.write_text('An initial proof draft.')
        collector = CheckpointCollector(root)
        first = collector.capture()
        draft.write_text('A revised proof draft.')
        second = collector.capture()
        manifests = [json.loads((directory / 'manifest.json').read_text()) for directory in (first, second)]
        self.assertNotEqual(manifests[0]['drafts'][0]['digest'], manifests[1]['drafts'][0]['digest'])
        self.assertEqual(draft.read_text(), 'A revised proof draft.')
        for manifest in manifests:
            self.assertEqual([row['path'] for row in manifest['drafts']], ['workspace/proof.md'])
            self.assertNotIn('auth.json', json.dumps(manifest))
        self.assertEqual((access.state_directory / 'auth.json').read_text(), '{"synthetic": "private"}')

    def test_closed_rejects_symlink_workspaces(self):
        root, native, access = self.closed_fixture()
        (root / 'workspace').symlink_to(self.root / 'tools', target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'must not be symlinks'):
            clock.Run(root, 6, 36, str(native), 'gpt-6.1-sol', 'disabled', access)
        self.assertFalse(access.state_directory.exists())


if __name__ == '__main__':
    unittest.main()
