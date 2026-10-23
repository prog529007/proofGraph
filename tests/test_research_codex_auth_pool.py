from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from proofgraph_research.codex_auth_pool import (
    CodexAuthPoolError, codex_auth_pool_slots, lease_codex_auth,
)
from proofgraph_research.codex_worker import (
    CODEX_BUBBLEWRAP_STATE_MOUNT, CodexCliResearchWorker,
    CodexFilesystemIsolation, CodexWorkerConfigurationError, _ProcessCapture,
)
from tests import test_research_codex_worker as worker_fixture


def write_fake_auth(slot, generation):
    """Only synthetic tokens are used anywhere in this test module."""
    pending = slot / "auth.json.next"
    pending.write_text(json.dumps({"auth_mode": "chatgpt", "tokens": {
        "refresh_token": "synthetic-refresh-" + generation,
        "access_token": "synthetic-access-" + generation,
    }}))
    pending.chmod(0o600)
    pending.replace(slot / "auth.json")


class AuthPoolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.pool = self.root / "auth-pool"
        self.pool.mkdir(mode=0o700)
        self.slots = []
        for index in range(2):
            slot = self.pool / f"slot-{index + 1:02d}"
            slot.mkdir(mode=0o700)
            write_fake_auth(slot, str(index))
            self.slots.append(slot)

    def tearDown(self):
        self.temporary.cleanup()

    def test_rejects_duplicate_grants_and_nonprivate_files(self):
        self.assertEqual(codex_auth_pool_slots(self.pool), tuple(self.slots))
        write_fake_auth(self.slots[1], "0")
        with self.assertRaisesRegex(CodexAuthPoolError, "share a refresh token"):
            codex_auth_pool_slots(self.pool)
        write_fake_auth(self.slots[1], "1")
        (self.slots[0] / "auth.json").chmod(0o644)
        with self.assertRaisesRegex(CodexAuthPoolError, "private"):
            codex_auth_pool_slots(self.pool)

    def test_rejects_symlinked_pool_slot_auth_and_lock(self):
        link = self.root / "linked-pool"
        link.symlink_to(self.pool, target_is_directory=True)
        with self.assertRaises(CodexAuthPoolError):
            codex_auth_pool_slots(link)
        auth = self.slots[0] / "auth.json"
        auth.unlink()
        auth.symlink_to(self.slots[1] / "auth.json")
        with self.assertRaises(CodexAuthPoolError):
            codex_auth_pool_slots(self.pool)
        auth.unlink()
        write_fake_auth(self.slots[0], "0")
        (self.pool / ".slot-01.lock").symlink_to(auth)
        with self.assertRaises(OSError):
            with lease_codex_auth(self.pool, deadline=time.monotonic() + 1):
                self.fail("unsafe lock was leased")

    def test_preflight_catches_nonprivate_existing_lease_locks(self):
        lock = self.pool / ".slot-02.lock"
        lock.touch(mode=0o644)
        lock.chmod(0o644)
        with self.assertRaisesRegex(CodexAuthPoolError, "private"):
            codex_auth_pool_slots(self.pool)
        lock.chmod(0o600)
        self.assertEqual(codex_auth_pool_slots(self.pool), tuple(self.slots))

    def test_parallel_leases_are_distinct_and_rotation_persists(self):
        barrier = threading.Barrier(2)
        def execute(_):
            with lease_codex_auth(self.pool, deadline=time.monotonic() + 2) as slot:
                barrier.wait(1)
                write_fake_auth(slot, "rotated-" + slot.name)
                return slot
        with ThreadPoolExecutor(max_workers=2) as executor:
            self.assertEqual(set(executor.map(execute, range(2))), set(self.slots))
        with lease_codex_auth(self.pool, deadline=time.monotonic() + 1) as slot:
            self.assertIn("rotated-", (slot / "auth.json").read_text())

    def test_busy_pool_respects_deadline_and_cross_process_lock(self):
        with lease_codex_auth(self.pool, deadline=time.monotonic() + 1):
            with lease_codex_auth(self.pool, deadline=time.monotonic() + 1):
                before = time.monotonic()
                with self.assertRaisesRegex(CodexAuthPoolError, "deadline"):
                    with lease_codex_auth(self.pool, deadline=before + 0.05):
                        self.fail("third simultaneous lease")
                self.assertLess(time.monotonic() - before, 0.5)
                code = (
                    "from proofgraph_research.codex_auth_pool import *; "
                    "from pathlib import Path; import sys,time; "
                    "lease=lease_codex_auth(Path(sys.argv[1]), deadline=time.monotonic()+.05); "
                    "lease.__enter__()"
                )
                completed = subprocess.run(
                    (sys.executable, "-c", code, str(self.pool)),
                    capture_output=True, timeout=2,
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn(b"lease deadline expired", completed.stderr)
        with lease_codex_auth(self.pool, deadline=time.monotonic() + 1):
            pass

    def test_exception_releases_lock(self):
        with self.assertRaisesRegex(RuntimeError, "test failure"):
            with lease_codex_auth(self.pool, deadline=time.monotonic() + 1):
                raise RuntimeError("test failure")
        with lease_codex_auth(self.pool, deadline=time.monotonic() + 1) as first:
            with lease_codex_auth(self.pool, deadline=time.monotonic() + 1) as second:
                self.assertNotEqual(first, second)


class AuthPoolWorkerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = worker_fixture.CodexWorkerTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.pool = self.fixture.root / "pool"
        self.pool.mkdir(mode=0o700)
        self.slots = []
        for index in range(2):
            slot = self.pool / f"slot-{index + 1:02d}"
            slot.mkdir(mode=0o700)
            write_fake_auth(slot, str(index))
            self.slots.append(slot)
        self.isolation = CodexFilesystemIsolation(
            mode="bubblewrap", bubblewrap_executable=self.fixture.fake_codex,
            read_only_paths=(self.fixture.fake_codex,), codex_home=self.slots[0],
            auth_pool=self.pool,
        )
        self.worker = CodexCliResearchWorker(
            self.fixture.config(filesystem_isolation=self.isolation), environment={},
        )

    def test_writable_directory_mount_hides_auth_and_preserves_rotation(self):
        observed = []
        def execute(argv, *, scratch, **_):
            slot = self.worker._leased_auth_home()
            observed.append((slot, (slot / "auth.json").read_bytes()))
            triples = tuple(zip(argv, argv[1:], argv[2:]))
            self.assertIn(("--bind", str(slot), CODEX_BUBBLEWRAP_STATE_MOUNT), triples)
            self.assertNotIn(("--ro-bind", str(slot / "auth.json")), tuple(zip(argv, argv[1:])))
            self.assertIn('cli_auth_credentials_store="file"', argv)
            self.assertTrue(any('"/proofgraph-state"="deny"' in value for value in argv))
            self.assertFalse((scratch / ".codex-state").exists())
            write_fake_auth(slot, "rotation-" + str(len(observed)))
            return _ProcessCapture(1, b"", b"synthetic stopped process", 1, False, (), "")
        with mock.patch.object(self.worker, "_execute_process", side_effect=execute):
            results = [self.worker.run(self.fixture.envelope("success"), self.fixture.inputs) for _ in range(2)]
        self.assertEqual(observed[0][0], observed[1][0])
        self.assertIn(b"rotation-1", observed[1][1])
        for result in results:
            self.assertEqual(result.telemetry.status, "process_failed")
            for artifact in result.retained_artifacts:
                self.assertNotIn(b"synthetic-refresh-", artifact.payload)
                self.assertNotIn(b"synthetic-access-", artifact.payload)
        with self.assertRaises(CodexWorkerConfigurationError):
            self.worker._leased_auth_home()

    def test_leased_home_retains_private_native_usage_history_without_resuming(self):
        argv = self.worker._codex_argv(self.fixture.root / 'workspace')
        self.assertNotIn('--ephemeral', argv)
        self.assertNotIn('resume', argv)
        self.assertIn('--ignore-user-config', argv)

    def test_worker_registers_all_pool_accounts_before_any_can_trigger_wrapup(self):
        from proofgraph_research.usage_limits import UsageMonitor, codex_usage_observation
        monitor = UsageMonitor()
        CodexCliResearchWorker(self.fixture.config(filesystem_isolation=self.isolation),
                               environment={}, usage_monitor=monitor)
        accounts = [f"codex:{slot}" for slot in self.slots]
        self.assertEqual(monitor.snapshot()["expected_accounts"], accounts)
        monitor.observe(codex_usage_observation({"rateLimits": {"primary": {"usedPercent": 99}}}, accounts[0]))
        self.assertFalse(monitor.low())

    def test_shared_worker_parallel_calls_have_private_lease_context(self):
        barrier = threading.Barrier(2)
        observed = []
        def execute(argv, **_):
            slot = self.worker._leased_auth_home()
            observed.append(slot)
            barrier.wait(2)
            self.assertEqual(slot, self.worker._leased_auth_home())
            return _ProcessCapture(1, b"", b"", 1, False, (), "")
        with mock.patch.object(self.worker, "_execute_process", side_effect=execute):
            with ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(
                    lambda _: self.worker.run(self.fixture.envelope("success"), self.fixture.inputs), range(2)
                ))
        self.assertEqual(set(observed), set(self.slots))
        self.assertTrue(all(result.telemetry.status == "process_failed" for result in results))

    def test_pool_disjoint_from_scratch_and_no_inherited_state(self):
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "disjoint"):
            self.fixture.config(filesystem_isolation=self.isolation, scratch_root=self.pool)
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "inherit"):
            self.fixture.config(filesystem_isolation=self.isolation, inherited_environment_names=("CODEX_HOME",))
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "native isolation"):
            CodexFilesystemIsolation(auth_pool=self.pool)

    def test_darwin_pool_uses_persistent_home_and_explicit_model_deny(self):
        from proofgraph_research.darwin_campaign import DarwinCampaignLimits
        # Linux cannot validate the Darwin system executable, but configuration,
        # environment, and materialization semantics are platform-independent.
        with mock.patch.object(CodexFilesystemIsolation, "__post_init__", return_value=None):
            isolation = replace(self.isolation, mode="darwin-seatbelt", bubblewrap_executable=None,
                                sandbox_executable=Path("/usr/bin/sandbox-exec"))
            worker = CodexCliResearchWorker(self.fixture.config(
                filesystem_isolation=isolation,
                darwin_limits=DarwinCampaignLimits(memory_bytes=1024**3, processes=64),
            ), environment={})
        observed = []
        def execute(argv, *, scratch, **_):
            observed.append(worker._process_environment(scratch)["CODEX_HOME"])
            self.assertFalse((scratch / ".codex-state").exists())
            self.assertTrue(any(json.dumps(str(self.pool)) + '=\"deny\"' in value for value in argv))
            return _ProcessCapture(1, b"", b"", 1, False, (), "")
        with mock.patch.object(worker, "_execute_process", side_effect=execute):
            worker.run(self.fixture.envelope("success"), self.fixture.inputs)
        self.assertEqual(observed, [str(self.slots[0])])


def write_fake_claude_login(slot, generation):
    """A synthetic file-backed Claude Code sign-in, replaced atomically like the client does."""
    pending = slot / ".credentials.json.next"
    pending.write_text(json.dumps({"claudeAiOauth": {
        "refreshToken": "synthetic-claude-refresh-" + generation,
        "accessToken": "synthetic-claude-access-" + generation,
        "expiresAt": 2_000_000_000_000,
    }}))
    pending.chmod(0o600)
    pending.replace(slot / ".credentials.json")


class ClaudeAuthPoolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.pool = self.root / "claude-pool"
        self.pool.mkdir(mode=0o700)
        self.slots = []
        for index in range(2):
            slot = self.pool / f"slot-{index + 1:02d}"
            slot.mkdir(mode=0o700)
            write_fake_claude_login(slot, str(index))
            self.slots.append(slot)

    def tearDown(self):
        self.temporary.cleanup()

    def test_slots_hold_independent_file_backed_sign_ins(self):
        self.assertEqual(codex_auth_pool_slots(self.pool, client="claude-code"), tuple(self.slots))
        write_fake_claude_login(self.slots[1], "0")
        with self.assertRaisesRegex(CodexAuthPoolError, "Claude auth pool slots share a refresh token"):
            codex_auth_pool_slots(self.pool, client="claude-code")
        # A Codex grant is not a Claude sign-in, and the pools never mix files.
        (self.slots[1] / ".credentials.json").unlink()
        write_fake_auth(self.slots[1], "1")
        with self.assertRaisesRegex(CodexAuthPoolError, "unavailable"):
            codex_auth_pool_slots(self.pool, client="claude-code")
        with self.assertRaises(CodexAuthPoolError):
            codex_auth_pool_slots(self.pool)

    def test_parallel_claude_leases_are_distinct(self):
        barrier = threading.Barrier(2)
        def execute(_):
            with lease_codex_auth(self.pool, deadline=time.monotonic() + 2, client="claude-code") as slot:
                barrier.wait(1)
                return slot
        with ThreadPoolExecutor(max_workers=2) as executor:
            self.assertEqual(set(executor.map(execute, range(2))), set(self.slots))


class ClaudeAuthPoolWorkerTests(unittest.TestCase):
    def setUp(self):
        from tests import test_research_claude_worker as claude_fixture
        from proofgraph_research.model_client import CLAUDE_CLIENT
        self.fixture = claude_fixture.ClaudeWorkerTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.pool = self.fixture.root / "claude-pool"
        self.pool.mkdir(mode=0o700)
        self.slots = []
        for index in range(2):
            slot = self.pool / f"slot-{index + 1:02d}"
            slot.mkdir(mode=0o700)
            write_fake_claude_login(slot, str(index))
            self.slots.append(slot)
        self.isolation = CodexFilesystemIsolation(
            mode="bubblewrap", bubblewrap_executable=self.fixture.fake_claude,
            read_only_paths=(self.fixture.fake_claude,), codex_home=self.slots[0],
            auth_pool=self.pool, model_client=CLAUDE_CLIENT,
        )
        self.worker = CodexCliResearchWorker(
            self.fixture.config(filesystem_isolation=self.isolation), environment={},
        )

    def test_leased_sign_in_is_copied_hidden_and_refresh_written_back(self):
        observed = []
        def execute(argv, *, scratch, **_):
            slot = self.worker._leased_auth_home()
            copy = scratch / ".claude-state" / ".credentials.json"
            observed.append((slot, copy.read_bytes()))
            self.assertEqual(copy.read_bytes(), (slot / ".credentials.json").read_bytes())
            # No slot is mounted into the namespace; the sandbox settings deny it.
            self.assertNotIn(str(slot), argv[:argv.index("--")] if "--" in argv else argv)
            settings = json.loads(argv[argv.index("--settings") + 1])
            self.assertIn(str(self.pool), settings["sandbox"]["filesystem"]["denyRead"])
            # The client refreshes inside its private copy.
            write_fake_claude_login(copy.parent, "rotated-" + slot.name)
            return _ProcessCapture(1, b"", b"synthetic stopped process", 1, False, (), "")
        with mock.patch.object(self.worker, "_execute_process", side_effect=execute):
            results = [self.worker.run(self.fixture.envelope("success"), self.fixture.inputs) for _ in range(2)]
        self.assertEqual(observed[0][0], observed[1][0])
        self.assertIn(b"rotated-", observed[1][1])
        self.assertIn(b"rotated-", (observed[0][0] / ".credentials.json").read_bytes())
        self.assertEqual(results[0].telemetry.status, "process_failed")
        for result in results:
            for artifact in result.retained_artifacts:
                self.assertNotIn(b"synthetic-claude-refresh-", artifact.payload)
                self.assertNotIn(b"synthetic-claude-access-", artifact.payload)
        with self.assertRaises(CodexWorkerConfigurationError):
            self.worker._claude_credential_for_run()

    def test_parallel_claude_runs_use_their_own_slot_sign_in(self):
        barrier = threading.Barrier(2)
        observed = []
        def execute(argv, *, scratch, **_):
            slot = self.worker._leased_auth_home()
            observed.append((slot, (scratch / ".claude-state" / ".credentials.json").read_bytes()))
            barrier.wait(2)
            return _ProcessCapture(1, b"", b"", 1, False, (), "")
        with mock.patch.object(self.worker, "_execute_process", side_effect=execute):
            with ThreadPoolExecutor(max_workers=2) as executor:
                list(executor.map(
                    lambda _: self.worker.run(self.fixture.envelope("success"), self.fixture.inputs), range(2)))
        self.assertEqual({slot for slot, _ in observed}, set(self.slots))
        for slot, login in observed:
            self.assertEqual(login, (slot / ".credentials.json").read_bytes())

    def test_launcher_routes_each_pool_to_its_own_client(self):
        from proofgraph_research import adaptive_local as local
        for flag, profile in (("--claude-auth-pool", "gpt-5.6-sol-low"), ("--codex-auth-pool", "claude-opus-5-low")):
            args = local._parser().parse_args(("--run-root", "/unused", "--model-profile", profile,
                                               flag, str(self.pool)))
            with self.subTest(flag=flag), self.assertRaisesRegex(local.AdaptiveLocalLaunchError, "profiles only"):
                local.default_live_component_builder(args)


if __name__ == "__main__":
    unittest.main()
