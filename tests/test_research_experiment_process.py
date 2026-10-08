import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from proofgraph_research.experiment_process import cleanup_native_scopes, kill_group, supervise
from proofgraph_research.experiment_spec import ExperimentError


class EnclosingDeadlineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name)

    def job(self):
        return {"argv": [sys.executable, "-c", "import time; time.sleep(10)"],
                "cwd": self.output, "env": dict(os.environ), "output": self.output}

    def test_expired_preparation_budget_does_not_start_a_process(self):
        with patch("proofgraph_research.experiment_process.subprocess.Popen") as launch:
            result = supervise([self.job()], 10_000, 100_000,
                               deadline_monotonic_ns=time.monotonic_ns() - 1)
        launch.assert_not_called()
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["processes"], [])
        self.assertEqual(result["events"], [])

    def test_absolute_deadline_shortens_relative_budget(self):
        result = supervise([self.job()], 10_000, 100_000,
                           deadline_monotonic_ns=time.monotonic_ns() + 30_000_000)
        self.assertEqual(result["status"], "timeout")
        self.assertLess(result["elapsed_ms"], 1000)

    def test_absolute_deadline_cannot_extend_relative_budget(self):
        result = supervise([self.job()], 30, 100_000,
                           deadline_monotonic_ns=time.monotonic_ns() + 10_000_000_000)
        self.assertEqual(result["status"], "timeout")
        self.assertLess(result["elapsed_ms"], 1000)

    def test_invalid_enclosing_deadline_is_rejected(self):
        for deadline in (-1, True, "100", 1.5):
            with self.subTest(deadline=deadline), self.assertRaisesRegex(ExperimentError, "deadline"):
                supervise([self.job()], 1000, 100_000, deadline_monotonic_ns=deadline)

    def test_interrupt_during_spawn_registers_and_cleans_child(self):
        # Inject the signal after the OS child exists but before Popen returns.
        # Cover both initial launch and the otherwise separate restart path.
        real_popen = subprocess.Popen
        for number in (signal.SIGTERM, signal.SIGINT):
            for interrupt_at in (1, 2):
                with self.subTest(signal=number, spawn=interrupt_at):
                    output = self.output / f"{number}-{interrupt_at}"
                    output.mkdir()
                    children, cleaned = [], []

                    def interrupted(signum, frame):
                        raise KeyboardInterrupt

                    def spawn(*args, **kwargs):
                        child = real_popen(*args, **kwargs)
                        children.append(child)
                        if len(children) == interrupt_at:
                            os.kill(os.getpid(), number)
                        return child

                    previous = signal.signal(number, interrupted)
                    job = {**self.job(), "output": output, "cwd": output,
                           "resume_argv": self.job()["argv"], "cleanup": cleaned.append}
                    try:
                        with patch("proofgraph_research.experiment_process.subprocess.Popen", side_effect=spawn):
                            with self.assertRaises(KeyboardInterrupt):
                                supervise([job], 3000, 100_000,
                                          faults=[dict(instance=0, after_ms=20, restart=True)]
                                          if interrupt_at == 2 else ())
                        self.assertEqual(len(children), interrupt_at)
                        self.assertEqual(cleaned, [child.pid for child in children])
                        self.assertTrue(all(child.poll() is not None for child in children))
                        self.assertIs(signal.getsignal(number), interrupted)
                    finally:
                        signal.signal(number, previous)
                        for child in children:
                            if child.poll() is None:
                                kill_group(child)


class NativeScopeCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pid = 12345
        self.unit = f"proofgraph-codex-{self.pid}-" + "a" * 24 + ".scope"
        self.group = self.root / "system.slice" / self.unit
        self.group.mkdir(parents=True)
        (self.group / "cgroup.events").write_text("populated 1\nfrozen 0\n")
        self.commands = []

    def manager(self, argv, **kwargs):
        self.commands.append(argv)
        output = ""
        if argv[1] == "list-units":
            output = self.unit + " loaded active running fixture\n"
        elif argv[1] == "show":
            output = "/system.slice/" + self.unit + "\n"
        elif argv[1] == "kill":
            (self.group / "cgroup.events").write_text("populated 0\nfrozen 0\n")
        return subprocess.CompletedProcess(argv, 0, output, "")

    def test_only_exact_pid_bound_units_are_killed_and_verified(self):
        with patch("proofgraph_research.experiment_process.subprocess.run", side_effect=self.manager):
            units = cleanup_native_scopes(self.pid, systemctl="/fixture/systemctl", cgroup_root=self.root)
        self.assertEqual(units, [self.unit])
        self.assertEqual(self.commands[0][-1], f"proofgraph-codex-{self.pid}-*.scope")
        self.assertEqual(self.commands[-1][1:], ["kill", "--kill-whom=all", "--signal=SIGKILL", self.unit])

    def test_unrelated_unit_is_never_killed(self):
        unrelated = "proofgraph-codex-99999-" + "b" * 24 + ".scope"
        with patch("proofgraph_research.experiment_process.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, unrelated + " loaded active running\n", "")) as manager:
            with self.assertRaisesRegex(ExperimentError, "unrelated"):
                cleanup_native_scopes(self.pid, systemctl="/fixture/systemctl", cgroup_root=self.root)
        self.assertEqual(manager.call_count, 1)

    def test_surviving_scope_fails_closed(self):
        def manager(argv, **kwargs):
            if argv[1] == "kill":
                return subprocess.CompletedProcess(argv, 1, "", "denied")
            return self.manager(argv, **kwargs)
        with patch("proofgraph_research.experiment_process.subprocess.run", side_effect=manager):
            with self.assertRaisesRegex(ExperimentError, "remains populated"):
                cleanup_native_scopes(self.pid, systemctl="/fixture/systemctl",
                                      cgroup_root=self.root, timeout_seconds=0)

    def test_missing_scope_after_enumeration_is_already_clean(self):
        def manager(argv, **kwargs):
            if argv[1] == "kill":
                (self.group / "cgroup.events").unlink()
                self.group.rmdir()
                return subprocess.CompletedProcess(argv, 1, "", "unit disappeared")
            return self.manager(argv, **kwargs)
        with patch("proofgraph_research.experiment_process.subprocess.run", side_effect=manager):
            self.assertEqual(cleanup_native_scopes(self.pid, systemctl="/fixture/systemctl",
                                                   cgroup_root=self.root), [self.unit])

    def test_cleanup_failure_still_stops_other_jobs_and_aborts_supervision(self):
        calls = []
        def cleanup(pid):
            calls.append(pid)
            raise ExperimentError("fixture cleanup could not be verified")
        jobs = []
        for index in range(2):
            output = self.root / str(index)
            output.mkdir()
            jobs.append({"argv": [sys.executable, "-c", "import time; time.sleep(10)"],
                         "cwd": output, "env": dict(os.environ), "output": output, "cleanup": cleanup})
        with self.assertRaisesRegex(ExperimentError, "cleanup could not be verified"):
            supervise(jobs, 100, 100000)
        self.assertEqual(len(calls), 2)
        for pid in calls:
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    @unittest.skipUnless(sys.platform == "linux" and Path("/run/systemd/system").is_dir()
                         and os.geteuid() == 0, "live Linux systemd scope qualification")
    def test_real_detached_native_scope_is_stopped_on_exit_and_timeout(self):
        # No model invocation: exercise the same new-session/systemd boundary
        # as the native worker, with an independent five-second safety limit.
        for mode in ("exit", "timeout"):
            with self.subTest(mode=mode):
                output = self.root / mode
                output.mkdir()
                child = ('from pathlib import Path; import time; '
                         'Path("ready").write_text("ready"); time.sleep(10)')
                launcher = (
                    'import os, subprocess, sys, time\nfrom pathlib import Path\n'
                    'Path("launcher-pid").write_text(str(os.getpid()))\n'
                    'unit = "proofgraph-codex-" + str(os.getpid()) + "-" + "c" * 24 + ".scope"\n'
                    'subprocess.Popen(["/usr/bin/systemd-run", "--scope", "--quiet", "--unit=" + unit, '
                    '"--property=RuntimeMaxSec=5s", "--property=KillSignal=SIGKILL", '
                    'sys.executable, "-c", ' + repr(child) + '], start_new_session=True, '
                    'stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n'
                    'deadline = time.monotonic() + 2\n'
                    'while not Path("ready").exists() and time.monotonic() < deadline: time.sleep(0.01)\n'
                    'assert Path("ready").exists()\n'
                    + ('time.sleep(10)\n' if mode == "timeout" else '')
                )
                try:
                    result = supervise([{"argv": [sys.executable, "-c", launcher], "cwd": output,
                                         "env": dict(os.environ), "output": output,
                                         "cleanup": cleanup_native_scopes}], 3000, 100000)
                    self.assertEqual(result["status"], "completed" if mode == "exit" else "timeout")
                    self.assertTrue((output / "ready").is_file())
                    self.assertEqual(len(result["managed_scope_cleanup"]), 1)
                    self.assertEqual(len(result["managed_scope_cleanup"][0]["units"]), 1)
                finally:
                    if (output / "launcher-pid").exists():
                        cleanup_native_scopes(int((output / "launcher-pid").read_text()))
