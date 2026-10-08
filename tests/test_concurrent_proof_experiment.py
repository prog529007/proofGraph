from __future__ import annotations

import copy
import fcntl
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

from proofgraph_research.experiment_runner import report, schedule
from proofgraph_research.experiment_spec import ExperimentError, freeze
from tests import test_research_experiment as fixtures

PRODUCER, SOURCE = fixtures.PRODUCER, fixtures.SOURCE


TOOL = Path(__file__).resolve().parents[1] / "tools/run_concurrent_proof_experiment.py"
_SPEC = importlib.util.spec_from_file_location("concurrent_pilot", TOOL)
pilot = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pilot)


class ConcurrentPilotTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ExperimentTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.spec = self.fixture.spec
        second = copy.deepcopy(self.spec["arms"][0])
        second["id"] = "second"
        self.spec["arms"].append(second)
        self.spec["budget"]["wall_time_ms"] = 10_000
        self.spec["budget"]["worker_time_ms"] = 10_000

    def launch(self):
        env = dict(os.environ, PYTHONPATH=str(SOURCE), PYTHONDONTWRITEBYTECODE="1")
        return subprocess.Popen([sys.executable, "-B", str(TOOL), str(self.root)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env)

    def finish(self, process):
        try:
            return process.communicate(timeout=20)
        except BaseException:
            process.kill()
            process.communicate()
            raise

    def test_both_trials_start_before_either_finishes(self):
        # Producers rendezvous using test-only markers: a serial implementation
        # cannot satisfy this and finishes with early producer failures instead.
        rendezvous = self.fixture.base / "rendezvous"
        rendezvous.mkdir()
        source = PRODUCER.replace('if mode == "timeout":', f'''
marker = Path({str(rendezvous)!r}) / output.parents[1].name
marker.write_text("started")
until = time.monotonic() + 3
while len(list(marker.parent.iterdir())) != 2:
    if time.monotonic() > until:
        sys.exit(7)
    time.sleep(0.02)
if mode == "timeout":''')
        self.fixture.producer.write_text(source)
        freeze(self.spec, self.root)
        process = self.launch()
        stdout, stderr = self.finish(process)
        self.assertEqual(process.returncode, 0, stdout + stderr)
        result = report(self.root)
        self.assertTrue(all(row["success"] for row in result["trials"]))
        before = [path.stat().st_mtime_ns for path in self.root.glob("trials/*/result.json")]
        retry = self.launch()
        self.finish(retry)
        self.assertEqual(retry.returncode, 2)
        self.assertEqual(before, [path.stat().st_mtime_ns for path in self.root.glob("trials/*/result.json")])

    def test_root_lock_blocks_other_runner_before_launch(self):
        freeze(self.spec, self.root)
        with (self.root / "run.lock").open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                pilot.run_concurrent(self.root)
        self.assertFalse((self.root / "trials").exists())

    def test_existing_interrupted_trial_refuses_entire_pair(self):
        freeze(self.spec, self.root)
        (self.root / "trials" / schedule(self.spec)[0]["id"]).mkdir(parents=True)
        with patch.object(pilot.subprocess, "Popen") as launch:
            with self.assertRaisesRegex(ExperimentError, "fresh trials"):
                pilot.run_concurrent(self.root)
            launch.assert_not_called()

    def test_identity_failure_launches_neither_arm(self):
        freeze(self.spec, self.root)
        self.fixture.producer.write_text(PRODUCER + "\n# changed\n")
        with patch.object(pilot.subprocess, "Popen") as launch:
            with self.assertRaisesRegex(ExperimentError, "implementation changed"):
                pilot.run_concurrent(self.root)
            launch.assert_not_called()

    def test_exactly_two_trials_required(self):
        self.spec["repetitions"] = 2
        freeze(self.spec, self.root)
        with self.assertRaisesRegex(ExperimentError, "exactly two"):
            pilot.run_concurrent(self.root)

    def test_invalid_allocation_launches_neither_arm(self):
        freeze(self.spec, self.root)
        with patch.object(pilot, "allocation", side_effect=ExperimentError("bad allocation")):
            with patch.object(pilot.subprocess, "Popen") as launch:
                with self.assertRaisesRegex(ExperimentError, "bad allocation"):
                    pilot.run_concurrent(self.root)
                launch.assert_not_called()

    def test_forced_cleanup_is_bounded_and_explicitly_unverified(self):
        child = Mock(pid=123)
        child.poll.return_value = None
        with patch.object(pilot, "emit") as emit:
            self.assertEqual(pilot.stop_children({"trial": child}, cleanup_seconds=0), [123])
        child.terminate.assert_called_once_with()
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with(timeout=5)
        self.assertFalse(emit.call_args.args[0]["native_scope_cleanup_verified"])

    def test_internal_trial_mode_requires_parent_descriptor(self):
        freeze(self.spec, self.root)
        with self.assertRaisesRegex(ExperimentError, "parent's lock descriptor"):
            pilot.run_child(self.root, schedule(self.spec)[0]["id"], None)

    def test_infrastructure_failure_interrupts_sibling_and_does_not_retry(self):
        self.spec["arms"][0]["command"]["argv"][-2] = "tamper"
        self.spec["arms"][1]["command"]["argv"][-2] = "child"
        freeze(self.spec, self.root)
        process = self.launch()
        stdout, stderr = self.finish(process)
        self.assertEqual(process.returncode, 2, stdout + stderr)
        rows = report(self.root)["trials"]
        self.assertIn("invalid", {row["status"] for row in rows})
        self.assertIn("interrupted", {row["status"] for row in rows})
        time.sleep(1.1)
        self.assertFalse(list(self.root.rglob("escaped")))
        retry = self.launch()
        self.finish(retry)
        self.assertEqual(retry.returncode, 2)

    def test_operator_interrupt_stops_both_trial_supervisors(self):
        for arm in self.spec["arms"]:
            arm["command"]["argv"][-2] = "child"
        freeze(self.spec, self.root)
        process = self.launch()
        deadline = time.monotonic() + 5
        while len(list(self.root.glob("trials/*/instance-000/request.json"))) < 2:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)
        process.terminate()
        stdout, stderr = self.finish(process)
        self.assertEqual(process.returncode, 130, stdout + stderr)
        self.assertEqual({row["status"] for row in report(self.root)["trials"]}, {"interrupted"})
        time.sleep(1.1)
        self.assertFalse(list(self.root.rglob("escaped")))

    def test_interrupt_during_supervisor_spawn_does_not_lose_child(self):
        freeze(self.spec, self.root)
        real_popen = subprocess.Popen
        children = []

        def spawn(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            children.append(child)
            os.kill(os.getpid(), signal.SIGTERM)
            return child

        def interrupted(signum, frame):
            raise KeyboardInterrupt

        previous = signal.signal(signal.SIGTERM, interrupted)
        try:
            with patch.object(pilot.subprocess, "Popen", side_effect=spawn), patch.object(pilot, "emit"):
                self.assertEqual(pilot.run_concurrent(self.root), 130)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
            self.assertIs(signal.getsignal(signal.SIGTERM), interrupted)
        finally:
            signal.signal(signal.SIGTERM, previous)
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=5)

    def test_mathematical_non_success_is_normal(self):
        for arm in self.spec["arms"]:
            arm["command"]["argv"][-2] = "false"
        freeze(self.spec, self.root)
        process = self.launch()
        stdout, stderr = self.finish(process)
        self.assertEqual(process.returncode, 0, stdout + stderr)
        self.assertTrue(all(not row["success"] for row in report(self.root)["trials"]))


if __name__ == "__main__":
    unittest.main()
