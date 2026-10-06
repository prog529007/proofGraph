"""Model-free canary tests: synthetic credentials, mocked workers, no network."""
from __future__ import annotations

import importlib.util
import inspect
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest


SCRIPT = Path(__file__).resolve().parents[1] / "benchmarks/wegner_delta4_2026_10_04/model_canary.py"
SPEC = importlib.util.spec_from_file_location("test_wegner_model_canary_helper", SCRIPT)
CANARY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CANARY)


class WegnerModelCanaryTests(unittest.TestCase):
    def test_report_profile_agrees_with_host_start_gate(self):
        host = CANARY.host_helper()
        self.assertIn(CANARY.PROFILE, inspect.getsource(host.start_benchmark))

    def test_supplied_task_is_known_answer_with_exact_manifest_not_open_problem(self):
        program, expected = CANARY.target_program("single_stream-00", [0, 16], Path("/qualified/lean"))
        compile(program, "known-answer-probe", "exec")
        self.assertEqual(expected["known_answer"], 4)
        self.assertEqual(expected["python_sum"], 55)
        self.assertIn(b"control/request.json", program)
        self.assertIn(b"execution_metadata_digest", program)
        self.assertIn(b"sha256", program)
        self.assertIn(b"work/canary-manifest.json", program)
        self.assertNotIn(b"auth.json", program)
        self.assertNotIn(b"chi(", program)
        self.assertNotIn(b"eleven", program)
        self.assertEqual(CANARY.WALL_TIME_MS, 300_000)

    def test_public_probe_is_exactly_allowlisted(self):
        _, expected = CANARY.target_program("single_stream-00", [0, 16], Path("/qualified/lean"))
        self.assertEqual(CANARY.safe_probe(expected, expected), expected)
        for changed in ({**expected, "auth": "SECRET"}, {**expected, "lean": 1},
                        {**expected, "known_answer": True}, {**expected, "cpus": [False, 16]},
                        {**expected, "label": "SECRET"}):
            with self.subTest(changed=changed):
                self.assertIsNone(CANARY.safe_probe(changed, expected))

    def pools(self, directory, *, duplicate=False):
        roots = [directory / "control", directory / "adaptive"]
        for group, (root, count) in enumerate(zip(roots, (1, 4))):
            root.mkdir(mode=0o700)
            for index in range(count):
                slot = root / f"slot-{index:02d}"
                slot.mkdir(mode=0o700)
                grant = "duplicate" if duplicate else f"synthetic-{group}-{index}"
                auth = slot / "auth.json"
                auth.write_text(json.dumps({"auth_mode": "chatgpt", "tokens": {
                    "access_token": "SYNTHETIC TEST TOKEN", "refresh_token": grant}}))
                auth.chmod(0o600)
        return tuple(roots)

    def test_idle_grants_are_distinct_and_validation_never_rewrites_them(self):
        with tempfile.TemporaryDirectory() as temporary:
            pools = self.pools(Path(temporary))
            before = {path: path.read_bytes() for pool in pools for path in pool.glob("*/auth.json")}
            groups = CANARY.idle_slots(pools)
            self.assertEqual(tuple(map(len, groups)), (1, 4))
            self.assertEqual(before, {path: path.read_bytes() for path in before})

    def test_duplicated_grants_are_rejected_without_models(self):
        with tempfile.TemporaryDirectory() as temporary:
            pools = self.pools(Path(temporary), duplicate=True)
            with self.assertRaises(ValueError):
                CANARY.idle_slots(pools)

    def test_five_concurrent_mocked_workers_export_no_streams_diagnostics_or_slots(self):
        with tempfile.TemporaryDirectory() as temporary:
            public = Path(temporary)
            barrier = threading.Barrier(5)
            tasks = []
            class MockWorker:
                def __init__(self, index, expected):
                    self.slot = Path("/private/SECRET-slot-" + str(index))
                    self.expected = expected
                    self.lease_started_ns = self.lease_finished_ns = None
                def run(self, envelope, inputs):
                    self.lease_started_ns = time.monotonic_ns()
                    barrier.wait(timeout=2)
                    time.sleep(0.01)
                    self.lease_finished_ns = time.monotonic_ns()
                    events = canonical_json_bytes({"item": {
                        "type": "command_execution", "command": "python3 inputs/target.bin # SECRET",
                        "exit_code": 0, "aggregated_output": "SECRET"}}) + b"\n"
                    events += canonical_json_bytes({"item": {
                        "type": "web_search", "query": "SECRET", "result": "SECRET"}}) + b"\n"
                    return SimpleNamespace(succeeded=True,
                        outputs=(("application/json", canonical_json_bytes(self.expected)),),
                        retained_artifacts=(SimpleNamespace(path="raw/events.jsonl", payload=events),),
                        telemetry=SimpleNamespace(status="succeeded", diagnostic="SECRET",
                                                  tool_calls=2, network_requests=1))
            for index in range(5):
                arm = "single_stream" if index == 0 else "adaptive4"
                label = f"{arm}-{index:02d}"
                target, expected = CANARY.target_program(label, [0, 16], Path("/qualified/lean"))
                worker = MockWorker(index, expected)
                envelope = SimpleNamespace(target_digest=sha256_digest(target))
                tasks.append((arm, label, worker, envelope, target, expected))
            rows = CANARY.collect_results(tasks, public, barrier)
            self.assertEqual(len(rows), 5)
            self.assertTrue(all(row["passed"] for row in rows))
            self.assertLess(max(row["lease_started_ns"] for row in rows),
                            min(row["lease_finished_ns"] for row in rows))
            self.assertEqual(len(list(public.iterdir())), 10)
            for path in public.iterdir():
                self.assertNotIn(b"SECRET", path.read_bytes())
                self.assertNotIn("raw", path.name)

    def test_canary_refuses_started_experiment_before_system_or_model_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "experiment/trials").mkdir(parents=True)
            frozen = {"digest": "sha256:" + "0" * 64}
            command = unittest.mock.Mock(side_effect=AssertionError("must not run"))
            host = SimpleNamespace(launch_record=lambda _: (directory, {"frozen": frozen}), command=command)
            with patch.object(CANARY, "host_helper", return_value=host), \
                    patch.object(CANARY, "load", return_value=frozen), \
                    patch.object(os, "geteuid", return_value=0):
                with self.assertRaises(ValueError):
                    CANARY.run(directory)
            command.assert_not_called()

    def test_report_is_digest_and_path_bound_and_requires_all_five_successful_overlapping_leases(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "host-manifest.json").write_text('{}\n')
            frozen = {"digest": "sha256:" + "f" * 64,
                      "spec": {"arms": [{"id": "single_stream"}, {"id": "adaptive4"}]}}
            groups = ([Path("/private/control/slot-00")],
                      [Path(f"/private/adaptive/slot-{index:02d}") for index in range(4)])
            tasks = [(arm, f"{arm}-{index}", SimpleNamespace(slot=slot))
                     for arm, group in zip(("single_stream", "adaptive4"), groups)
                     for index, slot in enumerate(group)]
            rows = [{"passed": True, "lease_started_ns": 1,
                     "lease_finished_ns": 3_000_001} for _ in range(5)]
            receipt = CANARY.make_report(directory, frozen, tasks, groups, rows)
            self.assertEqual(receipt["status"], "passed")
            self.assertEqual(receipt["profile"], CANARY.PROFILE)
            self.assertEqual(receipt["launch_directory"], str(directory))
            self.assertEqual(receipt["experiment_digest"], frozen["digest"])
            self.assertTrue(receipt["all_five_slots_used"])
            self.assertEqual(receipt["five_lease_overlap_ms"], 3)
            for altered in (rows[:4], [dict(row, passed=False) for row in rows],
                            [dict(row, lease_finished_ns=1) for row in rows],
                            [dict(row, lease_finished_ns=None) for row in rows]):
                self.assertEqual(CANARY.make_report(directory, frozen, tasks, groups, altered)["status"], "failed")
            tasks[-1][2].slot = tasks[-2][2].slot
            self.assertEqual(CANARY.make_report(directory, frozen, tasks, groups, rows)["status"], "failed")

    def test_canary_refuses_frozen_record_mismatch_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            command = unittest.mock.Mock(side_effect=AssertionError("must not run"))
            host = SimpleNamespace(launch_record=lambda _: (directory, {"frozen": {"digest": "OLD"}}),
                                   command=command)
            with patch.object(CANARY, "host_helper", return_value=host), \
                    patch.object(CANARY, "load", return_value={"digest": "NEW"}), \
                    patch.object(os, "geteuid", return_value=0):
                with self.assertRaises(ValueError):
                    CANARY.run(directory)
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
