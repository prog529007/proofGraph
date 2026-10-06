"""Actual offline experiment/checker/summary path; fixture arms are not models."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_runner import replay, report
from proofgraph_research.experiment_spec import ExperimentError, freeze


REPOSITORY = Path(__file__).resolve().parents[1]
SOURCE = REPOSITORY / "src"
PACKAGE = REPOSITORY / "benchmarks/wegner_delta4_2026_10_04"
PYTHON = str(Path(sys.executable).resolve())
RUNNER = REPOSITORY / "tools/run_concurrent_proof_experiment.py"


def _module(name):
    loader = importlib.util.spec_from_file_location(f"wegner_offline_{name}", PACKAGE / f"{name}.py")
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


BUILD = _module("build")
SUMMARY = _module("summarize_run")


PRODUCER = '''
import json, sys
from pathlib import Path
from proofgraph_research.experiment_metrics import USAGE_FIELDS

request = json.loads(Path(sys.argv[2]).read_bytes())
inputs, output = Path(request["inputs"]), Path(request["artifacts"])
for source in sorted(inputs.glob("calibration-*.json")):
    (output / source.name).write_bytes(source.read_bytes())
# Two publication aliases for the same elementary fact must not count twice.
(output / "checkpoint-alias").write_bytes((inputs / "calibration-greedy.json").read_bytes())
# A malicious duplicate-key candidate may not gain authority.
(output / "duplicate-keys.json").write_bytes(
    (inputs / "calibration-greedy.json").read_bytes().replace(b"{", b'{"profile":"fake",', 1))
# Prose and worker-written receipts are not independent theorem judgments.
(output / "universal-claim.json").write_text(json.dumps({"universal11": {"status": "proved"}}))
(output / "wegner-evidence.json").write_text(json.dumps({"universal_11_proved": True, "novelty_assessed": True}))
native = output / "campaign"
native.mkdir()
(native / "status.json").write_text(json.dumps({
    "profile": "proofgraph.research.adaptive-local-status/1",
    "usage": {"wrap_up_started": sys.argv[1] == "single_stream"},
    "diagnostic": "usage_limit_synthesis_complete" if sys.argv[1] == "single_stream" else "deadline_synthesis_complete"}))
usage = {field: None for field in USAGE_FIELDS}
usage.update(input_tokens=100, output_tokens=20)
Path(request["usage"]).write_text(json.dumps({"schema_version": 1, "measurements": usage}))
'''


class WegnerOfflineEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wegner-offline-e2e-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        inputs = self.base / "inputs"
        inputs.mkdir()
        for name, payload in BUILD.public_files().items():
            (inputs / name).write_bytes(payload)
        producer = self.base / "fixture-producer.py"
        producer.write_text(PRODUCER)

        def command(arguments, bindings):
            return {"argv": [PYTHON, "-B", *arguments], "bindings": [str(path) for path in bindings],
                    "env": {"PYTHONPATH": str(SOURCE), "PYTHONDONTWRITEBYTECODE": "1"}, "inherit_env": []}

        spec = {
            "schema_version": 1, "name": "wegner-offline-fixture", "comparison": "controlled",
            "repetitions": 1, "order_seed": 20261004,
            "budget": {"wall_time_ms": 5000, "worker_time_ms": 5000,
                       "checker_time_ms": 5000, "output_bytes": 4 * 1024**2},
            "knowledge": {"network": "disabled", "runtime_fingerprint": sha256_digest(b"offline-fixture"),
                          "description": "Fixture-producing command arms, not research or model inference."},
            "tasks": [{"id": "wegner_delta4", "inputs": str(inputs), "problem": "problem.txt",
                       "obligations": BUILD.obligation_ids(), "lean_project": None, "lean_statement": None,
                       "checker": command(["-m", "proofgraph_research.wegner_experiment_checker", "{request}"],
                           [SOURCE / "proofgraph_research/wegner_experiment_checker.py",
                            SOURCE / "proofgraph_research/wegner_problem.py"])}],
            "arms": [{"id": name, "adapter": "command", "workers": 1, "node_limit": 1,
                      "model": "offline-fixture-not-an-llm", "options": [],
                      "command": command([str(producer), name, "{request}"], [producer])}
                     for name in ("single_stream", "adaptive4")],
        }
        self.root = self.base / "experiment"
        freeze(spec, self.root)

    def run_pair(self):
        process = subprocess.run([PYTHON, "-B", str(RUNNER), str(self.root)],
                                 capture_output=True, text=True, timeout=20,
                                 env={**os.environ, "PYTHONPATH": str(SOURCE),
                                      "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        return report(self.root)

    def test_real_parallel_runner_checks_packets_and_summary_without_theorem_promotion(self):
        generic = self.run_pair()
        self.assertTrue(generic["complete"])
        self.assertEqual(len(generic["trials"]), 2)
        for trial in generic["trials"]:
            self.assertEqual(trial["status"], "completed")
            self.assertEqual(trial["producer"]["status"], "completed")
            self.assertFalse(trial["success"])
            self.assertEqual(trial["proved_count"], 0)
            check = self.root / "trials" / trial["id"] / "check/output"
            verdict = json.loads((check / "verdict.json").read_bytes())
            self.assertTrue(all(value["status"] == "unproved" for value in verdict["obligations"].values()))
            evidence = json.loads((check / "wegner-evidence.json").read_bytes())
            self.assertEqual(sum(row["status"] == "checked" for row in evidence["evidence"]), 4)
            self.assertEqual(sum(row["status"] == "rejected" for row in evidence["evidence"]), 4)
            self.assertFalse(evidence["universal_11_proved"])

        summary = SUMMARY.summarize(self.root)
        self.assertTrue(summary["all_planned_trials_have_results"])
        self.assertEqual(summary["published_starting_upper_bound"], 12)
        self.assertTrue(summary["manual_review"]["required"])
        for trial in summary["trials"]:
            coverage = trial["finite_evidence"]["coverage"]
            self.assertEqual(coverage["unique_checked_certificates"], 3)
            self.assertEqual(coverage["unique_rejected_candidates"], 4)
            self.assertFalse(trial["universal_bound_automatically_improved"])
            self.assertFalse(trial["finite_evidence"]["novelty_assessed"])
            self.assertEqual(trial["quota"]["reported_quota_truncation"], trial["arm"] == "single_stream")
            self.assertEqual(trial["allocated_research_ms"], 5000)
        self.assertTrue(all(value["cost_usd"]["total"] is None for value in summary["usage_by_arm"].values()))
        self.assertIn("No automatic universal-bound, novelty or winner verdict", SUMMARY.render(summary))

    def test_actual_checker_replay_and_json_cli_preserve_exact_report(self):
        generic = self.run_pair()
        for trial in generic["trials"]:
            self.assertTrue(replay(self.root, trial["id"])["agrees"])
        expected = SUMMARY.summarize(self.root)
        process = subprocess.run([PYTHON, "-B", str(PACKAGE / "summarize_run.py"), str(self.root), "--json"],
                                 capture_output=True, timeout=10,
                                 env={**os.environ, "PYTHONPATH": str(SOURCE), "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout), expected)
        self.assertEqual(process.stdout, canonical_json_bytes(expected) + b"\n")

    def test_public_helper_executes_standalone_with_isolated_python_and_no_framework_imports(self):
        inputs = self.base / "inputs"
        helper = inputs / "wegner_certificate_tools.py"
        for candidate in sorted(inputs.glob("calibration-*.json")):
            with self.subTest(candidate=candidate.name):
                process = subprocess.run([PYTHON, "-I", "-B", str(helper), str(candidate)],
                                         capture_output=True, timeout=5,
                                         env={"PATH": "/usr/bin:/bin", "PYTHONPATH": "/does-not-exist"})
                rejected = "rejected" in candidate.name
                self.assertEqual(process.returncode, int(rejected), process.stderr)
                self.assertEqual(process.stderr, b"")
                receipt = json.loads(process.stdout)
                self.assertEqual(receipt["status"], "rejected" if rejected else "checked")
                if not rejected:
                    self.assertFalse(receipt["universal_11_proved"])
                    self.assertFalse(receipt["novelty_assessed"])

    def test_retained_certificate_mutation_blocks_summary_after_real_trial(self):
        self.run_pair()
        candidate = next((self.root / "trials").glob("*/artifacts/000/calibration-greedy.json"))
        candidate.write_text("{}")
        with self.assertRaisesRegex(ExperimentError, "evidence changed"):
            SUMMARY.summarize(self.root)


if __name__ == "__main__":
    unittest.main()
