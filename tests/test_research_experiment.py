from __future__ import annotations

import copy
import base64
import io
import fcntl
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_research.experiment_adapters import allocation, environment, producer_argv
from proofgraph_research.experiment_metrics import retained_usage
from proofgraph_research.experiment_process import supervise
from proofgraph_research.experiment_runner import replay, report, run, schedule
from proofgraph_research.experiment_spec import (
    ExperimentError, freeze, inventory, load, read_json, regular_bytes, relative, validate, write_new,
)


SOURCE = Path(__file__).resolve().parents[1] / "src"
PYTHON = str(Path(sys.executable).resolve())
PRODUCER = '''
import json, os, subprocess, sys, time
from pathlib import Path
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.search import search_graceful_spider
from proofgraph_research.experiment_metrics import USAGE_FIELDS
mode = sys.argv[1]
if mode == "native":
    from proofgraph_research.adaptive_local import _parser, AdaptiveLocalLaunchConfig
    args = _parser().parse_args(sys.argv[2:])
    AdaptiveLocalLaunchConfig(run_root=args.run_root, problem_path=args.problem,
        worker_count=args.workers, max_nodes=args.max_nodes, max_depth=args.max_depth,
        max_concurrent_nodes=args.max_concurrent, handoff_reserve_nodes=args.handoff_reserve_nodes,
        research_network=args.research_network, node_search_events=0 if args.research_network == "disabled" else args.node_search_events,
        node_wall_time_ms=args.node_wall_time_ms, node_output_bytes=args.node_output_bytes,
        run_wall_time_ms=args.run_wall_time_ms, ui_port=args.ui_port)
    output = args.run_root
    output.mkdir()
    inputs = args.problem.parent
    request = {"usage": str(output.parent / "usage.json")}
else:
    request = json.loads(Path(sys.argv[2]).read_text())
    inputs, output = Path(request["inputs"]), Path(request["artifacts"])
if mode == "timeout":
    time.sleep(5)
if mode == "child":
    subprocess.Popen([sys.executable, "-c", "import time; from pathlib import Path; time.sleep(1); Path(" + repr(str(output / "escaped")) + ").write_text('bad')"])
    time.sleep(5)
if mode == "output":
    print("x" * 10000)
if mode == "tamper":
    (inputs / "problem.txt").chmod(0o600)
    (inputs / "problem.txt").write_text("a different theorem")
scopes = json.loads((inputs / "spider-obligations.json").read_text())
for key, scope in list(scopes.items())[:1 if mode == "partial" else len(scopes)]:
    instance = SixArmSpiderInstance.from_dict(scope)
    if mode == "wrongscope":
        instance = SixArmSpiderInstance((2, 2, 2, 2, 2, 3))
    candidate = search_graceful_spider(instance, node_limit=10000).certificate
    if mode == "false":
        (output / (key + ".json")).write_text('{"success":true,"proved":true}')
    else:
        (output / (key + ".json")).write_bytes(candidate.to_bytes())
if mode != "missingusage":
    values = {key: None for key in USAGE_FIELDS}
    values.update(input_tokens=100, cached_input_tokens=40, output_tokens=20, cost_usd=0.1)
    if mode == "badusage":
        values["output_tokens"] = -1
    Path(request["usage"]).write_text(json.dumps({"schema_version": 1, "measurements": values}))
if mode == "exitfailure":
    sys.exit(1)
if mode == "deadlineproof":
    time.sleep(5)
'''


class ExperimentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        self.inputs = self.base / "inputs"
        self.inputs.mkdir()
        (self.inputs / "problem.txt").write_text("Find the exact frozen positive certificate.")
        write_new(self.inputs / "spider-obligations.json", {"root": SixArmSpiderInstance((2,) * 6).to_dict()})
        self.producer = self.base / "producer.py"
        self.producer.write_text(PRODUCER)
        checker = self.command(["-m", "proofgraph_research.experiment_spider_checker", "{request}"])
        checker["bindings"] = [str(SOURCE / "proofgraph_research" / "experiment_spider_checker.py")]
        self.spec = {
            "schema_version": 1, "name": "test", "comparison": "controlled", "repetitions": 1,
            "order_seed": 5, "budget": {"wall_time_ms": 4000, "worker_time_ms": 4000,
                                        "checker_time_ms": 4000, "output_bytes": 1048576},
            "knowledge": {"network": "disabled", "runtime_fingerprint": sha256_digest(b"test"),
                          "description": "local fixture"},
            "tasks": [{"id": "spider", "inputs": str(self.inputs), "problem": "problem.txt",
                       "obligations": ["root"], "checker": checker, "lean_project": None, "lean_statement": None}],
            "arms": [{"id": "single", "adapter": "command", "command": self.command([str(self.producer), "valid", "{request}"]),
                      "model": "fixture", "workers": 1, "node_limit": 1, "options": []}],
        }
        self.root = self.base / "experiment"

    def command(self, args):
        return {"argv": [PYTHON, "-B", *args], "bindings": [],
                "env": {"PYTHONPATH": str(SOURCE)}, "inherit_env": []}

    def mode(self, name):
        self.spec["arms"][0]["command"]["argv"][-2] = name

    def execute(self):
        freeze(self.spec, self.root)
        return run(self.root)

    def test_real_certificate_and_independent_replay(self):
        result = self.execute()
        self.assertEqual(result["arms"]["single"]["successes"], 1)
        trial = result["trials"][0]
        self.assertTrue(replay(self.root, trial["id"])["agrees"])
        self.assertEqual(trial["usage"]["input_tokens"], 100)
        self.assertEqual(trial["usage"]["cached_input_tokens"], 40)
        self.assertIsNone(trial["usage"]["cpu_time_ms"])
        self.assertEqual(run(self.root), result)

    def test_replay_reads_only_the_requested_trial(self):
        self.spec["repetitions"] = 2
        intact, damaged = self.execute()["trials"]
        (self.root / "trials" / damaged["id"] / "result.json").write_text("{}")
        self.assertTrue(replay(self.root, intact["id"])["agrees"])
        with self.assertRaises(ExperimentError):
            report(self.root)

    def test_snapshot_is_independent_of_mutated_source(self):
        frozen = freeze(self.spec, self.root)
        (self.inputs / "problem.txt").write_text("Changed after freezing")
        self.assertEqual(load(self.root), frozen)
        self.assertTrue(run(self.root)["trials"][0]["success"])

    def test_false_self_report_does_not_prove_an_obligation(self):
        self.mode("false")
        trial = self.execute()["trials"][0]
        self.assertEqual(trial["status"], "completed")
        self.assertFalse(trial["success"])

    def test_valid_certificate_for_different_scope_is_rejected(self):
        self.mode("wrongscope")
        self.assertFalse(self.execute()["trials"][0]["success"])

    def test_partial_fixed_obligations_do_not_become_root_success(self):
        scopes = read_json(self.inputs / "spider-obligations.json")
        scopes["second"] = SixArmSpiderInstance((2, 2, 2, 2, 2, 3)).to_dict()
        (self.inputs / "spider-obligations.json").write_bytes(canonical_json_bytes(scopes))
        self.spec["tasks"][0]["obligations"].append("second")
        self.mode("partial")
        trial = self.execute()["trials"][0]
        self.assertEqual(trial["proved_count"], 1)
        self.assertFalse(trial["success"])

    def test_failure_exit_with_valid_certificate_is_still_checked(self):
        self.mode("exitfailure")
        trial = self.execute()["trials"][0]
        self.assertTrue(trial["success"])
        self.assertEqual(trial["producer"]["status"], "failed")

    def test_modified_inputs_consume_trial_without_success(self):
        self.mode("tamper")
        result = self.execute()
        self.assertEqual(result["trials"][0]["status"], "invalid")
        self.assertFalse(result["trials"][0]["success"])
        self.assertEqual(run(self.root), result)

    def test_timeout_kills_process_group_and_does_not_retry(self):
        self.mode("child")
        self.spec["budget"]["wall_time_ms"] = 300
        result = self.execute()
        self.assertEqual(result["trials"][0]["producer"]["status"], "timeout")
        self.assertFalse(result["trials"][0]["success"])
        self.assertIsNone(result["trials"][0]["usage"]["output_tokens"])
        time.sleep(1.1)
        self.assertFalse(list(self.root.rglob("escaped")))
        self.assertEqual(run(self.root), result)

    def test_budget_expiry_checks_proofs_retained_before_the_cutoff(self):
        self.mode("deadlineproof")
        self.spec["budget"]["wall_time_ms"] = 800
        trial = self.execute()["trials"][0]
        self.assertEqual(trial["producer"]["status"], "timeout")
        self.assertTrue(trial["success"])
        self.assertIsNone(trial["usage"]["input_tokens"])
        self.assertEqual(trial["instance_usage"][0]["input_tokens"], 100)

    def test_aggregate_output_limit_prevents_late_acceptance(self):
        self.mode("output")
        self.spec["budget"]["output_bytes"] = 1024
        trial = self.execute()["trials"][0]
        self.assertEqual(trial["status"], "output_limit")
        self.assertFalse(trial["success"])

    def test_missing_usage_is_not_zero(self):
        self.mode("missingusage")
        result = self.execute()["arms"]["single"]
        self.assertIsNone(result["usage"]["input_tokens"]["total"])
        self.assertEqual(result["usage"]["input_tokens"]["measured"], 0)
        self.assertIsNone(result["cost_per_success_usd"])

    def test_invalid_usage_is_not_silently_accepted(self):
        self.mode("badusage")
        self.assertEqual(self.execute()["trials"][0]["status"], "invalid")

    def test_missing_and_interrupted_trials_stay_in_denominator(self):
        self.spec["repetitions"] = 3
        freeze(self.spec, self.root)
        rows = schedule(self.spec)
        (self.root / "trials" / rows[0]["id"]).mkdir(parents=True)
        before = report(self.root)
        self.assertFalse(before["complete"])
        self.assertEqual(before["arms"]["single"]["planned_trials"], 3)
        after = run(self.root)
        self.assertEqual(after["arms"]["single"]["successes"], 2)
        self.assertEqual(after["arms"]["single"]["success_fraction"], 2 / 3)
        self.assertIsNone(after["arms"]["single"]["usage"]["input_tokens"]["total"])
        self.assertEqual(after["arms"]["single"]["usage"]["input_tokens"]["known_subtotal"], 200)

    def test_changed_implementation_blocks_launch(self):
        freeze(self.spec, self.root)
        self.producer.write_text(PRODUCER + "\n# mutation\n")
        with self.assertRaisesRegex(ExperimentError, "implementation changed"):
            run(self.root)

    def test_only_one_experiment_runner_can_spend_the_budget(self):
        freeze(self.spec, self.root)
        with (self.root / "run.lock").open("a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                run(self.root)
        self.assertFalse((self.root / "trials").exists())

    def test_interrupted_receipt_publication_never_leaves_partial_result(self):
        destination = self.base / "result.json"
        with patch("proofgraph_research.experiment_spec.os.link", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                write_new(destination, {"value": 1})
        self.assertFalse(destination.exists())
        self.assertFalse(list(self.base.glob(".publish-*")))
        write_new(destination, {"value": 2})
        with self.assertRaises(FileExistsError):
            write_new(destination, {"value": 3})
        self.assertEqual(read_json(destination), {"value": 2})

    def test_checker_verdict_must_bind_exact_request(self):
        checker = self.base / "checker.py"
        checker.write_text('''
import json, sys
from pathlib import Path
r = json.loads(Path(sys.argv[1]).read_text())
Path(r["result"]).write_text(json.dumps({"schema_version":1,"request_digest":"sha256:"+"0"*64,
    "obligations":{"root":{"status":"proved","artifacts":["000/root.json"]}}}))
''')
        self.spec["tasks"][0]["checker"] = self.command([str(checker), "{request}"])
        trial = self.execute()["trials"][0]
        self.assertEqual(trial["status"], "invalid")
        self.assertFalse(trial["success"])

    def test_checker_deadline_cannot_report_success(self):
        checker = self.base / "checker.py"
        checker.write_text("import time; time.sleep(5)")
        self.spec["tasks"][0]["checker"] = self.command([str(checker), "{request}"])
        self.spec["budget"]["checker_time_ms"] = 100
        trial = self.execute()["trials"][0]
        self.assertEqual(trial["status"], "checker_failed")
        self.assertFalse(trial["success"])

    def test_changed_retained_evidence_blocks_report_and_replay(self):
        result = self.execute()
        candidate = next((self.root / "trials").rglob("artifacts/000/root.json"))
        candidate.write_text("{}")
        with self.assertRaisesRegex(ExperimentError, "evidence changed"):
            report(self.root)
        with self.assertRaises(ExperimentError):
            replay(self.root, result["trials"][0]["id"])

    def test_duplicate_keys_unsafe_paths_symlinks_and_fifos_rejected(self):
        bad = self.base / "bad.json"
        bad.write_text('{"a":1,"a":2}')
        with self.assertRaises(ExperimentError):
            read_json(bad)
        for value in (".", "../a", "/a", "a//b", "a/./b", "a\0b", "a\\b"):
            with self.subTest(value=value), self.assertRaises(ExperimentError):
                relative(value)
        (self.inputs / "link").symlink_to(bad)
        with self.assertRaises(ExperimentError):
            inventory(self.inputs)
        fifo = self.base / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ExperimentError):
            regular_bytes(fifo)

    def test_freezer_cannot_write_inside_input_tree(self):
        with self.assertRaises(ExperimentError):
            freeze(self.spec, self.inputs / "experiment")
        self.assertFalse((self.inputs / "experiment").exists())

    def test_unenforced_token_budget_and_unknown_fields_are_rejected(self):
        self.spec["budget"]["tokens"] = 100
        with self.assertRaises(ExperimentError):
            validate(self.spec)

    def test_identifiers_cannot_collide_with_trial_separators(self):
        self.spec["arms"][0]["id"] = "a--000--b"
        with self.assertRaises(ExperimentError):
            validate(self.spec)

    def test_environment_only_forwards_explicit_names(self):
        with patch.dict(os.environ, {"EXPERIMENT_TEST_SECRET": "secret"}):
            env = environment(self.spec["arms"][0]["command"], self.base)
        self.assertNotIn("EXPERIMENT_TEST_SECRET", env)
        self.assertEqual(env["HOME"], str(self.base))

    def test_three_adaptive_presets_use_actual_cli_and_equal_capacity_caps(self):
        self.spec["knowledge"]["network"] = "open"
        prototype = self.spec["arms"][0]
        prototype["command"] = self.command([str(self.producer), "native"])
        prototype["model"] = "gpt-6.1-sol"
        self.spec["arms"] = []
        for adapter, workers, nodes in (("adaptive-single", 1, 1), ("adaptive-independent", 2, 1), ("adaptive", 2, 4)):
            arm = {**copy.deepcopy(prototype), "id": adapter, "adapter": adapter,
                   "workers": workers, "node_limit": nodes}
            self.spec["arms"].append(arm)
        result = self.execute()
        self.assertTrue(all(row["success"] for row in result["trials"]), result)
        for row in result["trials"]:
            self.assertEqual(row["allocation"]["reserved_worker_time_ms"], 4000)
        independent = next(row for row in result["trials"] if row["arm"] == "adaptive-independent")
        self.assertEqual(independent["allocation"]["instances"], 2)
        self.assertEqual(independent["usage"]["input_tokens"], 200)
        self.assertEqual(len(result["paired_comparisons"]), 2)
        frozen = load(self.root)["spec"]["tasks"][0]
        self.assertEqual(frozen["problem"], "proofgraph-experiment-task.md")
        blob = regular_bytes(self.root / "objects" / frozen["inputs"][frozen["problem"]]["digest"][7:]).decode()
        encoded = blob.split("<proofgraph-initial-files>\n")[1].split("\n</proofgraph-initial-files>")[0]
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(encoded))) as archive:
            self.assertEqual(archive.read("spider-obligations.json"), (self.inputs / "spider-obligations.json").read_bytes())
            self.assertEqual(set(archive.namelist()), {"problem.txt", "spider-obligations.json"})

    def test_openprover_adapter_accounts_for_planner_and_copies_project(self):
        (self.inputs / "lean").mkdir()
        (self.inputs / "lean" / "lakefile.toml").write_text('name = "fixture"')
        (self.inputs / "Theorem.lean").write_text("theorem target : True := by sorry")
        task = self.spec["tasks"][0]
        task.update(lean_project="lean", lean_statement="Theorem.lean")
        arm = self.spec["arms"][0]
        arm.update(adapter="openprover", model="sonnet", workers=2, command=self.command(["-m", "openprover"]))
        self.spec["comparison"] = "systems"
        validate(self.spec)
        plan = allocation(arm, self.spec["budget"])
        self.assertEqual(plan["slots_per_instance"], 3)
        self.assertLessEqual(plan["reserved_worker_time_ms"], 4000)
        output = self.base / "output"
        output.mkdir()
        argv = producer_argv(arm, task, self.base / "request.json", {
            "inputs": str(self.inputs), "artifacts": str(output), "allocation": plan, "network": "disabled"})
        self.assertEqual(argv[argv.index("--max-time") + 1], "2s")
        self.assertEqual(argv[argv.index("--max-workers") + 1], "2")
        self.assertTrue((output / "lean-project" / "lakefile.toml").exists())
        self.assertIn("--headless", argv)

    def test_native_managed_flags_cannot_be_overridden(self):
        arm = self.spec["arms"][0]
        arm.update(adapter="adaptive", model="gpt-6.1-sol")
        self.spec["knowledge"]["network"] = "open"
        for options in (["--resume", "yes"], ["--workers=99", "x"], ["--run-wall-time-ms", "9999"],
                        ["--lean", "--resume"]):
            arm["options"] = options
            with self.subTest(options=options), self.assertRaises(ExperimentError):
                validate(self.spec)

    def test_explicit_astra_profile_matches_reported_model_and_reaches_cli(self):
        arm = self.spec["arms"][0]
        arm.update(adapter="adaptive-single", model="gpt-6-astra",
                   command=self.command([str(self.producer), "native"]),
                   options=["--model-profile", "gpt-6-astra-high"])
        validate(self.spec)
        argv = producer_argv(arm, self.spec["tasks"][0], self.base / "request.json", {
            "inputs": str(self.inputs), "artifacts": str(self.base / "output"),
            "allocation": allocation(arm, self.spec["budget"]), "network": "disabled",
            "output_bytes": 1024})
        from proofgraph_research.adaptive_local import _parser
        args = _parser().parse_args(argv[len(arm["command"]["argv"]):])
        self.assertEqual(args.model_profile, "gpt-6-astra-high")
        for options in (["--model-profile", "gpt-5.6-sol-max"], ["--model-profile", "unknown"],
                        ["--model-profile", "gpt-6-astra-high", "--model-profile", "gpt-5.6-sol-max"]):
            arm["options"] = options
            with self.subTest(options=options), self.assertRaises(ExperimentError):
                validate(self.spec)

    def test_openprover_native_usage_is_labeled_partial_and_separate(self):
        output = self.base / "output"
        step = output / "openprover" / "steps" / "step_001"
        step.mkdir(parents=True)
        (step / "meta.toml").write_text("[planner]\ninput_tokens=10\noutput_tokens=3\n[[workers]]\ninput_tokens=20\noutput_tokens=4\n")
        observed = retained_usage({"adapter": "openprover"}, output)
        self.assertEqual(observed["coverage"], "retained_records_only")
        self.assertEqual(observed["measurements"]["output_tokens"]["total"], 7)
        self.assertIsNone(observed["measurements"]["cost_usd"]["total"])

    def test_embedded_native_observation_is_not_counted_as_an_invocation(self):
        output = self.base / "output"
        cas = output / "campaign" / "objects" / "v1" / "objects" / "sha256"
        cas.mkdir(parents=True)
        write_new(cas / "example", {"example": {"record_type": "CodexRunObservation@1"}})
        observed = retained_usage({"adapter": "adaptive"}, output)
        self.assertEqual(observed["records"], 0)

    def test_native_codex_usage_uses_strict_observations_without_double_counting(self):
        from proofgraph_research.codex_executor import CodexRunObservation
        from tests.test_research_codex_executor import action, worker_result

        observation = CodexRunObservation.capture(action(), worker_result(),
                                                  submission_mode="declared_outputs_and_observation")
        output = self.base / "output"
        cas = output / "campaign" / "objects" / "v1" / "objects" / "sha256"
        cas.mkdir(parents=True)
        for name in ("first", "duplicate"):
            (cas / name).write_bytes(observation.to_bytes())
        measured = retained_usage({"adapter": "adaptive"}, output)
        self.assertEqual(measured["records"], 1)
        self.assertEqual(measured["measurements"]["input_tokens"]["total"], 19)
        self.assertEqual(measured["measurements"]["output_tokens"]["total"], 7)
        self.assertEqual(measured["coverage"], "retained_records_only")

    def test_finished_process_group_is_cleaned_exactly_once(self):
        from proofgraph_research.experiment_process import kill_group

        output = self.base / "output"
        output.mkdir()
        job = {"argv": [PYTHON, "-B", "-c", "pass"], "env": {}, "cwd": output, "output": output}
        with patch("proofgraph_research.experiment_process.kill_group", wraps=kill_group) as killed:
            observed = supervise([job], 2000, 1024)
        self.assertEqual(observed["status"], "completed")
        self.assertEqual(killed.call_count, 1)

    @unittest.skipUnless(os.environ.get("PROOFGRAPH_OPENPROVER_CHECKOUT"), "optional pinned upstream CLI check")
    def test_adapter_arguments_parse_with_actual_openprover(self):
        checkout = Path(os.environ["PROOFGRAPH_OPENPROVER_CHECKOUT"]).resolve()
        task = self.spec["tasks"][0]
        task.update(lean_project="lean", lean_statement="Theorem.lean")
        (self.inputs / "lean").mkdir()
        (self.inputs / "lean" / "lakefile.toml").write_text('name="test"')
        (self.inputs / "Theorem.lean").write_text("theorem target : True := by sorry")
        arm = self.spec["arms"][0]
        arm.update(adapter="openprover", model="sonnet", workers=2, command=self.command(["-m", "openprover"]))
        output = self.base / "output"
        output.mkdir()
        generated = producer_argv(arm, task, self.base / "request.json", {
            "inputs": str(self.inputs), "artifacts": str(output),
            "allocation": allocation(arm, self.spec["budget"]), "network": "disabled"})
        probe = self.base / "upstream_probe.py"
        probe.write_text('''
import argparse, sys
from openprover.budget import parse_duration
assert parse_duration("2s") == 2
original = argparse.ArgumentParser.parse_args
def parse_and_stop(self, *args, **kwargs):
    parsed = original(self, *args, **kwargs)
    assert parsed.headless and parsed.autonomous and parsed.isolation
    assert parsed.max_workers == 2 and parsed.max_time == "2s"
    raise SystemExit(0)
argparse.ArgumentParser.parse_args = parse_and_stop
from openprover.cli import main
main()
''')
        result = subprocess.run([PYTHON, "-B", str(probe), *generated[4:]],
                                env={**os.environ, "PYTHONPATH": str(checkout)}, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_cli_end_to_end_uses_frozen_record(self):
        path = self.base / "spec.json"
        write_new(path, self.spec)
        prefix = [PYTHON, "-B", "-m", "proofgraph_research.experiment_cli"]
        env = {**os.environ, "PYTHONPATH": str(SOURCE)}
        for args in (["freeze", str(path), str(self.root)], ["run", str(self.root)], ["report", str(self.root)]):
            completed = subprocess.run(prefix + args, capture_output=True, env=env, timeout=20)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertTrue(report(self.root)["trials"][0]["success"])


if __name__ == "__main__":
    unittest.main()
