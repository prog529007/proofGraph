"""Model-free scratch separation, cutoff harvesting, and persistent allocations."""

from dataclasses import replace
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph_research.adaptive_local import AdaptiveLocalLaunchError, AdaptiveLocalRunManifest, open_adaptive_local_runtime
from proofgraph_research.experiment_adapters import allocation, producer_argv
from proofgraph_research.experiment_process import harvest_native_candidates, scratch_usage, supervise, tree_size
from proofgraph_research.experiment_runner import replay, run
from proofgraph_research.experiment_spec import ExperimentError, MAX_BYTES, freeze, inventory, retained_limit, validate
from tests import test_research_adaptive_local as local_tests
from tests import test_research_experiment as experiment_tests


class NativeStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.output = self.root / "output"
        self.output.mkdir()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()

    def job(self, script):
        return {"argv": [sys.executable, "-c", script], "cwd": self.scratch,
                "env": dict(os.environ), "output": self.output, "scratch": self.scratch}

    def test_scratch_does_not_consume_retained_limit(self):
        job = self.job('from pathlib import Path; Path("solver.tmp").write_bytes(b"x" * 20000)')
        result = supervise([job], 1000, 1024, scratch_bytes=32768)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["storage"]["peak_scratch_bytes"], 20000)
        self.assertEqual(inventory(self.output).keys(), {"process.log"})

    def test_scratch_and_evidence_overruns_have_distinct_limit_reasons(self):
        for scratch, script in ((True, 'from pathlib import Path; Path("solver.tmp").write_bytes(b"x" * 20000)'),
                                (False, 'print("x" * 20000)')):
            with self.subTest(scratch=scratch):
                output = self.root / ("output-scratch" if scratch else "output-evidence")
                output.mkdir()
                workspace = self.scratch / ("scratch" if scratch else "evidence")
                workspace.mkdir()
                job = {**self.job(script), "output": output, "scratch": workspace, "cwd": workspace}
                result = supervise([job], 1000, 1024, scratch_bytes=1024)
                self.assertEqual(result["status"], "output_limit")
                self.assertEqual(result["limit_kind"], "scratch" if scratch else "retained")

    def test_scratch_entry_limit_returns_classification_measurements_and_cleanup(self):
        dependency = self.scratch / "dependency"
        dependency.mkdir()
        for index in range(20):
            (dependency / str(index)).write_bytes(b"x")
        cleanup = []
        job = {**self.job("import time; time.sleep(10)"),
               "cleanup": lambda pid: cleanup.append(pid) or []}
        result = supervise([job], 1000, 1024, scratch_bytes=4096, scratch_entries=10)
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(result["limit_kind"], "scratch_entries")
        self.assertEqual(result["storage"]["peak_scratch_entries_per_instance"], 11)
        self.assertFalse(result["storage"]["final_scratch_scan_complete"])
        self.assertEqual(len(result["managed_scope_cleanup"]), 1)
        self.assertEqual(len(cleanup), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(cleanup[0], 0)

    def test_scratch_scan_counts_directories_without_following_symlinks(self):
        (self.scratch / "dependency").mkdir()
        (self.scratch / "dependency" / "file").write_bytes(b"123")
        (self.scratch / "outside").symlink_to(self.root, target_is_directory=True)
        measured = scratch_usage(self.scratch, entry_limit=10)
        self.assertEqual(measured, {"bytes": 3, "entries": 3, "complete": True, "entry_limit_exceeded": False})

    def test_scratch_scan_can_yield_to_deadline_between_bounded_batches(self):
        for index in range(600):
            (self.scratch / str(index)).touch()
        polls = []
        def stop():
            polls.append(True)
            return len(polls) > 1
        measured = scratch_usage(self.scratch, entry_limit=1000, should_stop=stop)
        self.assertEqual(measured["entries"], 256)
        self.assertFalse(measured["complete"])
        self.assertFalse(measured["entry_limit_exceeded"])

    def test_short_trial_samples_scratch_once_live_and_once_after_cleanup(self):
        job = self.job('import time; from pathlib import Path; Path("late").write_text("final"); time.sleep(10)')
        with patch("proofgraph_research.experiment_process.scratch_usage", wraps=scratch_usage) as scan:
            result = supervise([job], 350, 1024, scratch_bytes=4096)
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(scan.call_count, 2)
        self.assertIsNone(scan.call_args.kwargs["should_stop"])
        self.assertEqual(result["storage"]["peak_scratch_bytes"], 5)
        self.assertEqual(result["storage"]["scratch_entry_limit"], 100000)

    def test_cutoff_harvest_selects_only_work_outputs_and_never_follows_symlinks(self):
        attempt = self.scratch / "proofgraph-codex-fixture"
        for section in ("work", "outputs", "tmp", "raw", "inputs", ".codex-state"):
            (attempt / section).mkdir(parents=True)
            (attempt / section / "result.json").write_text(section)
        outside = self.root / "host-secret"
        outside.write_text("not evidence")
        (attempt / "outputs" / "escape").symlink_to(outside)
        (attempt / "outputs" / "host-dir").symlink_to(self.root, target_is_directory=True)
        (self.scratch / "proofgraph-codex-escape").symlink_to(self.root, target_is_directory=True)
        destination = self.output / "cutoff"
        result = harvest_native_candidates(self.scratch, destination, remaining_bytes=1000, remaining_files=10)
        self.assertEqual(result["authority_effect"], "none")
        self.assertEqual(result["files"], 2)
        self.assertEqual(result["skipped"]["special"], 3)
        self.assertEqual({path.read_text() for path in destination.rglob("*.json")}, {"work", "outputs"})
        # Scratch accounting measures its real files, not symlink target trees.
        self.assertEqual(tree_size(self.scratch, scratch=True), sum(len(s) for s in ("work", "outputs", "tmp", "raw", "inputs", ".codex-state")))

    def test_cutoff_harvest_prioritizes_outputs_and_respects_total_bound(self):
        attempt = self.scratch / "proofgraph-codex-fixture"
        for section in ("work", "outputs"):
            (attempt / section).mkdir(parents=True)
            (attempt / section / "result.json").write_bytes(b"x" * 10)
        result = harvest_native_candidates(self.scratch, self.output / "cutoff", remaining_bytes=10, remaining_files=1)
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["bytes"], 10)
        self.assertTrue((self.output / "cutoff" / attempt.name / "outputs" / "result.json").is_file())
        self.assertEqual(result["skipped"]["file_limit"], 1)

    def test_large_work_dependency_tree_truncates_harvest_without_losing_outputs(self):
        attempt = self.scratch / "proofgraph-codex-fixture"
        outputs, dependency = attempt / "outputs", attempt / "work" / "dependency"
        outputs.mkdir(parents=True)
        dependency.mkdir(parents=True)
        (outputs / "proof.json").write_text("checked separately")
        for index in range(20):
            (dependency / str(index)).write_bytes(b"x")
        destination = self.output / "cutoff"
        with patch("proofgraph_research.experiment_process.HARVEST_MAX_ENTRIES", 10):
            result = harvest_native_candidates(self.scratch, destination, remaining_bytes=1024, remaining_files=100)
        self.assertTrue(result["traversal_truncated"])
        self.assertEqual(result["traversal_entry_limit"], 10)
        self.assertTrue((destination / attempt.name / "outputs" / "proof.json").is_file())

    def test_larger_aggregate_inventory_does_not_raise_per_file_bound(self):
        for name in ("first", "second"):
            with (self.output / name).open("wb") as stream:
                stream.truncate(MAX_BYTES // 2 + 1)
        with self.assertRaisesRegex(ExperimentError, "snapshot exceeds"):
            inventory(self.output)
        self.assertEqual(len(inventory(self.output, limit=2 * MAX_BYTES)), 2)
        with (self.output / "oversized").open("wb") as stream:
            stream.truncate(MAX_BYTES + 1)
        with self.assertRaisesRegex(ExperimentError, "bounded regular file"):
            inventory(self.output, limit=8 * MAX_BYTES)


class NativeStorageExperimentTests(unittest.TestCase):
    command = experiment_tests.ExperimentTests.command

    def setUp(self):
        experiment_tests.ExperimentTests.setUp(self)
        self.spec["schema_version"] = 2
        self.spec["controls"] = {"isolation": "declared", "read_paths": [], "admission_budget": None, "faults": [],
                                 "native_storage": {"scratch_bytes": 1024 * 1024, "retained_bytes": 2 * 1024 * 1024}}
        arm = self.spec["arms"][0]
        # The declared model must match the arm's model profile; with no
        # --model-profile option that is the default, gpt-6.1-sol-xhigh.
        arm.update(adapter="adaptive", node_limit=None, model="gpt-6.1-sol")
        arm["command"]["argv"] = [experiment_tests.PYTHON, "-B", str(self.producer), "native"]

    def test_opt_in_is_native_only_and_defaults_remain_original_budget(self):
        self.assertEqual(retained_limit(self.spec), 2 * 1024 * 1024)
        original = copy.deepcopy(self.spec)
        del original["controls"]["native_storage"]
        self.assertEqual(retained_limit(original), original["budget"]["output_bytes"])
        validate(self.spec)
        self.spec["arms"][0].update(adapter="command", node_limit=1)
        self.spec["arms"][0]["command"]["argv"].append("{request}")
        with self.assertRaisesRegex(ExperimentError, "only native"):
            validate(self.spec)

    def test_scratch_entries_is_optional_frozen_and_bounded(self):
        validate(self.spec)
        self.spec["controls"]["native_storage"]["scratch_entries"] = 2_000_000
        record = freeze(self.spec, self.root)
        self.assertEqual(record["spec"]["controls"]["native_storage"]["scratch_entries"], 2_000_000)
        for value in (0, -1, True, 1.5, "100000", 10_000_001):
            self.spec["controls"]["native_storage"]["scratch_entries"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ExperimentError, "scratch entries"):
                validate(self.spec)

    def test_native_entry_overrun_is_output_limit_in_trial_record(self):
        self.spec["controls"]["native_storage"]["scratch_entries"] = 10
        self.producer.write_text(experiment_tests.PRODUCER.replace(
            '    output.mkdir()\n',
            '    output.mkdir()\n'
            '    for i in range(20): (args.scratch_root / str(i)).touch()\n'
        ))
        freeze(self.spec, self.root)
        with patch("proofgraph_research.experiment_runner.cleanup_native_scopes", return_value=[]):
            result = run(self.root)["trials"][0]
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(result["producer"]["limit_kind"], "scratch_entries")
        self.assertEqual(result["producer"]["storage"]["scratch_entry_limit"], 10)
        self.assertTrue(result["producer"]["managed_scope_cleanup"])
        self.assertNotIn("error", result)

    def test_same_six_hour_wall_allocation_and_stream_native_flags(self):
        budget = {"wall_time_ms": 21_600_000, "worker_time_ms": 43_200_000}
        for adapter, workers in (("adaptive", 2), ("adaptive-stream", 1)):
            arm = {**self.spec["arms"][0], "adapter": adapter, "workers": workers}
            selected = copy.deepcopy(self.spec)
            selected["arms"] = [arm]
            validate(selected)
            plan = allocation(arm, budget)
            self.assertEqual(plan["instance_wall_time_ms"], 21_600_000)
            self.assertEqual(plan["reserved_worker_time_ms"], 21_600_000 * workers)
            argv = producer_argv(arm, {"problem": "problem.md"}, self.base / "request.json", {
                "inputs": "/inputs", "artifacts": "/artifacts", "scratch_root": "/scratch",
                "network": "open", "allocation": plan, "output_bytes": MAX_BYTES})
            self.assertEqual(argv[argv.index("--max-nodes") + 1], "unlimited")
            self.assertEqual(argv[argv.index("--node-wall-time-ms") + 1], "5400000")
            self.assertEqual(argv[argv.index("--scratch-root") + 1], "/scratch")
            self.assertEqual("--research-mode" in argv, adapter == "adaptive-stream")

    def test_cutoff_candidate_is_checked_from_scratch_without_solver_tmp(self):
        self.producer.write_text(experiment_tests.PRODUCER.replace(
            '    output.mkdir()\n',
            '    output.mkdir()\n'
            '    output = args.scratch_root / "proofgraph-codex-fixture" / "outputs"\n'
            '    output.mkdir(parents=True)\n'
            '    (output.parent / "tmp").mkdir()\n'
            '    (output.parent / "tmp" / "solver.trace").write_bytes(b"x" * 100000)\n'
        ) + '\ntime.sleep(10)\n')
        self.spec["budget"]["wall_time_ms"] = 3000
        freeze(self.spec, self.root)
        # This fixture starts no detached process scope.
        with patch("proofgraph_research.experiment_runner.cleanup_native_scopes", return_value=[]):
            result = run(self.root)["trials"][0]
        self.assertEqual(result["producer"]["status"], "timeout")
        self.assertTrue(result["success"], result)
        self.assertEqual(result["cutoff_harvest"][0]["files"], 1)
        self.assertTrue(any("cutoff-candidates" in name for name in result["artifact_inventory"]))
        self.assertFalse(any("solver.trace" in name for name in result["artifact_inventory"]))
        self.assertTrue(replay(self.root, result["id"])["agrees"])

    def test_oversized_retained_tree_is_output_limit_not_invalid_inventory(self):
        self.spec["controls"]["native_storage"]["retained_bytes"] = MAX_BYTES
        self.producer.write_text(experiment_tests.PRODUCER.replace(
            '    output.mkdir()\n',
            '    output.mkdir()\n'
            '    with (output / "huge").open("wb") as f: f.truncate(67108865)\n'
        ))
        freeze(self.spec, self.root)
        with patch("proofgraph_research.experiment_runner.cleanup_native_scopes", return_value=[]):
            result = run(self.root)["trials"][0]
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(result["producer"]["limit_kind"], "retained")
        self.assertNotIn("artifact_inventory", result)


class AdaptiveSeparateScratchTests(unittest.TestCase):
    def setUp(self):
        local_tests.AdaptiveLocalLauncherTests.setUp(self)

    def config(self, **changes):
        return replace(local_tests.AdaptiveLocalLauncherTests.config(self, resume=False), **changes)

    def test_external_scratch_is_used_pinned_and_resume_cannot_move_it(self):
        scratch = self.root / "external-scratch"
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        config = self.config(scratch_root=scratch)
        runtime = open_adaptive_local_runtime(config, builder)
        try:
            self.assertEqual(runtime.paths.scratch, scratch)
            self.assertEqual(runtime.manifest.scratch_root, str(scratch))
            self.assertFalse((self.run_root / "scratch").exists())
            self.assertEqual(AdaptiveLocalRunManifest.from_bytes(runtime.manifest.to_bytes()), runtime.manifest)
        finally:
            runtime.close()
        resumed = open_adaptive_local_runtime(replace(config, resume=True), builder)
        resumed.close()
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "scratch root differs"):
            open_adaptive_local_runtime(replace(config, resume=True, scratch_root=self.root / "different"), builder)

    def test_scratch_rejects_overlap_and_symlink_aliases(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for scratch in (self.root, self.run_root / "scratch", alias / "child"):
            with self.subTest(scratch=scratch), self.assertRaisesRegex(AdaptiveLocalLaunchError, "canonical and disjoint"):
                self.config(scratch_root=scratch)


if __name__ == "__main__":
    unittest.main()
