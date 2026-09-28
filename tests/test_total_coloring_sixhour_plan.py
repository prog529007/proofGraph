"""The paired case-study plan is fixed before either research method runs."""

import importlib.util
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph_research.experiment_adapters import allocation
from proofgraph_research.experiment_runner import schedule
from proofgraph_research.experiment_spec import freeze, read_json, validate


class SixHourPlanTests(unittest.TestCase):
    def setUp(self):
        self.repository = Path(__file__).resolve().parents[1]
        location = self.repository / "benchmarks/total_coloring_sixhour_2026_09_20/prepare_run.py"
        module_spec = importlib.util.spec_from_file_location("sixhour_prepare", location)
        self.builder = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(self.builder)
        executable = Path(sys.executable).resolve()
        self.runtime = {key: executable for key in (
            "python", "codex", "bubblewrap", "shell", "lean", "cadical",
            "procedure_bwrap", "systemd_run", "systemctl")}

    def test_two_sequential_six_hour_methods_and_private_evaluation(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "plan"
            spec = self.builder.prepare(destination, self.repository / "src", self.runtime, Path(temporary))
            validate(spec)
            self.assertEqual([row["arm"] for row in schedule(spec)], ["single_stream", "adaptive2"])
            self.assertEqual(len(spec["tasks"]), 1)
            self.assertEqual(len(spec["tasks"][0]["obligations"]), 49)
            self.assertEqual(spec["budget"]["wall_time_ms"], 21_600_000)
            self.assertEqual(spec["budget"]["worker_time_ms"], 43_200_000)
            self.assertEqual(spec["controls"]["native_storage"], {
                "scratch_bytes": 32 * 1024**3, "scratch_entries": 2_000_000,
                "retained_bytes": 512 * 1024**2})
            self.assertIn("versus two-worker adaptive exploration", spec["knowledge"]["description"])
            for arm in spec["arms"]:
                self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 21_600_000)
                self.assertIsNone(arm["node_limit"])
                self.assertNotIn("PROOFGRAPH_TOTAL_COLORING_HOLDOUT", arm["command"]["env"])
                memory_index = arm["options"].index("--node-memory-bytes") + 1
                self.assertEqual(int(arm["options"][memory_index]) * arm["workers"], 20 * 1024**3)
                reserve_index = arm["options"].index("--host-memory-reserve-bytes") + 1
                self.assertEqual(int(arm["options"][reserve_index]), 4 * 1024**3)
                self.assertNotIn("--runtime-root", arm["options"])
            task = spec["tasks"][0]
            private = Path(task["checker"]["env"]["PROOFGRAPH_TOTAL_COLORING_HOLDOUT"])
            self.assertNotIn(Path(task["inputs"]), private.parents)
            self.assertIn(str(private), task["checker"]["bindings"])
            self.assertEqual(len(read_json(private)), 12)
            public = read_json(Path(task["inputs"]) / "total-coloring-obligations.json")
            self.assertEqual(len(public), 37)
            self.assertFalse(set(public) & set(read_json(private)))
            self.assertEqual(read_json(destination / "spec.json"), spec)

    def test_aws_pair_has_four_full_workers_matched_ram_and_runtime_roots(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            libraries = root / "libraries"
            libraries.mkdir()
            another_runtime = root / "another-runtime"
            another_runtime.mkdir()
            spec = self.builder.prepare(
                root / "aws-plan", self.repository / "src", self.runtime, root, hours=12,
                adaptive_workers=4, research_memory_gib=96, host_reserve_gib=24,
                scratch_gib=64, scratch_entries=8_000_000,
                runtime_roots=(libraries, another_runtime))
            self.assertEqual([row["arm"] for row in schedule(spec)], ["single_stream", "adaptive4"])
            self.assertEqual(spec["budget"]["wall_time_ms"], 43_200_000)
            self.assertEqual(spec["budget"]["worker_time_ms"], 172_800_000)
            for arm in spec["arms"]:
                self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 43_200_000)
                options = dict(zip(arm["options"][::2], arm["options"][1::2]))
                self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"], 96 * 1024**3)
                self.assertEqual(int(options["--node-memory-high-bytes"]),
                                 int(options["--node-memory-bytes"]) * 4 // 5)
                self.assertEqual(options["--host-memory-reserve-bytes"], str(24 * 1024**3))
                self.assertEqual(options["--node-swap-bytes"], "0")
                mounted = [value for flag, value in zip(arm["options"][::2], arm["options"][1::2])
                           if flag == "--runtime-root"]
                self.assertEqual(mounted, sorted((str(libraries), str(another_runtime))))
                # Runtime directories are mounts, not small source-tree inventories.
                self.assertNotIn(str(libraries), arm["command"]["bindings"])
            self.assertEqual(spec["arms"][0]["workers"], 1)
            self.assertEqual(spec["arms"][1]["workers"], 4)
            self.assertEqual(spec["controls"]["native_storage"], {
                "scratch_bytes": 64 * 1024**3, "scratch_entries": 8_000_000,
                "retained_bytes": 512 * 1024**2})
            description = spec["knowledge"]["description"]
            self.assertIn("versus four-worker adaptive exploration", description)
            self.assertIn("96 GiB aggregate maximum research RAM", description)
            self.assertIn("ambient runtime dependencies", description)
            protocol = read_json(root / "aws-plan/protocol.json")
            self.assertEqual(protocol["maximum_summed_search_ms"], 86_400_000)
            self.assertEqual(protocol["resources"], {
                "adaptive_workers": 4, "aggregate_research_memory_bytes": 96 * 1024**3,
                "adaptive_node_memory_bytes": 24 * 1024**3,
                "host_reserve_bytes": 24 * 1024**3, "scratch_bytes": 64 * 1024**3,
                "scratch_entries": 8_000_000,
                "runtime_roots": sorted((str(libraries), str(another_runtime)))})
            frozen = freeze(spec, root / "frozen")
            self.assertEqual(frozen["spec"]["arms"][1]["workers"], 4)

    def test_each_supported_concurrency_has_a_full_allocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for workers in range(1, 5):
                with self.subTest(workers=workers):
                    spec = self.builder.prepare(root / f"workers-{workers}", self.repository / "src",
                                                self.runtime, root, adaptive_workers=workers,
                                                research_memory_gib=24)
                    self.assertEqual(spec["arms"][1]["id"], f"adaptive{workers}")
                    for arm in spec["arms"]:
                        self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 21_600_000)

    def test_concurrent_twelve_hour_pair_declares_disjoint_partitions_and_matched_ram(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            spec = self.builder.prepare(
                root / "concurrent", self.repository / "src", self.runtime, root,
                hours=12, adaptive_workers=4, research_memory_gib=48,
                host_reserve_gib=24, concurrent=True,
                baseline_systemd_slice="proofgraph-baseline.slice",
                adaptive_systemd_slice="proofgraph-adaptive.slice",
                baseline_cpus="0-15", adaptive_cpus="16-31")
            validate(spec)
            for arm, expected_slice in zip(spec["arms"],
                    ("proofgraph-baseline.slice", "proofgraph-adaptive.slice"), strict=True):
                options = dict(zip(arm["options"][::2], arm["options"][1::2]))
                self.assertEqual(options["--systemd-slice"], expected_slice)
                self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"], 48 * 1024**3)
                self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 43_200_000)
                self.assertNotIn("--baseline-cpus", options)
                self.assertNotIn("--adaptive-cpus", options)
            self.assertEqual([arm["workers"] for arm in spec["arms"]], [1, 4])
            description = spec["knowledge"]["description"]
            self.assertIn("two concurrent 12-hour methods", description)
            self.assertNotIn("sequential", description)
            self.assertIn("CPUs 0-15 via proofgraph-baseline.slice", description)
            self.assertIn("CPUs 16-31 via proofgraph-adaptive.slice", description)
            self.assertIn("96 GiB", description)
            self.assertIn("enforced externally", description)
            self.assertIn("not equal model tokens", description)
            protocol = read_json(root / "concurrent/protocol.json")
            self.assertEqual(protocol["execution_mode"], "concurrent")
            self.assertEqual(protocol["cpu_partitions"], {
                "single_stream": {"cpus": "0-15", "systemd_slice": "proofgraph-baseline.slice"},
                "adaptive4": {"cpus": "16-31", "systemd_slice": "proofgraph-adaptive.slice"}})
            self.assertEqual(protocol["maximum_concurrent_research_memory_bytes"], 96 * 1024**3)
            self.assertEqual(protocol["maximum_summed_search_ms"], 86_400_000)
            self.assertEqual(protocol["per_method_search_ms"], 43_200_000)
            self.assertTrue(protocol["shared_host_contention_possible"])
            self.assertEqual(freeze(spec, root / "frozen")["spec"]["knowledge"], spec["knowledge"])

    def test_invalid_concurrent_partitions_rejected_before_plan_creation(self):
        valid = {"concurrent": True, "baseline_systemd_slice": "proofgraph-baseline.slice",
                 "adaptive_systemd_slice": "proofgraph-adaptive.slice",
                 "baseline_cpus": "0-15", "adaptive_cpus": "16-31"}
        invalid = [
            {**valid, "concurrent": 1},
            {**valid, "adaptive_rerun_of": Path("unread-prior")},
            {**valid, "adaptive_cpus": "15-31"},
            {**valid, "adaptive_cpus": "0-31"},
            {**valid, "adaptive_systemd_slice": valid["baseline_systemd_slice"]},
        ]
        for name in ("baseline_systemd_slice", "adaptive_systemd_slice", "baseline_cpus", "adaptive_cpus"):
            invalid.append({key: value for key, value in valid.items() if key != name})
            invalid.append({name: valid[name]})
        for cpus in ("", "00-15", "0-0", "15-0", "0,0", "2,1", "0-4,4-9", "0, 1", "-1", "a", 1):
            invalid.append({**valid, "baseline_cpus": cpus})
        for unit in ("", "-.slice", "foo.service", "foo/bar.slice", "foo slice", 1):
            invalid.append({**valid, "baseline_systemd_slice": unit})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for options in invalid:
                with self.subTest(options=options), self.assertRaises(ValueError):
                    self.builder.prepare(root / "invalid", self.repository / "src", self.runtime, root,
                                         **options)
                self.assertFalse((root / "invalid").exists())
            # Sorted explicit sets and mixed ranges also describe valid disjoint partitions.
            self.builder.prepare(root / "sets", self.repository / "src", self.runtime, root,
                                 **{**valid, "baseline_cpus": "0,2,4-7", "adaptive_cpus": "1,3,8-15"})
            prior = self.builder.prepare(root / "concurrent", self.repository / "src", self.runtime, root,
                                         **valid)
            freeze(prior, root / "prior")
            with self.assertRaisesRegex(ValueError, "historical adaptive rerun profile"):
                self.builder.prepare(root / "rerun", self.repository / "src", self.runtime, root,
                                     adaptive_rerun_of=root / "prior")

    def test_concurrent_twentyfour_hour_pair_has_asymmetric_resources_and_full_allocations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            previous = self.builder.prepare(root / "twelve", self.repository / "src", self.runtime,
                                            root, hours=12)
            spec = self.builder.prepare(
                root / "concurrent", self.repository / "src", self.runtime, root,
                hours=24, adaptive_workers=4, baseline_memory_gib=16, adaptive_memory_gib=72,
                host_reserve_gib=24, scratch_gib=64, scratch_entries=8_000_000,
                concurrent=True, baseline_systemd_slice="proofgraph-baseline.slice",
                adaptive_systemd_slice="proofgraph-adaptive.slice",
                baseline_cpus="0-7", adaptive_cpus="8-31")
            validate(spec)
            self.assertEqual([row["arm"] for row in schedule(spec)], ["single_stream", "adaptive4"])
            self.assertEqual(spec["budget"]["wall_time_ms"], 86_400_000)
            self.assertEqual(spec["budget"]["worker_time_ms"], 345_600_000)
            for arm, memory_gib in zip(spec["arms"], (16, 18), strict=True):
                options = dict(zip(arm["options"][::2], arm["options"][1::2]))
                self.assertEqual(options["--node-memory-bytes"], str(memory_gib * 1024**3))
                self.assertEqual(options["--host-memory-reserve-bytes"], str(24 * 1024**3))
                self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 86_400_000)
                self.assertEqual(allocation(arm, spec["budget"])["reserved_worker_time_ms"],
                                 arm["workers"] * 86_400_000)
                self.assertIsNone(arm["node_limit"])
            self.assertEqual(previous["tasks"][0]["obligations"], spec["tasks"][0]["obligations"])
            for name in ("inputs/total-coloring-obligations.json", "evaluation/heldout-obligations.json"):
                self.assertEqual((root / "twelve" / name).read_bytes(),
                                 (root / "concurrent" / name).read_bytes())
            description = spec["knowledge"]["description"]
            self.assertIn("two concurrent 24-hour methods", description)
            self.assertIn("asymmetric aggregate maximum research RAM", description)
            self.assertIn("Single_stream has 16 GiB and adaptive4 has 72 GiB", description)
            self.assertIn("totals 88 GiB", description)
            self.assertIn("not equal model tokens", description)
            protocol = read_json(root / "concurrent/protocol.json")
            self.assertEqual(protocol["maximum_concurrent_research_memory_bytes"], 88 * 1024**3)
            self.assertEqual(protocol["per_method_search_ms"], 86_400_000)
            self.assertEqual(protocol["maximum_summed_search_ms"], 172_800_000)
            self.assertEqual(protocol["resources"]["per_arm_research_memory_bytes"], {
                "single_stream": 16 * 1024**3, "adaptive4": 72 * 1024**3})
            self.assertEqual(protocol["resources"]["adaptive_node_memory_bytes"], 18 * 1024**3)
            self.assertNotIn("aggregate_research_memory_bytes", protocol["resources"])
            self.assertTrue(protocol["fresh_start_no_mathematical_results_imported"])
            frozen = freeze(spec, root / "frozen")
            task = frozen["spec"]["tasks"][0]
            bundled = (root / "frozen/objects" / task["inputs"][task["problem"]]["digest"][7:]).read_text()
            self.assertIn("You have twenty-four hours of campaign time", bundled)
            self.assertNotIn("You have twelve hours of campaign time", bundled)

    def test_per_arm_memory_options_independently_override_shared_default(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for index, overrides, expected in (
                    (0, {"baseline_memory_gib": 16}, (16, 20)),
                    (1, {"adaptive_memory_gib": 72}, (20, 72)),
                    # Only the effective adaptive allowance must divide evenly.
                    (2, {"research_memory_gib": 21, "adaptive_memory_gib": 72}, (21, 72))):
                with self.subTest(overrides=overrides):
                    spec = self.builder.prepare(root / f"plan-{index}", self.repository / "src",
                                                self.runtime, root, **overrides)
                    for arm, aggregate_gib in zip(spec["arms"], expected, strict=True):
                        options = dict(zip(arm["options"][::2], arm["options"][1::2]))
                        self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"],
                                         aggregate_gib * 1024**3)

    def test_large_evidence_and_independent_auth_pools_are_frozen(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline, adaptive = root / "baseline-auth", root / "adaptive-auth"
            baseline.mkdir()
            adaptive.mkdir()
            spec = self.builder.prepare(
                root / "plan", self.repository / "src", self.runtime, root,
                hours=24, retained_mib=2048, retained_entries=100_000,
                retained_file_mib=512, baseline_auth_pool=baseline, adaptive_auth_pool=adaptive)
            validate(spec)
            self.assertEqual(spec["controls"]["native_storage"], {
                "scratch_bytes": 32 * 1024**3, "scratch_entries": 2_000_000,
                "retained_bytes": 2 * 1024**3, "retained_entries": 100_000,
                "retained_file_bytes": 512 * 1024**2})
            for arm, pool in zip(spec["arms"], (baseline, adaptive), strict=True):
                options = dict(zip(arm["options"][::2], arm["options"][1::2]))
                self.assertEqual(options["--codex-auth-pool"], str(pool))
                self.assertNotIn(str(pool), arm["command"]["bindings"])
            frozen = freeze(spec, root / "frozen")
            self.assertEqual(frozen["spec"]["controls"]["native_storage"],
                             spec["controls"]["native_storage"])
            protocol = read_json(root / "plan/protocol.json")
            self.assertEqual(protocol["resources"]["retained_entries"], 100_000)
            self.assertIn("separately authenticated", spec["knowledge"]["description"])

    def test_invalid_evidence_or_shared_auth_configuration_fails_before_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for options in ({"retained_mib": 4097}, {"retained_mib": True},
                            {"retained_entries": 100_001}, {"retained_entries": 0},
                            {"retained_file_mib": 513},
                            {"retained_mib": 128, "retained_file_mib": 256},
                            {"baseline_auth_pool": root},
                            {"baseline_auth_pool": root, "adaptive_auth_pool": root}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    self.builder.prepare(root / "invalid", self.repository / "src", self.runtime,
                                         root, **options)
                self.assertFalse((root / "invalid").exists())

    def test_cli_passes_concurrent_partition_flags_and_prints_concurrent_description(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            argv = ["prepare_run.py", str(root / "plan"), "--source-root", str(self.repository / "src"),
                    "--codex-home", str(root), "--hours", "12", "--adaptive-workers", "4",
                    "--research-memory-gib", "48", "--concurrent",
                    "--baseline-systemd-slice", "proofgraph-baseline.slice",
                    "--adaptive-systemd-slice", "proofgraph-adaptive.slice",
                    "--baseline-cpus", "0-15", "--adaptive-cpus", "16-31"]
            for key, executable in self.runtime.items():
                argv += ["--" + key.replace("_", "-"), str(executable)]
            with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as output:
                self.builder.main()
            self.assertIn("two concurrent trials, 12 hours each; nothing launched", output.getvalue())
            self.assertNotIn("single stream first", output.getvalue())
            self.assertEqual(read_json(root / "plan/protocol.json")["execution_mode"], "concurrent")

    def test_invalid_resource_profiles_rejected_before_plan_creation(self):
        invalid = (
            {"adaptive_workers": 0}, {"adaptive_workers": 5}, {"adaptive_workers": True},
            {"adaptive_workers": 2.0}, {"research_memory_gib": 0}, {"research_memory_gib": True},
            {"research_memory_gib": 20.0}, {"adaptive_workers": 3, "research_memory_gib": 20},
            {"baseline_memory_gib": 0}, {"baseline_memory_gib": True},
            {"baseline_memory_gib": 16.0}, {"adaptive_memory_gib": -1},
            {"adaptive_memory_gib": True}, {"adaptive_memory_gib": 72.0},
            {"adaptive_workers": 4, "adaptive_memory_gib": 71},
            {"host_reserve_gib": -1}, {"host_reserve_gib": 0}, {"host_reserve_gib": True},
            {"scratch_gib": 0}, {"scratch_gib": 65}, {"scratch_gib": True},
            {"scratch_entries": 0}, {"scratch_entries": 10_000_001}, {"scratch_entries": True},
            {"runtime_roots": "/usr/local/lib"}, {"runtime_roots": (Path("relative"),)},
            {"runtime_roots": (Path("/"),)},
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for options in invalid:
                with self.subTest(options=options), self.assertRaises(ValueError):
                    self.builder.prepare(root / "invalid", self.repository / "src", self.runtime, root,
                                         **options)
                self.assertFalse((root / "invalid").exists())
            for runtime_roots in ((root, root), (Path(sys.executable).resolve(),), (root / "absent",)):
                with self.subTest(runtime_roots=runtime_roots), self.assertRaises((ValueError, FileNotFoundError)):
                    self.builder.prepare(root / "invalid", self.repository / "src", self.runtime, root,
                                         runtime_roots=runtime_roots)
                self.assertFalse((root / "invalid").exists())

    def test_cli_passes_aws_profile_and_repeatable_runtime_roots(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            libraries = root / "libraries"
            libraries.mkdir()
            support = root / "support"
            support.mkdir()
            argv = ["prepare_run.py", str(root / "plan"), "--source-root", str(self.repository / "src"),
                    "--codex-home", str(root), "--hours", "12", "--adaptive-workers", "4",
                    "--research-memory-gib", "96", "--host-reserve-gib", "24",
                    "--scratch-gib", "64", "--scratch-entries", "8000000",
                    "--runtime-root", str(libraries), "--runtime-root", str(support)]
            for key, executable in self.runtime.items():
                argv += ["--" + key.replace("_", "-"), str(executable)]
            with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as output:
                self.builder.main()
            spec = read_json(root / "plan/spec.json")
            self.assertEqual(spec["arms"][1]["workers"], 4)
            self.assertEqual(spec["budget"]["worker_time_ms"], 172_800_000)
            self.assertIn("nothing launched", output.getvalue())

    def test_cli_passes_twentyfour_hours_and_asymmetric_memory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            argv = ["prepare_run.py", str(root / "plan"), "--source-root", str(self.repository / "src"),
                    "--codex-home", str(root), "--hours", "24", "--adaptive-workers", "4",
                    "--baseline-memory-gib", "16", "--adaptive-memory-gib", "72",
                    "--host-reserve-gib", "24", "--concurrent",
                    "--baseline-systemd-slice", "proofgraph-baseline.slice",
                    "--adaptive-systemd-slice", "proofgraph-adaptive.slice",
                    "--baseline-cpus", "0-7", "--adaptive-cpus", "8-31"]
            for key, executable in self.runtime.items():
                argv += ["--" + key.replace("_", "-"), str(executable)]
            with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as output:
                self.builder.main()
            self.assertIn("two concurrent trials, 24 hours each; nothing launched", output.getvalue())
            protocol = read_json(root / "plan/protocol.json")
            self.assertEqual(protocol["resources"]["per_arm_research_memory_bytes"], {
                "single_stream": 16 * 1024**3, "adaptive4": 72 * 1024**3})
            self.assertEqual(protocol["maximum_summed_search_ms"], 172_800_000)

    def test_explicit_adaptive_rerun_preserves_inputs_and_prior_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            spec = self.builder.prepare(root / "first-plan", self.repository / "src", self.runtime, root)
            prior = root / "first-experiment"
            record = freeze(spec, prior)
            prior_bytes = (prior / "experiment.json").read_bytes()
            rerun = self.builder.prepare(root / "rerun-plan", self.repository / "src", self.runtime, root,
                                         adaptive_rerun_of=prior)
            self.assertEqual([row["arm"] for row in schedule(rerun)], ["adaptive2"])
            self.assertEqual(rerun["budget"], spec["budget"])
            self.assertEqual(rerun["arms"][0], spec["arms"][1])
            self.assertEqual(rerun["controls"]["native_storage"], {
                "scratch_bytes": 32 * 1024**3, "scratch_entries": 2_000_000,
                "retained_bytes": 512 * 1024**2})
            protocol = read_json(root / "rerun-plan/protocol.json")
            self.assertEqual(protocol["maximum_summed_search_ms"], 21_600_000)
            self.assertEqual(protocol["adaptive_rerun_of"]["experiment_digest"], record["digest"])
            self.assertEqual((prior / "experiment.json").read_bytes(), prior_bytes)
            for name in ("RESEARCH_TASK.md", "total-coloring-obligations.json"):
                self.assertEqual((root / "first-plan/inputs" / name).read_bytes(),
                                 (root / "rerun-plan/inputs" / name).read_bytes())

    def test_historical_rerun_rejects_changed_or_prior_aws_resource_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for options in ({"adaptive_workers": 4}, {"research_memory_gib": 96},
                            {"baseline_memory_gib": 20}, {"adaptive_memory_gib": 20},
                            {"host_reserve_gib": 24}, {"scratch_gib": 64},
                            {"scratch_entries": 8_000_000}, {"runtime_roots": (root,)}):
                with self.subTest(options=options), self.assertRaisesRegex(ValueError, "default resource profile"):
                    self.builder.prepare(root / "invalid", self.repository / "src", self.runtime, root,
                                         adaptive_rerun_of=root / "unread-prior", **options)
                self.assertFalse((root / "invalid").exists())
            aws_spec = self.builder.prepare(root / "aws", self.repository / "src", self.runtime, root,
                                            adaptive_workers=4, research_memory_gib=96)
            freeze(aws_spec, root / "prior")
            with self.assertRaisesRegex(ValueError, "historical adaptive rerun profile"):
                self.builder.prepare(root / "rerun", self.repository / "src", self.runtime, root,
                                     adaptive_rerun_of=root / "prior")

    def test_twelve_hour_pair_has_matched_storage_full_allocations_and_correct_prompt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            previous = self.builder.prepare(root / "six", self.repository / "src", self.runtime, root)
            spec = self.builder.prepare(root / "twelve", self.repository / "src", self.runtime, root, hours=12)
            self.assertEqual([row["arm"] for row in schedule(spec)], ["single_stream", "adaptive2"])
            self.assertEqual(spec["budget"]["wall_time_ms"], 43_200_000)
            self.assertEqual(spec["budget"]["worker_time_ms"], 86_400_000)
            self.assertEqual(spec["controls"]["native_storage"], {
                "scratch_bytes": 32 * 1024**3, "scratch_entries": 2_000_000,
                "retained_bytes": 512 * 1024**2})
            for arm in spec["arms"]:
                self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 43_200_000)
                self.assertIsNone(arm["node_limit"])
            prompt = (root / "twelve/inputs/RESEARCH_TASK.md").read_text()
            self.assertIn("You have twelve hours of campaign time", prompt)
            self.assertNotIn("You have six hours of campaign time", prompt)
            self.assertEqual((root / "six/inputs/total-coloring-obligations.json").read_bytes(),
                             (root / "twelve/inputs/total-coloring-obligations.json").read_bytes())
            self.assertEqual((root / "six/evaluation/heldout-obligations.json").read_bytes(),
                             (root / "twelve/evaluation/heldout-obligations.json").read_bytes())
            self.assertEqual(previous["tasks"][0]["obligations"], spec["tasks"][0]["obligations"])
            protocol = read_json(root / "twelve/protocol.json")
            self.assertEqual(protocol["maximum_summed_search_ms"], 86_400_000)
            self.assertIsNone(protocol["adaptive_rerun_of"])
            self.assertTrue(protocol["fresh_start_no_mathematical_results_imported"])
            frozen = freeze(spec, root / "frozen")
            task = frozen["spec"]["tasks"][0]
            bundled = (root / "frozen/objects" / task["inputs"][task["problem"]]["digest"][7:]).read_text()
            self.assertIn("You have twelve hours of campaign time", bundled)

    def test_unsupported_hours_rejected_before_plan_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for hours in (True, 0, 6.0, 48):
                with self.subTest(hours=hours), self.assertRaisesRegex(ValueError, "campaign hours"):
                    self.builder.prepare(root / "invalid", self.repository / "src", self.runtime, root, hours=hours)
            self.assertFalse((root / "invalid").exists())


if __name__ == "__main__":
    unittest.main()
