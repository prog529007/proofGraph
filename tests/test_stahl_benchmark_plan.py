"""Offline checks of the prospective paired study's mathematical/resource boundary."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.adaptive_codex import ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES
from proofgraph_research.experiment_adapters import allocation, producer_argv
from proofgraph_research.experiment_spec import freeze, read_json, validate, write_new


REPOSITORY = Path(__file__).resolve().parents[1]
PACKAGE = REPOSITORY / "benchmarks/stahl_k4_2026_10_03"


def load_module(name):
    loader = importlib.util.spec_from_file_location(f"stahl_benchmark_{name}", PACKAGE / f"{name}.py")
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


BUILD = load_module("build")
PREPARE = load_module("prepare_run")


class StahlBenchmarkPlanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        executable = Path(sys.executable).resolve()
        self.runtime = {name: executable for name in ("python", "codex", "bubblewrap", "shell", "lean", "cadical")}

    def prepare(self, name="plan", **options):
        options.setdefault("lrat_check", Path(sys.executable))
        return PREPARE.prepare(self.root / name, REPOSITORY / "src", self.runtime, self.root, **options)

    def test_initial_graph_is_the_full_canonical_kneser_graph(self):
        graph = BUILD.graph()
        self.assertEqual(len(graph["vertices"]), 330)
        self.assertEqual(len(graph["edges"]), 5775)
        self.assertEqual(graph["vertices"], sorted(graph["vertices"]))
        self.assertEqual(graph["vertices"][0], [1, 2, 3, 4])
        self.assertEqual(graph["vertices"][-1], [8, 9, 10, 11])
        degree = [0] * 330
        for left, right in graph["edges"]:
            self.assertFalse(set(graph["vertices"][left]) & set(graph["vertices"][right]))
            degree[left] += 1
            degree[right] += 1
        self.assertEqual(set(degree), {35})
        self.assertEqual(BUILD.public_files(), BUILD.public_files())

    def test_obligations_are_alternative_mathematical_outcomes(self):
        scopes = BUILD.obligations()
        self.assertEqual(scopes["lower125"], {
            "n": 11, "k": 4, "multiplicity": 45, "palette_size": 124, "kind": "uncolorable"})
        self.assertEqual(scopes["lower126"]["palette_size"], 125)
        self.assertEqual(scopes["counterexample125"]["palette_size"], 125)
        self.assertEqual({scopes[name]["kind"] for name in ("lower126", "counterexample125")},
                         {"colorable", "uncolorable"})
        spec = self.prepare()
        self.assertEqual(spec["tasks"][0]["obligations"], sorted(scopes))
        protocol = read_json(self.root / "plan/protocol.json")
        self.assertFalse(protocol["all_obligations_success_is_meaningful"])
        self.assertFalse(protocol["same_inference_budget"])
        self.assertFalse(protocol["raw_codex_control"])

    def test_source_freeze_manifest_matches_exact_public_bytes_and_protocol(self):
        manifest = read_json(PACKAGE / "FREEZE.json")
        self.assertEqual(manifest["public_packet_24hour_digests"], {
            name: sha256_digest(payload) for name, payload in BUILD.public_files().items()})
        self.assertEqual(manifest["protocol"]["model_profile"], ADAPTIVE_DEFAULT_MODEL_PROFILE)
        self.assertEqual(manifest["protocol"]["research_wall_time_ms_per_method"], 86_400_000)
        self.assertEqual(manifest["computational_lrat"]["generated_source_digest"],
                         sha256_digest(BUILD.checker_source()))
        self.assertFalse(manifest["protocol"]["equal_or_hard_capped_model_inference"])
        self.assertFalse(manifest["computational_lrat"]["formal_kernel_theorem"])

    def test_equal_full_day_and_aggregate_local_memory_with_different_concurrency(self):
        spec = self.prepare()
        validate(spec)
        self.assertEqual(spec["knowledge"]["network"], "open")
        self.assertIsNone(spec["controls"]["admission_budget"])
        self.assertEqual(spec["budget"]["wall_time_ms"], 86_400_000)
        self.assertEqual(spec["budget"]["checker_time_ms"], 900_000)
        self.assertEqual([arm["workers"] for arm in spec["arms"]], [1, 4])
        for arm in spec["arms"]:
            self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 86_400_000)
            self.assertIsNone(arm["node_limit"])
            options = dict(zip(arm["options"][::2], arm["options"][1::2]))
            self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"], 48 * 1024**3)
            self.assertEqual(options["--node-swap-bytes"], "0")
            self.assertEqual(options["--large-evidence-file-bytes"], str(512 * 1024**2))
            self.assertEqual(options["--large-evidence-total-bytes"], str(2 * 1024**3))
            self.assertEqual(options["--model-profile"], ADAPTIVE_DEFAULT_MODEL_PROFILE)
            self.assertEqual(arm["model"], ADAPTIVE_MODEL_PROFILES[ADAPTIVE_DEFAULT_MODEL_PROFILE][1])
            request = {"inputs": str(self.root / "plan/inputs"), "artifacts": str(self.root / "artifacts"),
                       "network": "open", "output_bytes": 64 * 1024**2,
                       "allocation": allocation(arm, spec["budget"])}
            argv = producer_argv(arm, spec["tasks"][0], self.root / "request.json", request)
            self.assertEqual(argv[argv.index("--node-wall-time-ms") + 1], "5400000")
            self.assertEqual(argv[argv.index("--max-nodes") + 1], "unlimited")
            self.assertEqual(argv[argv.index("--max-depth") + 1], "unlimited")
        self.assertEqual(spec["arms"][0]["adapter"], "adaptive-stream")
        self.assertEqual(spec["controls"]["native_storage"], {
            "scratch_bytes": 64 * 1024**3, "scratch_entries": 8_000_000,
            "retained_bytes": 32 * 1024**3, "retained_entries": 100_000,
            "retained_file_bytes": 512 * 1024**2})

    def test_sequential_smaller_host_retains_matched_capacity_and_same_mathematics(self):
        concurrent = self.prepare("large")
        sequential = self.prepare("small", execution_mode="sequential", research_memory_gib=32,
                                  host_reserve_gib=16, baseline_cpus="0-13", adaptive_cpus="0-13")
        self.assertEqual(read_json(self.root / "small/protocol.json")["execution_mode"], "sequential")
        self.assertEqual(BUILD.public_files(), {
            path.name: path.read_bytes() for path in (self.root / "small/inputs").iterdir()})
        for arm in sequential["arms"]:
            options = dict(zip(arm["options"][::2], arm["options"][1::2]))
            self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"], 32 * 1024**3)
        self.assertEqual(concurrent["tasks"][0]["obligations"], sequential["tasks"][0]["obligations"])

    def test_unequal_or_overlapping_concurrent_partitions_fail_before_creating_plan(self):
        for index, options in enumerate((
                {"adaptive_cpus": "13-26"}, {"adaptive_cpus": "14-26"},
                {"baseline_cpus": "01-14"}, {"adaptive_cpus": "14-14"},
                {"research_memory_gib": 47}, {"model_profile": "unsupported"},
                {"baseline_systemd_slice": "other.service"},
                {"adaptive_systemd_slice": "proofgraph-stahl-control.slice"},
                {"baseline_auth_pool": self.root}, {"hours": True}, {"lrat_check": None})):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.prepare(f"invalid-{index}", **options)
            self.assertFalse((self.root / f"invalid-{index}").exists())

    def test_inputs_and_checker_are_frozen_without_credentials_or_answers(self):
        control, adaptive = self.root / "control-pool", self.root / "adaptive-pool"
        control.mkdir()
        adaptive.mkdir()
        spec = self.prepare(baseline_auth_pool=control, adaptive_auth_pool=adaptive,
                            lrat_check=Path(sys.executable))
        frozen = freeze(spec, self.root / "frozen")
        task = frozen["spec"]["tasks"][0]
        self.assertEqual(task["checker"]["env"]["PROOFGRAPH_STAHL_LRAT_CHECK"], str(Path(sys.executable).resolve()))
        self.assertIn(str(Path(sys.executable).resolve()), task["checker"]["bindings"])
        self.assertFalse(any("auth" in path for path in task["inputs"]))
        self.assertEqual(set(task["inputs"]), set(BUILD.public_files()) | {"proofgraph-experiment-task.md"})
        protocol = read_json(self.root / "plan/protocol.json")
        for name, expected in protocol["input_digests"].items():
            self.assertEqual(sha256_digest((self.root / "plan/inputs" / name).read_bytes()), expected)
        with self.assertRaises(FileExistsError):
            self.prepare()

    def test_build_metadata_and_declared_partitions_are_bound_into_experiment(self):
        executable = Path(sys.executable).resolve()
        metadata = self.root / "lrat-build.json"
        build = {"profile": "stahl-full-lrat-text-v1", "authority": "benchmark-computational-replay-only",
                 "binary_digest": sha256_digest(executable.read_bytes()), "compiler_version": "offline fixture",
                 "generated_source_digest": sha256_digest(BUILD.public_files()["stahl_lrat_checker.c"])}
        write_new(metadata, build)
        spec = self.prepare("with-build", lrat_metadata=metadata)
        frozen = freeze(spec, self.root / "frozen-build")
        self.assertIn(str(metadata), frozen["spec"]["tasks"][0]["checker"]["bindings"])
        self.assertIn("lrat-checker-build.json", frozen["spec"]["tasks"][0]["inputs"])
        self.assertTrue(read_json(self.root / "with-build/protocol.json")["lrat_build_metadata_supplied"])
        alternate = self.prepare("different-cpus", baseline_cpus="2-15", adaptive_cpus="16-29",
                                 lrat_metadata=metadata)
        other = freeze(alternate, self.root / "other-frozen")
        self.assertNotEqual(other["digest"], frozen["digest"])
        bad = self.root / "bad-build.json"
        write_new(bad, {**build, "binary_digest": "sha256:" + "0" * 64})
        with self.assertRaises(ValueError):
            self.prepare("bad-build", lrat_metadata=bad)
        self.assertFalse((self.root / "bad-build").exists())

    def test_public_checker_source_matches_generated_profile_and_compile_recipe(self):
        profile = load_module("lrat_profile")
        expected = profile.derive_source((REPOSITORY / "sat_lrat_c/checker.c").read_bytes())
        files = BUILD.public_files()
        self.assertEqual(files["stahl_lrat_checker.c"], expected)
        self.assertIn(b'#define PROFILE_NAME "stahl-full-lrat-text-v1"', expected)
        provenance = json.loads(files["provenance.json"])
        self.assertEqual(provenance["lrat_checker_source_digest"], sha256_digest(expected))
        self.assertEqual(provenance["lrat_checker_profile"], profile.PROFILE_NAME)
        self.assertIn(b"cc -std=c11 -O2 stahl_lrat_checker.c", files["acceptance.md"])
        self.assertIn(b"timeout 900s", files["acceptance.md"])
        metadata = self.root / "wrong-source-build.json"
        write_new(metadata, {"profile": profile.PROFILE_NAME, "authority": "benchmark-computational-replay-only",
                             "binary_digest": sha256_digest(Path(sys.executable).read_bytes()),
                             "generated_source_digest": "sha256:" + "0" * 64})
        with self.assertRaisesRegex(ValueError, "exact public checker source"):
            self.prepare("wrong-source", lrat_metadata=metadata)
        self.assertFalse((self.root / "wrong-source").exists())


if __name__ == "__main__":
    unittest.main()
