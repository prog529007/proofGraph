"""Model-free checks for the approved development pilot recipe and contracts."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.experiment_adapters import allocation, producer_argv
from proofgraph_research.experiment_runner import schedule
from proofgraph_research.experiment_spec import read_json, validate
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_research.adaptive_codex import ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES


REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "pilot_2026_09_20_build", REPO / "benchmarks" / "pilot_2026_09_20" / "build.py")
assert SPEC is not None and SPEC.loader is not None
PILOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PILOT)


class DevelopmentPilotTests(unittest.TestCase):
    def test_task_identity_is_reproducible_and_never_depends_on_a_solver(self):
        first = PILOT.task_payloads()
        self.assertEqual(first, PILOT.task_payloads())
        self.assertEqual([item["id"] for item in first],
                         ["spider43", "spider47", "cubic46", "cubic62"])
        # Pin generated graph identities so a change to the random recipe cannot
        # silently replace the targets of a previously named pilot.
        self.assertEqual([item["provenance"]["graph_payload_digest"] for item in first], [
            "sha256:aed6b7bcd2dcef5b58b796d61d0df98e27544d543428f1f65662adaf695214fa",
            "sha256:97e05f7113f557ec49aac5ad3480242bfc22a2da14a0948f800b9c5656a2d032",
            "sha256:6240602b22625ababe5bb50259a407126f10e70a952c5e74145736436f68cb09",
            "sha256:d38bf5579fa606417b0382013b846c9b44d351da8829593f4d0a3482abec4c0d",
        ])

    def test_spider_graphs_and_exact_certificate_contracts_match(self):
        for task in PILOT.task_payloads()[:2]:
            files = task["files"]
            instance = SixArmSpiderInstance.from_dict(files["spider-obligations.json"]["root"])
            graph = SimpleGraph.from_dict(files["graph.json"])
            self.assertEqual(graph, spider_graph(instance))
            self.assertEqual(instance.edge_count, int(task["id"].removeprefix("spider")))
            self.assertIn(instance.payload_digest, files["problem.txt"])
            self.assertIn(graph.payload_digest, files["problem.txt"])
            self.assertIn("no trailing newline", files["problem.txt"])
            self.assertNotIn("certificate.json", files)
            self.assertEqual(set(files), {"problem.txt", "graph.json", "spider-obligations.json"})

    def test_cubic_targets_are_simple_connected_regular_and_meet_fixed_girth(self):
        for task in PILOT.task_payloads()[2:]:
            files = task["files"]
            graph = SimpleGraph.from_dict(files["cubic-obligations.json"]["root"])
            self.assertEqual(graph.to_dict(), files["graph.json"])
            degree = [0] * graph.vertex_count
            for left, right in graph.edges:
                degree[left] += 1
                degree[right] += 1
            self.assertEqual(set(degree), {3})
            connected, girth = PILOT.graph_properties(graph)
            self.assertTrue(connected)
            self.assertGreaterEqual(girth, task["provenance"]["minimum_girth"])
            self.assertEqual(len(graph.edges), 3 * graph.vertex_count // 2)
            self.assertIn(graph.payload_digest, files["problem.txt"])
            self.assertIn("simple-graph-lexicographic-edges-g-r-b-v1", files["problem.txt"])
            self.assertEqual(set(files), {"problem.txt", "graph.json", "cubic-obligations.json"})

    def test_every_task_saves_certificate_under_the_retained_work_directory(self):
        for task in PILOT.task_payloads():
            question = task["files"]["problem.txt"]
            self.assertIn("Path('work').mkdir(exist_ok=True)", question)
            self.assertIn("Path('work/certificate.json').write_bytes", question)
            self.assertIn("already work/", question)
            self.assertIn("not retained", question)
            self.assertNotIn("Path('certificate.json').write_bytes", question)

    def test_spec_has_sixteen_trials_and_equal_worker_reservations(self):
        # A real executable supplies deterministic file identities; no command
        # below is executed and no authentication or model access is needed.
        executable = Path(sys.executable).resolve()
        runtime = {name: executable for name in
                   ("python", "codex", "bubblewrap", "shell", "lean", "cadical")}
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            destination = base / "pilot"
            spec = PILOT.build_spec(destination, REPO / "src", runtime, base)
            validate(spec)
            self.assertEqual(read_json(destination / "spec.json"), spec)
            self.assertEqual(len(schedule(spec)), 16)
            self.assertEqual(spec["knowledge"]["network"], "open")
            self.assertEqual(spec["budget"]["checker_time_ms"], 120_000)
            self.assertEqual(spec["budget"]["output_bytes"], 64 * 1024**2)
            self.assertTrue(read_json(destination / "task-provenance.json")["development_only"])
            self.assertEqual({arm["model"] for arm in spec["arms"]},
                             {ADAPTIVE_MODEL_PROFILES[ADAPTIVE_DEFAULT_MODEL_PROFILE][1]})
            for arm in spec["arms"]:
                allowance = allocation(arm, spec["budget"])
                self.assertEqual(allowance["reserved_worker_time_ms"], 3_600_000)
                self.assertEqual(allowance["instances"] * allowance["slots_per_instance"], arm["workers"])
                self.assertLessEqual(arm["workers"], 2)
                options = arm["options"]
                self.assertEqual(options[options.index("--node-memory-bytes") + 1], str(8 * PILOT.GIB))
                self.assertEqual(options[options.index("--host-memory-reserve-bytes") + 1], str(4 * PILOT.GIB))
                self.assertEqual("--node-wall-time-ms" in options, arm["adapter"] == "adaptive")
                request = {"inputs": str(base), "artifacts": str(base / "artifacts"),
                           "allocation": allowance, "network": "open", "output_bytes": 64 * 1024**2}
                argv = producer_argv(arm, spec["tasks"][0], base / "request.json", request)
                self.assertEqual(argv.count("--node-wall-time-ms"), 1)
                expected_node_ms = 900_000 if arm["adapter"] == "adaptive" else allowance["instance_wall_time_ms"]
                self.assertEqual(argv[argv.index("--node-wall-time-ms") + 1], str(expected_node_ms))
            for task in spec["tasks"]:
                self.assertEqual(task["obligations"], ["root"])
                for path in Path(task["inputs"]).glob("*.json"):
                    self.assertEqual(path.read_bytes(), canonical_json_bytes(read_json(path)))
            with self.assertRaises(FileExistsError):
                PILOT.build_spec(destination, REPO / "src", runtime, base)


if __name__ == "__main__":
    unittest.main()
