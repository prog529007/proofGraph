"""Offline math-witness and next-pair protocol tests; no model/cloud use."""

import importlib.util
from itertools import combinations
import json
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph_research.experiment_adapters import allocation, producer_argv
from proofgraph_research.experiment_spec import freeze, inventory, read_json, write_new
from proofgraph_research.general_discovery_checker import evaluate
from proofgraph_research.general_graph_witness import FAMILIES, PROFILE, check, parse

REPO = Path(__file__).resolve().parents[1]


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PREPARE = load(REPO / "benchmarks/general_discovery_2026_10_06/prepare_run.py")
QUALIFY = load(REPO / "tools/run_campaign_qualification.py")


def witness(family, n, edges, **fields):
    return {"profile": PROFILE, "family": family, "vertex_count": n,
            "edges": [list(e) for e in edges], **fields}


class GeneralWitnessTests(unittest.TestCase):
    def test_fan_raspaud_checks_triple_not_pairwise_intersection(self):
        value = witness("fan_raspaud", 4, combinations(range(4), 2),
                        matchings=[[0, 5], [0, 5], [1, 4]])
        receipt = check(value)
        self.assertEqual(receipt["status"], "checked")
        self.assertFalse(receipt["universal_theorem_proved"])
        self.assertFalse(receipt["novelty_assessed"])
        value["matchings"][2] = [0, 5]
        with self.assertRaisesRegex(ValueError, "triple intersection"):
            check(value)
        value["matchings"][2] = [0, 1]
        with self.assertRaisesRegex(ValueError, "not perfect"):
            check(value)

    def test_fan_input_must_be_cubic_and_bridgeless(self):
        with self.assertRaisesRegex(ValueError, "not cubic"):
            check(witness("fan_raspaud", 2, [(0, 1)], matchings=[[0]] * 3))
        edges = [(u, v) for u, v in combinations(range(4), 2) if (u, v) != (0, 1)]
        edges += [(0, 4), (1, 4)]
        edges += [(u + 5, v + 5) for u, v in edges.copy()]
        edges += [(4, 9)]
        with self.assertRaisesRegex(ValueError, "bridge"):
            check(witness("fan_raspaud", 10, edges, matchings=[[], [], []]))

    def test_linear_partition_checks_cycles_degrees_and_all_edges(self):
        k4 = witness("linear_arboricity", 4, combinations(range(4), 2),
                     forests=[[0, 3, 5], [1, 2, 4]])
        self.assertEqual(check(k4)["status"], "checked")
        for forests, reason in (([[0, 1, 2], [3, 4, 5]], "degree"),
                                ([[0, 1, 3], [2, 4, 5]], "cycle"),
                                ([[0, 3], [1, 2, 4]], "incomplete"),
                                ([[0, 3, 5], [0, 1, 2, 4]], "overlap"),
                                ([[0, 3, 5], [1, 2], [4]], "too many")):
            with self.subTest(forests=forests), self.assertRaisesRegex(ValueError, reason):
                check({**k4, "forests": forests})
        self.assertEqual(check(witness("linear_arboricity", 0, [], forests=[]))["status"], "checked")

    def test_tuza_uses_edge_covers_and_does_not_require_optimal_packing(self):
        k4 = witness("tuza", 4, combinations(range(4), 2), packing=[[0, 1, 2]], cover=[0, 5])
        self.assertEqual(check(k4)["status"], "checked")
        for fields, reason in (({"cover": [0]}, "misses"), ({"cover": [0, 1, 2]}, "twice"),
                               ({"packing": [[0, 1, 2], [0, 1, 3]]}, "share")):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, reason):
                check({**k4, **fields})
        self.assertEqual(check(witness("tuza", 4, [(0, 1), (1, 2), (2, 3)], packing=[], cover=[]))["status"], "checked")

    def test_strict_encoding_and_small_known_graphs(self):
        base = witness("tuza", 3, [(0, 1), (0, 2), (1, 2)], packing=[[0, 1, 2]], cover=[0])
        for change in ({"vertex_count": True}, {"vertex_count": 257}, {"edges": [[0, 0]]},
                       {"edges": [[0, 1], [0, 1]]}, {"edges": [[0, 1], [0, 2], [1, 3]]},
                       {"cover": [True]}, {"cover": [0, 0]}, {"unknown": 1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check({**base, **change})
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse(b'{"profile": "x", "profile": "y"}')
        # Exhaust all graphs on four vertices: a greedy edge-disjoint triangle
        # packing and the union of two chosen edges per triangle are NOT always
        # a cover; compare the checker directly to exhaustive triangle coverage.
        universe = list(combinations(range(4), 2))
        for mask in range(64):
            edges = [e for i, e in enumerate(universe) if mask >> i & 1]
            triangles = [t for t in combinations(range(4), 3)
                         if all(e in edges for e in combinations(t, 2))]
            packing = [list(triangles[0])] if triangles else []
            for cover in combinations(range(len(edges)), min(2, len(edges))):
                expected = len(cover) <= 2 * len(packing) and all(
                    any(edges[i] in tuple(combinations(t, 2)) for i in cover) for t in triangles)
                value = witness("tuza", 4, edges, packing=packing, cover=list(cover))
                if expected:
                    self.assertEqual(check(value)["status"], "checked")
                else:
                    with self.assertRaises(ValueError):
                        check(value)


class GeneralPlanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.pools = [self.root / "control", self.root / "adaptive"]
        for pool in self.pools:
            (pool / "slot-00").mkdir(parents=True)
            (pool / "slot-00/auth.json").write_text("INVALID PRIVATE TOKEN MUST NOT BE READ OR COPIED")
        self.runtime = {name: Path(sys.executable).resolve() for name in PREPARE.RUNTIME_NAMES}

    def prepare(self, problem="fan_raspaud", **options):
        defaults = dict(problem=problem, baseline_auth_pool=self.pools[0], adaptive_auth_pool=self.pools[1],
                        baseline_cpus="0-6,16-22", adaptive_cpus="7-13,23-29")
        defaults.update(options)
        return PREPARE.prepare(self.root / problem, REPO / "src", self.runtime, **defaults)

    def test_all_three_freeze_same_model_budgets_inputs_and_exact_target(self):
        for problem in FAMILIES:
            spec = self.prepare(problem)
            frozen = freeze(spec, self.root / (problem + "-frozen"))
            self.assertEqual(frozen["spec"]["tasks"][0]["inputs"]["problem.txt"]["size"],
                             len(PREPARE.public_files(problem)["problem.txt"]))
            for arm in spec["arms"]:
                self.assertEqual(arm["model"], "gpt-6-astra")
                options = dict(zip(arm["options"][::2], arm["options"][1::2]))
                self.assertEqual(options["--model-profile"], "gpt-6-astra-xhigh")
                self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"], 48 * 1024**3)
                self.assertEqual(options["--node-processes"], "2048")
                request = {"inputs": str(self.root / problem / "inputs"), "artifacts": str(self.root / "artifacts"),
                           "network": "open", "output_bytes": 64 * 1024**2,
                           "allocation": allocation(arm, spec["budget"])}
                argv = producer_argv(arm, spec["tasks"][0], self.root / "request.json", request)
                for flag in ("--max-nodes", "--max-depth"):
                    self.assertEqual(argv[argv.index(flag) + 1], "unlimited")
                self.assertEqual(request["allocation"]["instance_wall_time_ms"], 86_400_000)
            protocol = read_json(self.root / problem / "protocol.json")
            self.assertEqual(protocol["disk"]["required_free_bytes"], 336 * 1024**3)
            self.assertFalse(protocol["host_qualified"])
            self.assertFalse(protocol["raw_codex_control"])
            self.assertEqual(protocol["prior_problem_family_exposure"], problem == "tuza")
            self.assertEqual(spec["arms"][0]["adapter"], "adaptive-stream")

    def test_bad_resources_fail_before_destination_is_created(self):
        for options in ({"adaptive_cpus": "0-6,16-22"}, {"research_memory_gib": 47},
                        {"baseline_cpus": "0-7", "adaptive_cpus": "8-27"},
                        {"wall_hours": True}, {"wall_hours": 1}, {"wall_hours": 43},
                        {"comparison": "unreported"},
                        {"baseline_cpus": "0,0"}, {"adaptive_auth_pool": self.pools[0]},
                        {"baseline_systemd_slice": "bad.service"}, {"host_reserve_gib": True},
                        {"runtime_roots": [Path("/")]}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.prepare(**options)
            self.assertFalse((self.root / "fan_raspaud").exists())

    def test_eight_sol_workers_keep_the_full_wall_allocation(self):
        spec = self.prepare(adaptive_workers=8, model_profile="gpt-6.1-sol-xhigh", research_memory_gib=80,
                            wall_hours=6, comparison="systems", baseline_cpus="0-7", adaptive_cpus="8-27")
        arm = spec["arms"][1]
        self.assertEqual(arm["workers"], 8)
        self.assertEqual(arm["model"], "gpt-6.1-sol")
        self.assertEqual(spec["budget"]["worker_time_ms"], 8 * 6 * 3_600_000)
        self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 6 * 3_600_000)
        options = dict(zip(arm["options"][::2], arm["options"][1::2]))
        self.assertEqual(int(options["--node-memory-bytes"]), 10 * 1024**3)

    def test_eight_worker_systems_pair_fits_the_121_gib_host(self):
        spec = self.prepare(adaptive_workers=8, model_profile="gpt-6.1-sol-xhigh",
                            baseline_memory_gib=24, adaptive_memory_gib=80, host_reserve_gib=16,
                            comparison="systems", baseline_cpus="0-7", adaptive_cpus="8-27")
        totals = []
        for arm in spec["arms"]:
            options = dict(zip(arm["options"][::2], arm["options"][1::2]))
            totals.append(int(options["--node-memory-bytes"]) * arm["workers"])
        self.assertEqual(totals, [24 * 1024**3, 80 * 1024**3])
        self.assertLess(sum(totals) + 16 * 1024**3, 121 * 1024**3)
        protocol = read_json(self.root / "fan_raspaud/protocol.json")
        self.assertFalse(protocol["ram_equalized"])
        self.assertEqual(protocol["aggregate_ram_bytes"], totals)

    def test_30_hour_asymmetric_systems_pair_preserves_both_full_allocations(self):
        spec = self.prepare(wall_hours=30, comparison="systems",
                            baseline_cpus="0-7", adaptive_cpus="8-27")
        freeze(spec, self.root / "frozen")
        self.assertEqual(spec["comparison"], "systems")
        self.assertEqual(spec["budget"]["worker_time_ms"], 4 * 108_000_000)
        self.assertIn("unequal CPU ceilings (control 8, adaptive 20 vCPUs)",
                      spec["knowledge"]["description"])
        text = (self.root / "fan_raspaud/inputs/problem.txt").read_text()
        self.assertIn("30-hour campaign", text)
        self.assertNotIn("24-hour campaign", text)
        protocol = read_json(self.root / "fan_raspaud/protocol.json")
        self.assertEqual(protocol["allocation_ms"], 108_000_000)
        self.assertFalse(protocol["cpu_equalized"])
        self.assertEqual(protocol["cpu_counts"], [8, 20])
        for arm, threads in zip(spec["arms"], (8, 5)):
            self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 108_000_000)
            options = dict(zip(arm["options"][::2], arm["options"][1::2]))
            self.assertEqual(options["--node-tool-threads"], str(threads))
            self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"], 48 * 1024**3)

    def test_systems_comparison_still_rejects_overlapping_cpus(self):
        with self.assertRaisesRegex(ValueError, "disjoint"):
            self.prepare(comparison="systems", baseline_cpus="0-7", adaptive_cpus="7-26")
        self.assertFalse((self.root / "fan_raspaud").exists())

    def test_finite_checker_cannot_promote_witness_or_prose_to_theorem(self):
        self.prepare("tuza")
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        value = witness("tuza", 3, [(0, 1), (0, 2), (1, 2)], packing=[[0, 1, 2]], cover=[0])
        for name in ("witness.json", "duplicate.json"):
            write_new(artifacts / name, value)
        write_new(artifacts / "false-proof.json", {"claim": "I proved Tuza for all graphs"})
        request = {"inputs": str(self.root / "tuza/inputs"), "artifacts": str(artifacts),
                   "artifact_inventory": inventory(artifacts), "obligations": ["general_progress", "root_theorem"],
                   "result": str(self.root / "result.json")}
        verdict = evaluate(request)
        self.assertEqual({v["status"] for v in verdict["obligations"].values()}, {"unproved"})
        evidence = read_json(self.root / "finite-evidence.json")["evidence"]
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["status"], "checked")

    def test_qualification_needs_editorial_and_known_answer_not_merely_exit_zero(self):
        root = self.root / "qual"
        (root / "synthesis").mkdir(parents=True)
        status = {"status": "finalized", "terminal_nodes": 2, "deadline_synthesis": {
            "editorial_complete": True, "evidence_inventory_exported": True,
            "accumulator_explorations": ["accumulator-1"]}}
        (root / "status.json").write_text(json.dumps(status))
        findings = {"coverage": {"status_counts": {"progress": 2}}, "accumulator_results": [{
            "exploration_digest": "accumulator-1", "disposition": "progress",
            "packet": {"summary": "Known answers checked"}}], "synthesis_result": {
            "outputs": [{"text": json.dumps(QUALIFY.KNOWN)}]}}
        (root / "synthesis/findings.json").write_text(json.dumps(findings))
        self.assertTrue(QUALIFY.assess(root, 0)["passed"])
        findings["accumulator_results"][0]["packet"] = None
        (root / "synthesis/findings.json").write_text(json.dumps(findings))
        self.assertFalse(QUALIFY.assess(root, 0)["passed"])
        findings["accumulator_results"][0]["packet"] = {"summary": "Known answers checked"}
        findings["synthesis_result"]["late_accumulator_terminals"] = ["late-1"]
        (root / "synthesis/findings.json").write_text(json.dumps(findings))
        self.assertFalse(QUALIFY.assess(root, 0)["passed"])
        findings["synthesis_result"].pop("late_accumulator_terminals")
        (root / "synthesis/findings.json").write_text(json.dumps(findings))
        status["deadline_synthesis"]["editorial_complete"] = False
        (root / "status.json").write_text(json.dumps(status))
        self.assertFalse(QUALIFY.assess(root, 0)["passed"])


if __name__ == "__main__":
    unittest.main()
