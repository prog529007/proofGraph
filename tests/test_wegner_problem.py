from __future__ import annotations

from copy import deepcopy
import io
from itertools import combinations, permutations, product
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_spec import ExperimentError, snapshot_file
from proofgraph_research.wegner_experiment_checker import evaluate
from proofgraph_research.wegner_problem import (
    EXTENSION_PROFILE, GREEDY_PROFILE, RATIONAL_PROFILE, MAX_INTEGER,
    check_certificate, main, parse_certificate, parse_graph, square_edges,
)


PATH3 = {"vertex_count": 3, "edges": [[0, 1], [1, 2]]}


def greedy():
    return {"profile": GREEDY_PROFILE, "source_graph": deepcopy(PATH3),
            "vertices": [0, 2], "list_lower_bounds": [2, 1], "deletion_order": [0, 2]}


def extension():
    return {"profile": EXTENSION_PROFILE, "source_graph": deepcopy(PATH3),
            "vertices": [1], "palette_size": 3, "boundary_colors": [0, None, 1],
            "vertex_colors": [0, 2, 1]}


def rational():
    return {"profile": RATIONAL_PROFILE, "system": {"variable_count": 1,
            "constraints": [{"coefficients": [[3, 1]], "relation": "=", "bound": [1, 1]},
                            {"coefficients": [[1, 1]], "relation": ">=", "bound": [0, 1]}]},
            "solution": [[1, 3]]}


class WegnerFiniteCertificateTests(unittest.TestCase):
    def test_original_square_retains_paths_through_unselected_vertices(self):
        self.assertEqual(square_edges(PATH3, [0, 2]), ((0, 2),))
        self.assertEqual(square_edges(PATH3), ((0, 1), (0, 2), (1, 2)))
        report = check_certificate(greedy())
        self.assertEqual(report["status"], "checked")
        self.assertEqual(report["details"]["remaining_conflict_degrees"], [1, 0])
        self.assertEqual(report["details"]["conflict_edges"], [[0, 2]])
        self.assertIn("Every list assignment", report["claim_scope"])
        self.assertFalse(report["details"]["bounds_for_all_planar_exteriors_checked"])
        self.assertFalse(report["planarity_checked"])
        self.assertFalse(report["universal_11_proved"])
        self.assertFalse(report["novelty_assessed"])

    def test_greedy_requires_strict_bound_and_correct_deletion_order(self):
        for changes in ({"list_lower_bounds": [1, 1]}, {"deletion_order": [2, 0]},
                        {"deletion_order": [0, 0]}, {"deletion_order": [0]},
                        {"vertices": [0, 0]}, {"list_lower_bounds": [2]},
                        {"list_lower_bounds": [2, 0]}, {"list_lower_bounds": [True, 1]},
                        {"list_lower_bounds": [2.0, 1]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check_certificate({**greedy(), **changes})

    def test_accepted_greedy_bounds_extend_every_small_actual_list_assignment(self):
        # Independent finite regression of the reverse-order quantifier. This
        # is a test, not a replacement for the general greedy argument.
        possible_edges = list(combinations(range(3), 2))
        palette = {0, 1, 2}
        for graph_mask in range(8):
            graph = {"vertex_count": 3, "edges": [list(edge) for bit, edge in enumerate(possible_edges)
                                                  if graph_mask & (1 << bit)]}
            edges = square_edges(graph)
            for order in permutations(range(3)):
                bounds = [0] * 3
                remaining = set(range(3))
                for vertex in order:
                    bounds[vertex] = 1 + sum(vertex in edge and set(edge) <= remaining for edge in edges)
                    remaining.remove(vertex)
                candidate = {"profile": GREEDY_PROFILE, "source_graph": graph, "vertices": [0, 1, 2],
                             "list_lower_bounds": bounds, "deletion_order": list(order)}
                self.assertEqual(check_certificate(candidate)["status"], "checked")
                lists = [[set(items) for size in range(bound, 4) for items in combinations(palette, size)]
                         for bound in bounds]
                for assignment in product(*lists):
                    self.assertTrue(any(all(colors[u] != colors[v] for u, v in edges)
                                        for colors in product(*assignment)))

    def test_graph_parser_rejects_bool_duplicates_loops_and_degree_five(self):
        for graph in ({"vertex_count": True, "edges": []},
                      {"vertex_count": 3, "edges": [[0, 1], [0, 1]]},
                      {"vertex_count": 3, "edges": [[1, 1]]},
                      {"vertex_count": 3, "edges": [[1, 0]]},
                      {"vertex_count": 3, "edges": [[0, True]]},
                      {"vertex_count": 3, "edges": [[0, 3]]},
                      {"vertex_count": 3, "edges": [[0.0, 1]]},
                      {"vertex_count": 257, "edges": []},
                      {"vertex_count": 6, "edges": [[0, v] for v in range(1, 6)]},
                      {"vertex_count": 3, "edges": [], "planar": True}):
            with self.subTest(graph=graph), self.assertRaises(ValueError):
                parse_graph(graph)

    def test_nonplanar_graph_is_not_authorized_as_planar(self):
        graph = {"vertex_count": 6, "edges": [[u, v] for u in range(3) for v in range(3, 6)]}
        candidate = {"profile": GREEDY_PROFILE, "source_graph": graph,
                     "vertices": list(range(6)), "list_lower_bounds": [6] * 6,
                     "deletion_order": list(range(6))}
        report = check_certificate(candidate)
        self.assertEqual(len(report["details"]["conflict_edges"]), 15)
        self.assertFalse(report["planarity_checked"])
        self.assertFalse(report["universal_11_proved"])

    def test_fixed_boundary_extension_is_exact_and_not_all_boundaries(self):
        report = check_certificate(extension())
        self.assertEqual(report["status"], "checked")
        self.assertIn("single specified", report["claim_scope"])
        self.assertFalse(report["details"]["all_boundary_assignments_checked"])
        for changes in ({"boundary_colors": [0, None, 0]},
                        {"vertex_colors": [0, 0, 1]}, {"vertex_colors": [1, 2, 0]},
                        {"boundary_colors": [None, None, 1]},
                        {"boundary_colors": [0, 2, 1]}, {"vertex_colors": [0, True, 1]},
                        {"vertex_colors": [0, 3, 1]}, {"palette_size": True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check_certificate({**extension(), **changes})

    def test_c5_and_octahedron_square_witnesses(self):
        graphs = [{"vertex_count": 5, "edges": [[0, 1], [1, 2], [2, 3], [3, 4], [0, 4]]},
                  {"vertex_count": 6, "edges": [[u, v] for u in range(6) for v in range(u + 1, 6)
                                               if {u, v} not in ({0, 1}, {2, 3}, {4, 5})]}]
        for graph in graphs:
            count = graph["vertex_count"]
            self.assertEqual(len(square_edges(graph)), count * (count - 1) // 2)
            report = check_certificate({"profile": EXTENSION_PROFILE, "source_graph": graph,
                "vertices": list(range(count)), "palette_size": count,
                "boundary_colors": [None] * count, "vertex_colors": list(range(count))})
            self.assertEqual(report["status"], "checked")

    def test_exact_rational_thirds_pass_and_float_tolerance_does_not(self):
        report = check_certificate(rational())
        self.assertEqual(report["status"], "checked")
        self.assertFalse(report["details"]["system_is_valid_global_discharging_argument_checked"])
        for solution in ([[3333, 10000]], [[0.3333333333333333, 1]], [[1, 0]],
                         [[True, 3]], [[1, -3]], [[1, MAX_INTEGER + 1]], [[1, 3], [0, 1]]):
            with self.subTest(solution=solution), self.assertRaises(ValueError):
                check_certificate({**rational(), "solution": solution})
        negative = {"profile": RATIONAL_PROFILE, "system": {"variable_count": 1,
                    "constraints": [{"coefficients": [[-2, 1]], "relation": "<=", "bound": [1, 1]}]},
                    "solution": [[-1, 2]]}
        self.assertEqual(check_certificate(negative)["status"], "checked")

    def test_rational_dimensions_and_relations_are_strict(self):
        for change in ({"coefficients": []}, {"relation": "<"}, {"bound": 1.0},
                       {"coefficients": [[True, 1]]}, {"extra": 1}):
            candidate = rational()
            candidate["system"]["constraints"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_certificate(candidate)
        candidate = rational()
        candidate["system"]["variable_count"] = True
        with self.assertRaises(ValueError):
            check_certificate(candidate)

    def test_scope_and_certificate_digests_bind_exact_claims(self):
        first = check_certificate(greedy())
        second = check_certificate({**greedy(), "list_lower_bounds": [3, 1]})
        self.assertNotEqual(first["scope_digest"], second["scope_digest"])
        self.assertNotEqual(first["certificate_digest"], second["certificate_digest"])
        raw = canonical_json_bytes(greedy())
        self.assertEqual(first["certificate_digest"], sha256_digest(raw))

    def test_json_duplicates_nonstandard_constants_and_extra_claims_rejected(self):
        for payload in (b'{"profile":"x","profile":"y"}', b'{"nested":{"x":1,"x":2}}',
                        b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                parse_certificate(payload)
        for certificate in (None, [], {**greedy(), "universal_11_proved": True},
                            {**greedy(), "profile": "trust-me"}):
            with self.subTest(certificate=certificate), self.assertRaises(ValueError):
                check_certificate(certificate)

    def test_standalone_cli_outputs_only_checked_finite_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "candidate.json"
            path.write_bytes(canonical_json_bytes(greedy()))
            output = io.StringIO()
            with patch("sys.stdout", output):
                self.assertEqual(main([str(path)]), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "checked")
            path.write_text('{"profile":"x","profile":"y"}')
            output = io.StringIO()
            with patch("sys.stdout", output):
                self.assertEqual(main([str(path)]), 1)
            self.assertEqual(json.loads(output.getvalue())["status"], "rejected")

    def test_standalone_cli_rejects_nonregular_and_symlink_inputs_without_blocking(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "candidate.json"
            path.write_bytes(canonical_json_bytes(greedy()))
            symlink = root / "symlink.json"
            symlink.symlink_to(path)
            fifo = root / "fifo.json"
            os.mkfifo(fifo)
            for candidate in (symlink, fifo, root):
                with self.subTest(candidate=candidate), patch("sys.stdout", io.StringIO()):
                    self.assertEqual(main([str(candidate)]), 1)


class WegnerExperimentCheckerTests(unittest.TestCase):
    def grade(self, files, scopes=None, mutate=None):
        scopes = scopes or {"universal11": {"kind": "manual-universal-theorem", "palette_size": 11},
                            "new_reduction": {"kind": "manual-research-lemma"}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inputs, artifacts = root / "inputs", root / "artifacts"
            inputs.mkdir()
            artifacts.mkdir()
            (inputs / "wegner-obligations.json").write_bytes(canonical_json_bytes(scopes))
            inventory = {}
            for name, payload in files.items():
                path = artifacts / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
                inventory[name] = snapshot_file(path)
            if mutate:
                mutate(inventory)
            request = {"inputs": str(inputs), "artifacts": str(artifacts),
                       "artifact_inventory": inventory, "obligations": sorted(scopes),
                       "result": str(root / "verdict.json")}
            result = evaluate(request)
            evidence = json.loads((root / "wegner-evidence.json").read_bytes())
            self.assertEqual(result["request_digest"], sha256_digest(canonical_json_bytes(request)))
            return result, evidence

    def test_checked_self_chosen_evidence_never_proves_universal_or_novelty(self):
        result, evidence = self.grade({"objects/greedy": canonical_json_bytes(greedy()),
                                       "objects/rational": canonical_json_bytes(rational()),
                                       "extension.json": canonical_json_bytes(extension())})
        self.assertTrue(all(item["status"] == "unproved" for item in result["obligations"].values()))
        self.assertEqual([item["status"] for item in evidence["evidence"]], ["checked"] * 3)
        self.assertEqual(evidence["authority_effect"], "none")
        self.assertFalse(evidence["universal_11_proved"])
        self.assertFalse(evidence["novelty_assessed"])

    def test_bad_candidates_are_rejected_prose_and_worker_verdicts_have_no_authority(self):
        candidate = {**greedy(), "list_lower_bounds": [1, 1]}
        duplicate = canonical_json_bytes(greedy()).replace(b'{', b'{"profile":"fake",', 1)
        result, evidence = self.grade({"bad.json": canonical_json_bytes(candidate), "duplicate": duplicate,
            "prose": b"I have a proof of eleven colours.",
            "fake-verdict": canonical_json_bytes({"universal11": {"status": "proved"}})})
        self.assertTrue(all(item["status"] == "unproved" for item in result["obligations"].values()))
        self.assertEqual([item["status"] for item in evidence["evidence"]], ["rejected"] * 2)

    def test_changed_inventory_digest_or_length_never_accepted(self):
        for field, value in (("digest", "sha256:" + "0" * 64), ("size", 1)):
            _, evidence = self.grade({"candidate": canonical_json_bytes(greedy())},
                                     mutate=lambda inventory: inventory["candidate"].update({field: value}))
            self.assertEqual(evidence["evidence"], [])

    def test_auto_scoring_or_wrong_universal_scopes_rejected(self):
        for scope in ({"kind": "finite-local-evidence"},
                      {"kind": "manual-universal-theorem", "palette_size": True},
                      {"kind": "manual-universal-theorem", "palette_size": 12},
                      {"kind": "manual-research-lemma", "proved": True}):
            with self.subTest(scope=scope), self.assertRaises(ExperimentError):
                self.grade({}, {"target": scope})


if __name__ == "__main__":
    unittest.main()
