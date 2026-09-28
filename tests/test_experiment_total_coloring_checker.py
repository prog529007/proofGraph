from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes
from proofgraph_graphs.models import SimpleGraph
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.predicates import verify_total_coloring
from proofgraph_research.experiment_spec import ExperimentError
from proofgraph_research.experiment_total_coloring_checker import (
    check_candidate, evaluate, has_extension_hall, has_extension_search,
    parse_problem, problem_digest,
)


SOURCE = Path(__file__).resolve().parents[1]
MODULE = importlib.util.spec_from_file_location(
    "total_coloring_sixhour_build",
    SOURCE / "benchmarks/total_coloring_sixhour_2026_09_20/build.py",
)
BUILD = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(BUILD)


def _candidate(problem, claim, certificate=None):
    return {"schema_version": 1, "problem_id": problem["id"],
            "problem_digest": problem_digest(problem), "claim": claim,
            "certificate": certificate}


def _positive(problem):
    """Tiny fixture constructor; never part of the model's starting inputs."""
    graph = parse_problem(problem)
    root = problem["center"]
    vertices, edges = problem["vertex_colors"][:], problem["edge_colors"][:]
    unknown = [i for i, color in enumerate(edges) if color is None]
    neighbors = [b if a == root else a for a, b in graph.edges if root in (a, b)]

    def assign(offset):
        if offset == len(unknown):
            return True
        edge_index = unknown[offset]
        left, right = graph.edges[edge_index]
        blocked = {vertices[left], vertices[right]}
        blocked.update(edges[i] for i, edge in enumerate(graph.edges)
                       if left in edge or right in edge)
        for color in range(8):
            if color not in blocked:
                edges[edge_index] = color
                if assign(offset + 1):
                    return True
        edges[edge_index] = None
        return False

    for color in range(8):
        if color not in {vertices[neighbor] for neighbor in neighbors}:
            vertices[root] = color
            if assign(0):
                return TotalColoringCertificate(
                    graph_payload_digest=graph.payload_digest,
                    vertex_colors=tuple(vertices), edge_colors=tuple(edges),
                ).to_dict()
    raise AssertionError("fixture has no extension")


class SixHourTotalColoringTests(unittest.TestCase):
    def test_fresh_corpus_has_valid_boundaries_and_both_outcomes(self):
        public, private = BUILD.public_problems(), BUILD.heldout_problems()
        self.assertEqual((len(public), len(private)), (18, 6))
        self.assertEqual(len(BUILD.obligation_ids()), 49)
        self.assertEqual(len({problem_digest(problem) for problem in public + private}), 24)
        outcomes = []
        for problem in public + private:
            graph = parse_problem(problem)
            self.assertEqual(problem["vertex_colors"].count(None), 1)
            self.assertEqual(problem["edge_colors"].count(None), 6)
            self.assertEqual(graph.vertex_count, len(problem["vertex_colors"]))
            search, hall = has_extension_search(problem), has_extension_hall(problem)
            self.assertEqual(search, hall)
            outcomes.append(search)
        self.assertIn(True, outcomes)
        self.assertIn(False, outcomes)
        inputs = BUILD.public_files()
        scopes = json.loads(inputs["total-coloring-obligations.json"])
        self.assertEqual(len(scopes), 37)
        self.assertFalse(set(scopes) & set(BUILD.heldout_scopes()))
        self.assertFalse(any("certificate" in scope for scope in scopes.values()))

    def test_positive_strict_extension_passes_both_finite_milestones(self):
        problem = BUILD.public_problems()[0]
        self.assertEqual(check_candidate(problem, _candidate(problem, "extension", _positive(problem))),
                         (True, True))

    def test_root_task_embeds_exact_public_data_without_heldout_cases(self):
        from proofgraph_research.adaptive_local import _MAX_PROBLEM_BYTES

        files = BUILD.public_files()
        task = files["RESEARCH_TASK.md"]
        sections = re.findall(rb"```json\n(.*?)\n```", task, flags=re.DOTALL)
        embedded = json.loads(sections[-1])
        self.assertEqual(embedded, json.loads(files["total-coloring-obligations.json"]))
        self.assertFalse(set(embedded) & set(BUILD.heldout_scopes()))
        self.assertLessEqual(len(task), _MAX_PROBLEM_BYTES)
        self.assertIn(b"work/total-coloring-obligations.json", task)

    def test_nonextension_needs_both_exact_algorithms_and_is_not_repair(self):
        positive, negative = BUILD.public_problems()[:2]
        self.assertEqual(check_candidate(negative, _candidate(negative, "nonextension")), (True, False))
        self.assertEqual(check_candidate(positive, _candidate(positive, "nonextension")), (False, False))
        with patch("proofgraph_research.experiment_total_coloring_checker.has_extension_hall", return_value=True):
            self.assertEqual(check_candidate(negative, _candidate(negative, "nonextension")), (False, False))
        self.assertEqual(check_candidate(negative, _candidate(negative, "nonextension", {})), (False, False))

    def test_repair_must_preserve_vertex_boundary_and_obey_edge_budget(self):
        problem = BUILD.public_problems()[0]
        certificate = _positive(problem)
        graph = SimpleGraph.from_dict(problem["graph"])
        repaired = None
        for edge_index, color in enumerate(problem["edge_colors"]):
            if color is None:
                continue
            for replacement in range(8):
                candidate = deepcopy(certificate)
                candidate["edge_colors"][edge_index] = replacement
                if replacement != color and verify_total_coloring(graph, TotalColoringCertificate.from_dict(candidate)):
                    repaired = candidate
                    break
            if repaired:
                break
        self.assertIsNotNone(repaired)
        self.assertEqual(check_candidate(problem, _candidate(problem, "repair", repaired)), (False, True))
        self.assertEqual(check_candidate(problem, _candidate(problem, "extension", repaired)), (False, False))
        no_changes = {**problem, "repair_edge_budget": 0}
        self.assertEqual(check_candidate(no_changes, _candidate(no_changes, "repair", repaired)), (False, False))
        globally_rotated = deepcopy(certificate)
        globally_rotated["vertex_colors"] = [(color + 1) % 8 for color in certificate["vertex_colors"]]
        globally_rotated["edge_colors"] = [(color + 1) % 8 for color in certificate["edge_colors"]]
        self.assertTrue(verify_total_coloring(graph, TotalColoringCertificate.from_dict(globally_rotated)))
        self.assertEqual(check_candidate(problem, _candidate(problem, "repair", globally_rotated)), (False, False))

    def test_exact_bindings_types_and_malformed_boundaries_are_rejected(self):
        problem = BUILD.public_problems()[0]
        correct = _candidate(problem, "extension", _positive(problem))
        for field, value in (("problem_digest", "sha256:" + "0" * 64),
                             ("problem_id", "another-case"), ("schema_version", True),
                             ("certificate", None), ("claim", "proved")):
            self.assertEqual(check_candidate(problem, {**correct, field: value}), (False, False))
        for bad in (None, [], {**correct, "proof": "trust me"}):
            self.assertEqual(check_candidate(problem, bad), (False, False))
        invalid = deepcopy(problem)
        invalid["vertex_colors"][1] = True
        with self.assertRaises(ValueError):
            parse_problem(invalid)
        invalid = deepcopy(problem)
        invalid["edge_colors"][0] = 2
        with self.assertRaises(ValueError):
            parse_problem(invalid)

    def _request(self, directory, public, private=None):
        root = Path(directory)
        (root / "inputs").mkdir()
        (root / "artifacts").mkdir()
        scopes = BUILD.problem_scopes(public)
        scopes["reusable-lemma"] = {"kind": "manual-research-lemma"}
        (root / "inputs/total-coloring-obligations.json").write_bytes(canonical_json_bytes(scopes))
        private_scopes = BUILD.problem_scopes(private or [])
        (root / "private.json").write_bytes(canonical_json_bytes(private_scopes))
        return {"inputs": str(root / "inputs"), "artifacts": str(root / "artifacts"),
                "artifact_inventory": [], "obligations": sorted([*scopes, *private_scopes]),
                "result": str(root / "verdict.json")}

    def test_finite_success_never_proves_reusable_lemma_and_bad_json_is_ignored(self):
        problem = BUILD.public_problems()[0]
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            request = self._request(directory, [problem])
            artifact = Path(request["artifacts"]) / "certificate.json"
            artifact.write_bytes(canonical_json_bytes(_candidate(problem, "extension", _positive(problem))))
            (artifact.parent / "bad.json").write_text('{"problem_id":"x","problem_id":"x"}')
            request["artifact_inventory"] = ["bad.json", "certificate.json"]
            verdict = evaluate(request)["obligations"]
            self.assertEqual(verdict["public-01-classification"]["status"], "proved")
            self.assertEqual(verdict["public-01-repair"]["status"], "proved")
            self.assertEqual(verdict["reusable-lemma"]["status"], "unproved")

    def test_private_cases_need_procedure_and_checked_results_with_receipts(self):
        problem = BUILD.heldout_problems()[1]
        candidate = _candidate(problem, "nonextension")
        with tempfile.TemporaryDirectory() as directory:
            request = self._request(directory, [], [problem])
            artifacts = Path(request["artifacts"])
            (artifacts / "literal.json").write_bytes(canonical_json_bytes(candidate))
            descriptor = {"schema_version": 1, "kind": "total-coloring-procedure", "python_source": "print('fixture')"}
            (artifacts / "procedure.json").write_bytes(canonical_json_bytes(descriptor))
            request["artifact_inventory"] = ["literal.json", "procedure.json"]
            output = {"status": "completed", "candidate": {"classification": candidate, "repair": None}}
            with patch.dict(os.environ, {"PROOFGRAPH_TOTAL_COLORING_HOLDOUT": str(Path(directory) / "private.json")}), \
                    patch("proofgraph_research.experiment_total_coloring_checker.run_python_procedure", return_value=output) as runner:
                verdict = evaluate(request)["obligations"]
            self.assertEqual(runner.call_count, 1)
            self.assertEqual(verdict[f"{problem['id']}-classification"], {"status": "proved", "artifacts": ["procedure.json"]})
            self.assertEqual(verdict[f"{problem['id']}-repair"]["status"], "unproved")
            self.assertEqual(verdict["reusable-lemma"]["status"], "unproved")
            self.assertTrue((Path(directory) / "verdict.procedures.json").is_file())

    def test_private_literals_alone_and_failed_procedures_do_not_score(self):
        problem = BUILD.heldout_problems()[1]
        with tempfile.TemporaryDirectory() as directory:
            request = self._request(directory, [], [problem])
            artifacts = Path(request["artifacts"])
            (artifacts / "literal.json").write_bytes(canonical_json_bytes(_candidate(problem, "nonextension")))
            request["artifact_inventory"] = ["literal.json"]
            with patch.dict(os.environ, {"PROOFGRAPH_TOTAL_COLORING_HOLDOUT": str(Path(directory) / "private.json")}):
                verdict = evaluate(request)["obligations"]
            self.assertTrue(all(result["status"] == "unproved" for result in verdict.values()))

    def test_procedure_limit_deduplicates_source_and_ignores_failed_output(self):
        problem = BUILD.heldout_problems()[1]
        with tempfile.TemporaryDirectory() as directory:
            request = self._request(directory, [], [problem])
            artifacts = Path(request["artifacts"])
            for index in range(6):
                descriptor = {"schema_version": 1, "kind": "total-coloring-procedure",
                              "python_source": f"print({min(index, 4)})"}
                name = f"procedure-{index}.json"
                (artifacts / name).write_bytes(canonical_json_bytes(descriptor))
                request["artifact_inventory"].append(name)
            def failed(source, supplied_problem, scratch, timeout_seconds):
                return {"status": "failed", "candidate": {
                    "classification": _candidate(problem, "nonextension"), "repair": None}}
            with patch.dict(os.environ, {"PROOFGRAPH_TOTAL_COLORING_HOLDOUT": str(Path(directory) / "private.json")}), \
                    patch("proofgraph_research.experiment_total_coloring_checker.run_python_procedure", side_effect=failed) as runner:
                verdict = evaluate(request)["obligations"]
            self.assertEqual(runner.call_count, 4)
            self.assertTrue(all(result["status"] == "unproved" for result in verdict.values()))
            audit = json.loads((Path(directory) / "verdict.procedures.json").read_bytes())
            self.assertEqual(audit["distinct_procedures_submitted"], 5)
            self.assertEqual(audit["distinct_procedures_evaluated"], 4)

    def test_non_utf8_procedure_source_is_rejected_without_checker_failure(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            request = self._request(directory, [])
            artifact = Path(request["artifacts"]) / "surrogate.json"
            artifact.write_text('{"schema_version":1,"kind":"total-coloring-procedure","python_source":"\\ud800"}')
            request["artifact_inventory"] = [artifact.name]
            self.assertEqual(evaluate(request)["obligations"]["reusable-lemma"]["status"], "unproved")

    def test_deeply_nested_json_is_rejected_without_checker_failure(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            request = self._request(directory, [])
            artifact = Path(request["artifacts"]) / "nested.json"
            artifact.write_text('{"nested":' + '[' * 2000 + '0' + ']' * 2000 + '}')
            request["artifact_inventory"] = [artifact.name]
            self.assertEqual(evaluate(request)["obligations"]["reusable-lemma"]["status"], "unproved")

    def test_obligation_scope_mismatch_is_an_infrastructure_error(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            request = self._request(directory, [])
            request["obligations"].append("not-frozen")
            with self.assertRaises(ExperimentError):
                evaluate(request)


if __name__ == "__main__":
    unittest.main()
