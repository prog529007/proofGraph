from __future__ import annotations

import ast
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.manifest import ApprovalValidationError, load_problem_package
from proofgraph_graphs.c5 import c5_counterexample_evidence
from proofgraph_graphs.models import C5Counterexample


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "graph_c5_calibration"
PYTHON_ENV = {
    **{key: value for key, value in os.environ.items() if key != "PYTHONPATH"},
    "PYTHONNOUSERSITE": "1",
}
CHECKERS = (
    PACKAGE / "verify_counterexample.py",
    PACKAGE / "verify_counterexample_independent.py",
)
APPROVAL = (
    ROOT
    / "approvals"
    / "v1"
    / "sha256"
    / "60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416.json"
)


def run_python(script: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [os.environ.get("PYTHON", "python3"), str(script), *arguments],
        cwd=ROOT,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=PYTHON_ENV,
    )


class GraphC5CalibrationTests(unittest.TestCase):
    def test_package_requires_the_exact_external_semantic_approval(self) -> None:
        readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
        self.assertIn("Approved semantic lock", readme)
        self.assertIn("unsigned bootstrap approval", readme)
        approval_files = tuple(
            path
            for path in PACKAGE.rglob("*")
            if path.is_file() and "approval" in path.name.casefold()
        )
        self.assertEqual(approval_files, ())
        pending = load_problem_package(PACKAGE)
        self.assertFalse(pending.eligible_for_search)
        self.assertIsNone(pending.approval)
        approval_value = json.loads(APPROVAL.read_bytes())
        approved = load_problem_package(PACKAGE, approval=approval_value)
        self.assertTrue(approved.eligible_for_search)
        self.assertEqual(
            approved.approval.digest,
            "sha256:60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416",
        )
        wrong = dict(approval_value)
        wrong["semantic_fingerprint"] = sha256_digest(b"wrong C5 semantics")
        with self.assertRaises(ApprovalValidationError):
            load_problem_package(PACKAGE, approval=wrong)

    def test_problem_source_and_exact_negation_are_canonical_and_aligned(self) -> None:
        source_bytes = (PACKAGE / "problem.source.json").read_bytes()
        source = json.loads(source_bytes)
        self.assertEqual(canonical_json_bytes(source), source_bytes)
        self.assertEqual(
            set(source),
            {
                "schema_version",
                "id",
                "version",
                "citation",
                "open_status_checked_at",
                "parameters",
                "symmetries",
                "formal_module",
                "formal_theorem",
                "executable_model_path",
                "lean_model_path",
                "evidence_artifact_kind",
            },
        )
        self.assertEqual(source["formal_module"], "ProofGraphC5Calibration")
        self.assertEqual(
            source["formal_theorem"], "ProofGraphC5Calibration.not_target"
        )
        self.assertEqual(
            source["evidence_artifact_kind"],
            "proofgraph.graphs/C5Counterexample@1",
        )
        self.assertNotIn("maximum_vertex_count", source["parameters"]["target_region"])

        schema_bytes = (PACKAGE / "counterexample.schema.json").read_bytes()
        schema = json.loads(schema_bytes)
        self.assertEqual(canonical_json_bytes(schema), schema_bytes)
        exact = (
            "There exists a finite simple undirected graph G such that G is "
            "triangle-free and G is not bipartite."
        )
        self.assertEqual(schema["exact_negation"], exact)
        self.assertIn(exact, (PACKAGE / "exact_negation.md").read_text())
        self.assertIn(exact, (PACKAGE / "statement.md").read_text())
        self.assertEqual(
            schema["required"],
            [
                "canonicalization_certificate",
                "graph",
                "odd_cycle_witness",
                "schema_version",
                "vertex_minimality_certificate",
            ],
        )

    def test_generator_emits_the_authoritative_canonical_composite(self) -> None:
        generated = run_python(PACKAGE / "discover.py")
        self.assertEqual(generated.returncode, 0, generated.stderr.decode())
        expected = c5_counterexample_evidence()
        self.assertEqual(generated.stdout, expected.to_bytes())
        self.assertNotEqual(generated.stdout[-1:], b"\n")
        parsed = C5Counterexample.from_bytes(generated.stdout)
        self.assertEqual(parsed, expected)
        self.assertEqual(
            parsed.graph.edges,
            ((0, 3), (0, 4), (1, 2), (1, 4), (2, 3)),
        )
        self.assertEqual(parsed.odd_cycle_witness.cycle_vertices, (0, 3, 2, 1, 4))
        self.assertEqual(parsed.canonicalization_certificate.old_to_new, (0, 1, 2, 3, 4))
        self.assertEqual(parsed.canonicalization_certificate.canonical_bits, "0011101100")
        self.assertEqual(parsed.vertex_minimality_certificate.checked_count, 76)
        self.assertEqual(
            parsed.payload_digest,
            sha256_digest(generated.stdout),
        )

    def test_primary_and_independent_checkers_accept_exact_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "candidate.json"
            candidate.write_bytes(c5_counterexample_evidence().to_bytes())
            for checker in CHECKERS:
                with self.subTest(checker=checker.name):
                    checked = run_python(checker, str(candidate))
                    self.assertEqual(
                        checked.returncode,
                        0,
                        checked.stdout.decode() + checked.stderr.decode(),
                    )
                    result = json.loads(checked.stdout)
                    self.assertEqual(result["schema_version"], 1)
                    self.assertTrue(result["accepted"])

    def test_both_checkers_reject_mutation_of_every_evidence_component(self) -> None:
        baseline = c5_counterexample_evidence().to_dict()
        mutations: dict[str, dict[str, object]] = {}

        graph = deepcopy(baseline)
        graph["graph"]["edges"] = [[0, 3], [0, 4], [1, 2], [1, 4]]  # type: ignore[index]
        mutations["graph"] = graph

        odd_cycle = deepcopy(baseline)
        odd_cycle["odd_cycle_witness"]["graph_payload_digest"] = sha256_digest(  # type: ignore[index]
            b"wrong graph"
        )
        mutations["odd_cycle_witness"] = odd_cycle

        canonicalization = deepcopy(baseline)
        canonicalization["canonicalization_certificate"][  # type: ignore[index]
            "canonical_bits"
        ] = "1010101010"
        mutations["canonicalization_certificate"] = canonicalization

        minimality = deepcopy(baseline)
        minimality["vertex_minimality_certificate"]["checked_count"] = 75  # type: ignore[index]
        mutations["vertex_minimality_certificate"] = minimality

        with tempfile.TemporaryDirectory() as directory:
            for component, mutation in mutations.items():
                path = Path(directory) / f"{component}.json"
                path.write_bytes(canonical_json_bytes(mutation))
                for checker in CHECKERS:
                    with self.subTest(component=component, checker=checker.name):
                        checked = run_python(checker, str(path))
                        self.assertEqual(checked.returncode, 1, checked.stderr.decode())
                        self.assertFalse(json.loads(checked.stdout)["accepted"])

    def test_checker_wire_boundaries_reject_noncanonical_and_inexact_data(self) -> None:
        baseline = c5_counterexample_evidence().to_dict()
        extra = {**baseline, "trusted": True}
        with tempfile.TemporaryDirectory() as directory:
            noncanonical = Path(directory) / "noncanonical.json"
            noncanonical.write_text(json.dumps(baseline), encoding="utf-8")
            inexact = Path(directory) / "inexact.json"
            inexact.write_bytes(canonical_json_bytes(extra))
            duplicate = Path(directory) / "duplicate.json"
            duplicate.write_bytes(b'{"schema_version":1,"schema_version":1}')
            for candidate in (noncanonical, inexact, duplicate):
                for checker in CHECKERS:
                    with self.subTest(candidate=candidate.name, checker=checker.name):
                        checked = run_python(checker, str(candidate))
                        self.assertNotEqual(checked.returncode, 0)
                        self.assertFalse(json.loads(checked.stdout)["accepted"])

    def test_executable_model_refutes_target_and_runs_frozen_sanity(self) -> None:
        target = run_python(PACKAGE / "executable_model.py")
        self.assertEqual(target.returncode, 1)
        sanity_path = PACKAGE / "sanity" / "examples.json"
        sanity_bytes = sanity_path.read_bytes()
        self.assertEqual(canonical_json_bytes(json.loads(sanity_bytes)), sanity_bytes)
        sanity = run_python(
            PACKAGE / "executable_model.py", "--sanity", str(sanity_path)
        )
        self.assertEqual(sanity.returncode, 0, sanity.stderr.decode())
        report = json.loads(sanity.stdout)
        self.assertTrue(report["all_passed"])
        self.assertEqual(report["suite_digest"], sha256_digest(sanity_bytes))
        self.assertEqual(
            {case["mutation"] for case in report["cases"]},
            {
                "none",
                "graph",
                "odd_cycle_witness",
                "canonicalization_certificate",
                "vertex_minimality_certificate",
                "c4_semantics",
                "k3_semantics",
            },
        )
        self.assertEqual(
            {(case["polarity"], case["expected"]) for case in report["cases"]},
            {("positive", True), ("negative", False)},
        )
        self.assertTrue(all(case["reason"] for case in report["cases"]))
        by_id = {case["id"]: case for case in report["cases"]}
        self.assertIn("triangle_free=true bipartite=true", by_id["c4-triangle-free-bipartite"]["reason"])
        self.assertIn("triangle_free=false", by_id["k3-not-triangle-free"]["reason"])

    def test_sandboxed_package_programs_are_stdlib_only(self) -> None:
        programs = (
            PACKAGE / "executable_model.py",
            PACKAGE / "discover.py",
            PACKAGE / "verify_counterexample.py",
            PACKAGE / "verify_counterexample_independent.py",
            PACKAGE / "lean_artifact_validator.py",
            ROOT / "tools" / "validate_graph_c5_artifact.py",
            ROOT / "tools" / "verify_graph_c5_result.py",
        )
        for program in programs:
            with self.subTest(program=program.relative_to(ROOT).as_posix()):
                source = program.read_text(encoding="utf-8")
                tree = ast.parse(source)
                imported: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        imported.update(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module)
                roots = {module.partition(".")[0] for module in imported}
                self.assertTrue(roots <= sys.stdlib_module_names, imported)
                self.assertFalse(
                    any(module.startswith(("proofgraph", "discover", "candidate")) for module in imported)
                )

        independent = (
            PACKAGE / "verify_counterexample_independent.py"
        ).read_text(encoding="utf-8")
        self.assertIn("def _permutations", independent)
        self.assertIn("for coloring in range(1 << order)", independent)
        self.assertIn("def _mask_graph", independent)
        primary = (PACKAGE / "verify_counterexample.py").read_text(encoding="utf-8")
        self.assertIn("from itertools import combinations, permutations", primary)
        self.assertIn("def _bipartite", primary)
        self.assertNotIn("def _permutations", primary)

    def test_package_lean_bridge_clean_builds_and_binds_canonical_witness(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        sources = sorted((PACKAGE / "lean").rglob("*.lean"))
        self.assertEqual(len(sources), 5)
        for source in sources:
            self.assertIsNone(forbidden.search(source.read_text(encoding="utf-8")), source)
        spec = (PACKAGE / "lean/ProofGraphC5Calibration/Spec.lean").read_text()
        for edge in ("0, 3", "0, 4", "1, 2", "1, 4", "2, 3"):
            self.assertIn(f"| {edge} => true", spec)
        for vertex in ("0", "3", "2", "1", "4"):
            self.assertIn(f"v{(0, 3, 2, 1, 4).index(int(vertex))} := ⟨{vertex},", spec)

        with tempfile.TemporaryDirectory() as directory:
            clean_root = Path(directory) / "proofgraph"
            clean_package = clean_root / "problems" / "graph_c5_calibration"
            clean_package.parent.mkdir(parents=True)
            shutil.copytree(
                PACKAGE,
                clean_package,
                ignore=shutil.ignore_patterns(".lake", "__pycache__"),
            )
            shutil.copytree(
                ROOT / "graph_pack",
                clean_root / "graph_pack",
                ignore=shutil.ignore_patterns(".lake", "__pycache__"),
            )
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean_package,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
        self.assertEqual(built.returncode, 0, built.stdout)
        self.assertIn(
            "ProofGraphC5Calibration.not_target : ¬ProofGraphC5Calibration.Target",
            built.stdout,
        )
        for theorem in (
            "canonicalC5Counterexample_checked",
            "canonicalC5Counterexample",
            "graph_pack_root_not_target",
            "not_target",
            "c4_triangle_free",
            "c4_bipartite",
            "k3_not_triangle_free",
            "c5_is_counterexample",
        ):
            self.assertIn(
                f"'ProofGraphC5Calibration.{theorem}' does not depend on any axioms",
                built.stdout,
            )
        self.assertNotIn("depends on axioms:", built.stdout)


if __name__ == "__main__":
    unittest.main()
