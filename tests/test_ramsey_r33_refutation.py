from __future__ import annotations

import ast
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from proofgraph_ramsey.cnf import encode_triangle_avoidance_cnf
from proofgraph_ramsey.errors import RamseySafetyLimitError, RamseySchemaError
from proofgraph_ramsey.refutation import (
    solve_r33_boundary,
    verify_assignment_certificate,
    verify_refutation_certificate,
)
from proofgraph_ramsey.refutation_independent import (
    independent_verify_assignment_certificate,
    independent_verify_refutation_certificate,
)
from proofgraph_ramsey.refutation_models import (
    FOUND_ASSIGNMENT,
    MAX_REFUTATION_PAYLOAD_BYTES,
    MAX_SEARCH_NODES,
    NODE_LIMIT,
    REFUTED,
    FalsifiedClauseLeaf,
    R33RefutationCertificate,
    R33SolveResult,
    RamseyAssignmentCertificate,
    SplitNode,
)


ROOT = Path(__file__).resolve().parents[1]
ZERO_DIGEST = "sha256:" + "0" * 64


def _both_refutation_verifiers(certificate: R33RefutationCertificate) -> bool:
    return verify_refutation_certificate(
        certificate
    ) and independent_verify_refutation_certificate(certificate)


def _both_assignment_verifiers(certificate: RamseyAssignmentCertificate) -> bool:
    return verify_assignment_certificate(
        certificate
    ) and independent_verify_assignment_certificate(certificate)


class R33RefutationProductionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.k5 = solve_r33_boundary(5)
        cls.k6 = solve_r33_boundary(6)
        assert cls.k5.assignment is not None
        assert cls.k6.refutation is not None

    def test_k5_returns_only_a_checked_complete_assignment(self) -> None:
        self.assertEqual(self.k5.status, FOUND_ASSIGNMENT)
        self.assertEqual(self.k5.nodes_visited, 72)
        self.assertIsNone(self.k5.refutation)
        assignment = self.k5.assignment
        assert assignment is not None
        self.assertEqual(assignment.assignment_code, 220)
        self.assertEqual(
            assignment.formula_dimacs_digest,
            encode_triangle_avoidance_cnf(5).dimacs_digest,
        )
        self.assertTrue(_both_assignment_verifiers(assignment))
        self.assertEqual(
            RamseyAssignmentCertificate.from_bytes(assignment.to_bytes()),
            assignment,
        )

    def test_k6_returns_canonical_tree_checked_twice(self) -> None:
        self.assertEqual(self.k6.status, REFUTED)
        self.assertEqual(self.k6.nodes_visited, 1_975)
        self.assertIsNone(self.k6.assignment)
        certificate = self.k6.refutation
        assert certificate is not None
        self.assertEqual(len(certificate.nodes), 1_975)
        self.assertEqual(certificate.root_node, 0)
        self.assertEqual(
            certificate.formula_dimacs_digest,
            "sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e",
        )
        self.assertEqual(len(certificate.to_bytes()), 99_439)
        self.assertEqual(
            certificate.payload_digest,
            "sha256:0411f29007662887c23f26414ef73d3c8ed843b45b4f787450dd93844608aa45",
        )
        self.assertTrue(_both_refutation_verifiers(certificate))
        self.assertEqual(
            R33RefutationCertificate.from_bytes(certificate.to_bytes()),
            certificate,
        )

    def test_producer_is_byte_deterministic(self) -> None:
        again = solve_r33_boundary(6)
        assert again.refutation is not None
        self.assertEqual(again.nodes_visited, self.k6.nodes_visited)
        self.assertEqual(
            again.refutation.to_bytes(), self.k6.refutation.to_bytes()  # type: ignore[union-attr]
        )

    def test_node_limit_is_inconclusive_and_carries_no_partial_proof(self) -> None:
        for vertex_count, insufficient, sufficient, expected_status in (
            (5, 71, 72, FOUND_ASSIGNMENT),
            (6, 1_974, 1_975, REFUTED),
        ):
            with self.subTest(vertex_count=vertex_count):
                limited = solve_r33_boundary(
                    vertex_count, node_limit=insufficient
                )
                self.assertEqual(limited.status, NODE_LIMIT)
                self.assertEqual(limited.nodes_visited, insufficient)
                self.assertIsNone(limited.assignment)
                self.assertIsNone(limited.refutation)
                completed = solve_r33_boundary(
                    vertex_count, node_limit=sufficient
                )
                self.assertEqual(completed.status, expected_status)


class R33RefutationMutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        result = solve_r33_boundary(6)
        assert result.refutation is not None
        cls.certificate = result.refutation

    def assertRejected(self, certificate: R33RefutationCertificate) -> None:
        self.assertFalse(verify_refutation_certificate(certificate))
        self.assertFalse(independent_verify_refutation_certificate(certificate))

    def test_digest_root_truncation_and_padding_are_rejected(self) -> None:
        self.assertRejected(
            replace(self.certificate, formula_dimacs_digest=ZERO_DIGEST)
        )
        self.assertRejected(replace(self.certificate, root_node=1))
        self.assertRejected(
            replace(self.certificate, nodes=self.certificate.nodes[:-1])
        )
        self.assertRejected(
            replace(
                self.certificate,
                nodes=self.certificate.nodes + (FalsifiedClauseLeaf(0),),
            )
        )

    def test_wrong_split_order_links_and_cycles_are_rejected(self) -> None:
        root = self.certificate.nodes[0]
        assert type(root) is SplitNode

        wrong_variable_nodes = list(self.certificate.nodes)
        wrong_variable_nodes[0] = replace(root, variable=2)
        self.assertRejected(
            replace(self.certificate, nodes=tuple(wrong_variable_nodes))
        )

        swapped_nodes = list(self.certificate.nodes)
        swapped_nodes[0] = replace(
            root,
            false_child=root.true_child,
            true_child=root.false_child,
        )
        self.assertRejected(replace(self.certificate, nodes=tuple(swapped_nodes)))

        repeated_nodes = list(self.certificate.nodes)
        repeated_nodes[0] = replace(root, true_child=root.false_child)
        self.assertRejected(
            replace(self.certificate, nodes=tuple(repeated_nodes))
        )

        cyclic_nodes = list(self.certificate.nodes)
        cyclic_nodes[0] = replace(root, false_child=0)
        self.assertRejected(replace(self.certificate, nodes=tuple(cyclic_nodes)))

        out_of_range_nodes = list(self.certificate.nodes)
        out_of_range_nodes[0] = replace(
            root, false_child=len(self.certificate.nodes)
        )
        self.assertRejected(
            replace(self.certificate, nodes=tuple(out_of_range_nodes))
        )

    def test_early_leaf_and_wrong_clause_are_rejected(self) -> None:
        premature_nodes = list(self.certificate.nodes)
        premature_nodes[0] = FalsifiedClauseLeaf(0)
        self.assertRejected(
            replace(self.certificate, nodes=tuple(premature_nodes))
        )

        leaf_index = next(
            index
            for index, node in enumerate(self.certificate.nodes)
            if type(node) is FalsifiedClauseLeaf
        )
        leaf = self.certificate.nodes[leaf_index]
        assert type(leaf) is FalsifiedClauseLeaf
        wrong_clause_nodes = list(self.certificate.nodes)
        wrong_clause_nodes[leaf_index] = replace(
            leaf, clause_index=(leaf.clause_index + 1) % 40
        )
        self.assertRejected(
            replace(self.certificate, nodes=tuple(wrong_clause_nodes))
        )

    def test_later_falsified_clause_is_rejected_even_when_semantically_false(self) -> None:
        clauses = encode_triangle_avoidance_cnf(6).clauses
        candidate: tuple[int, int] | None = None

        def walk(node_id: int, prefix: tuple[bool, ...]) -> None:
            nonlocal candidate
            if candidate is not None:
                return
            node = self.certificate.nodes[node_id]
            if type(node) is FalsifiedClauseLeaf:
                false_indices = tuple(
                    index
                    for index, clause in enumerate(clauses)
                    if all(
                        abs(literal) <= len(prefix)
                        and (literal > 0) != prefix[abs(literal) - 1]
                        for literal in clause
                    )
                )
                if len(false_indices) > 1:
                    candidate = (node_id, false_indices[1])
                return
            assert type(node) is SplitNode
            walk(node.false_child, prefix + (False,))
            walk(node.true_child, prefix + (True,))

        walk(0, ())
        self.assertIsNotNone(candidate)
        assert candidate is not None
        node_id, later_clause = candidate
        nodes = list(self.certificate.nodes)
        nodes[node_id] = FalsifiedClauseLeaf(later_clause)
        self.assertRejected(replace(self.certificate, nodes=tuple(nodes)))

    def test_invalid_assignment_digest_and_unsatisfying_code_are_rejected(self) -> None:
        result = solve_r33_boundary(5)
        assignment = result.assignment
        assert assignment is not None
        self.assertFalse(
            _both_assignment_verifiers(
                replace(assignment, formula_dimacs_digest=ZERO_DIGEST)
            )
        )
        self.assertFalse(
            verify_assignment_certificate(replace(assignment, assignment_code=0))
        )
        self.assertFalse(
            independent_verify_assignment_certificate(
                replace(assignment, assignment_code=0)
            )
        )


class R33RefutationBoundaryTests(unittest.TestCase):
    def test_strict_canonical_wire_and_exact_types(self) -> None:
        result = solve_r33_boundary(6)
        certificate = result.refutation
        assert certificate is not None
        payload = certificate.to_bytes()
        with self.assertRaises(RamseySchemaError):
            R33RefutationCertificate.from_bytes(payload + b"\n")
        with self.assertRaises(RamseySchemaError):
            R33RefutationCertificate.from_bytes(
                b'{"algorithm":"x","algorithm":"x"}'
            )
        malformed = certificate.to_dict()
        malformed["unexpected"] = 0
        with self.assertRaises(RamseySchemaError):
            R33RefutationCertificate.from_dict(malformed)
        malformed = certificate.to_dict()
        malformed["root_node"] = True
        with self.assertRaises(RamseySchemaError):
            R33RefutationCertificate.from_dict(malformed)
        malformed = certificate.to_dict()
        malformed["nodes"][0]["variable"] = True
        with self.assertRaises(RamseySchemaError):
            R33RefutationCertificate.from_dict(malformed)

        class RefutationSubclass(R33RefutationCertificate):
            pass

        subclass = RefutationSubclass(
            formula_dimacs_digest=certificate.formula_dimacs_digest,
            nodes=certificate.nodes,
        )
        self.assertFalse(verify_refutation_certificate(subclass))
        self.assertFalse(independent_verify_refutation_certificate(subclass))

    def test_predecode_payload_cap_is_enforced_at_exact_boundary(self) -> None:
        result = solve_r33_boundary(6)
        certificate = result.refutation
        assert certificate is not None
        target = "proofgraph_ramsey.refutation_models.decode_canonical_object"
        with patch(target, return_value=certificate.to_dict()) as decode:
            self.assertEqual(
                R33RefutationCertificate.from_bytes(
                    b"x" * MAX_REFUTATION_PAYLOAD_BYTES
                ),
                certificate,
            )
            decode.assert_called_once()
        with patch(target, side_effect=AssertionError("must not decode")) as decode:
            with self.assertRaisesRegex(RamseySchemaError, "payload exceeds"):
                R33RefutationCertificate.from_bytes(
                    b"x" * (MAX_REFUTATION_PAYLOAD_BYTES + 1)
                )
            decode.assert_not_called()

    def test_deeply_nested_json_fails_at_schema_boundary(self) -> None:
        deeply_nested = (
            b'{"x":' + b"[" * 1_000 + b"0" + b"]" * 1_000 + b"}"
        )
        with self.assertRaisesRegex(RamseySchemaError, "nesting is too deep"):
            R33RefutationCertificate.from_bytes(deeply_nested)

    def test_public_verifiers_revalidate_all_refutation_object_fields(self) -> None:
        result = solve_r33_boundary(6)
        certificate = result.refutation
        assert certificate is not None
        payload = certificate.to_bytes()

        mutations: tuple[tuple[str, object], ...] = (
            ("schema_version", 999),
            ("vertex_count", 6.0),
            ("formula_dimacs_digest", 0),
            ("root_node", 0.0),
            ("cnf_encoding", "evil"),
            ("variable_encoding", "evil"),
            ("algorithm", "evil"),
            ("nodes", list(certificate.nodes)),
            ("nodes", None),
        )
        for field, value in mutations:
            with self.subTest(field=field, value_type=type(value).__name__):
                malformed = R33RefutationCertificate.from_bytes(payload)
                object.__setattr__(malformed, field, value)
                self.assertFalse(verify_refutation_certificate(malformed))
                self.assertFalse(
                    independent_verify_refutation_certificate(malformed)
                )

    def test_public_verifiers_revalidate_nested_nodes_after_bypass(self) -> None:
        result = solve_r33_boundary(6)
        certificate = result.refutation
        assert certificate is not None
        payload = certificate.to_bytes()

        for field, value in (
            ("variable", True),
            ("variable", 1.0),
            ("false_child", True),
            ("true_child", 1.0),
        ):
            with self.subTest(node="split", field=field, value=value):
                malformed = R33RefutationCertificate.from_bytes(payload)
                root = malformed.nodes[0]
                assert type(root) is SplitNode
                object.__setattr__(root, field, value)
                self.assertFalse(verify_refutation_certificate(malformed))
                self.assertFalse(
                    independent_verify_refutation_certificate(malformed)
                )

        for value in (True, 1.0):
            with self.subTest(node="leaf", value=value):
                malformed = R33RefutationCertificate.from_bytes(payload)
                leaf = next(
                    node
                    for node in malformed.nodes
                    if type(node) is FalsifiedClauseLeaf
                    and node.clause_index == 1
                )
                object.__setattr__(leaf, "clause_index", value)
                self.assertFalse(verify_refutation_certificate(malformed))
                self.assertFalse(
                    independent_verify_refutation_certificate(malformed)
                )

    def test_public_verifiers_revalidate_all_assignment_object_fields(self) -> None:
        result = solve_r33_boundary(5)
        assignment = result.assignment
        assert assignment is not None
        payload = assignment.to_bytes()
        mutations: tuple[tuple[str, object], ...] = (
            ("schema_version", 999),
            ("vertex_count", 5.0),
            ("vertex_count", 1_000_000),
            ("formula_dimacs_digest", 0),
            ("assignment_code", True),
            ("assignment_code", 220.0),
            ("cnf_encoding", "evil"),
            ("variable_encoding", "evil"),
            ("algorithm", "evil"),
        )
        for field, value in mutations:
            with self.subTest(field=field, value=value):
                malformed = RamseyAssignmentCertificate.from_bytes(payload)
                object.__setattr__(malformed, field, value)
                self.assertFalse(verify_assignment_certificate(malformed))
                self.assertFalse(
                    independent_verify_assignment_certificate(malformed)
                )

    def test_status_and_explicit_safety_caps(self) -> None:
        with self.assertRaises(RamseySchemaError):
            solve_r33_boundary(4)
        with self.assertRaises(RamseySchemaError):
            solve_r33_boundary(True)
        with self.assertRaises(RamseySchemaError):
            solve_r33_boundary(6, node_limit=True)
        with self.assertRaises(RamseySafetyLimitError):
            solve_r33_boundary(6, node_limit=MAX_SEARCH_NODES + 1)
        with self.assertRaises(RamseySchemaError):
            R33SolveResult(status=NODE_LIMIT, nodes_visited=1, refutation=object())  # type: ignore[arg-type]
        with self.assertRaises(RamseySchemaError):
            R33SolveResult(status=REFUTED, nodes_visited=1)
        with self.assertRaises(RamseySchemaError):
            RamseyAssignmentCertificate(
                vertex_count=5,
                formula_dimacs_digest=ZERO_DIGEST,
                assignment_code=True,  # type: ignore[arg-type]
            )

    def test_independent_module_is_source_and_process_isolated(self) -> None:
        independent_path = (
            ROOT / "src" / "proofgraph_ramsey" / "refutation_independent.py"
        )
        tree = ast.parse(independent_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertFalse(
            {"cnf", "semantics", "refutation", "calibration"} & imported
        )

        environment = os.environ.copy()
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = str(ROOT / "src") + (
            os.pathsep + existing if existing else ""
        )
        script = (
            "import sys; import proofgraph_ramsey.refutation_independent; "
            "forbidden={'proofgraph_ramsey.cnf','proofgraph_ramsey.semantics',"
            "'proofgraph_ramsey.refutation','proofgraph_ramsey.calibration'}; "
            "assert forbidden.isdisjoint(sys.modules), forbidden & set(sys.modules)"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    @unittest.skipUnless(
        os.environ.get("PROOFGRAPH_CHECK_HISTORICAL_C5_GENERATOR") == "1",
        "current-generator equality is an explicit historical-baseline check",
    )
    def test_existing_c5_package_lock_remains_current(self) -> None:
        completed = subprocess.run(
            [sys.executable, "tools/lock_graph_c5_package.py", "--check"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)


if __name__ == "__main__":
    unittest.main()
