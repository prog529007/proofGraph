from __future__ import annotations

import ast
import hashlib
from itertools import permutations
from pathlib import Path
import os
import random
import subprocess
import sys
import unittest

from proofgraph_ramsey.calibration import (
    R33CalibrationEvidence,
    build_r33_calibration_evidence,
    k5_cycle_coloring,
    verify_r33_calibration,
)
from proofgraph_ramsey.canonicalize import (
    canonicalize_coloring,
    relabel_coloring,
    verify_canonicalization_certificate,
)
from proofgraph_ramsey.cnf import (
    RamseyAvoidanceCNF,
    assignment_satisfies_cnf,
    encode_triangle_avoidance_cnf,
    least_falsified_clause_index,
    verify_canonical_dimacs,
    verify_k6_coverage_against_cnf,
)
from proofgraph_ramsey.errors import RamseySafetyLimitError, RamseySchemaError
from proofgraph_ramsey.independent import (
    independent_has_monochromatic_triangle,
    independent_least_monochromatic_witness_code,
    independent_verify_canonicalization,
    independent_verify_k6_coverage,
    independent_verify_triangle_witness,
)
from proofgraph_ramsey.models import (
    BLUE,
    ColorCanonicalizationCertificate,
    CompleteTwoColoring,
    K6CoverageCertificate,
    MonochromaticTriangleWitness,
    R33_ASSIGNMENT_COUNT,
)
from proofgraph_ramsey.semantics import (
    assignment_code_from_coloring,
    assignment_count,
    build_k6_coverage_certificate,
    coloring_from_assignment_code,
    coloring_from_red_bits,
    complete_edges,
    has_monochromatic_triangle,
    least_monochromatic_witness_code,
    make_least_triangle_witness,
    red_bits,
    verify_k6_coverage,
    verify_triangle_witness,
)


ROOT = Path(__file__).resolve().parents[1]


def _reference_canonicalize_coloring(
    coloring: CompleteTwoColoring,
) -> tuple[CompleteTwoColoring, ColorCanonicalizationCertificate]:
    """Straightforward object-and-string reference for differential tests."""

    best_bits, best_permutation = min(
        (
            red_bits(relabel_coloring(coloring, permutation)),
            permutation,
        )
        for permutation in permutations(range(coloring.vertex_count))
    )
    canonical = coloring_from_red_bits(coloring.vertex_count, best_bits)
    return canonical, ColorCanonicalizationCertificate(
        source_payload_digest=coloring.payload_digest,
        canonical_payload_digest=canonical.payload_digest,
        old_to_new=best_permutation,
        canonical_red_bits=best_bits,
    )


def _coloring_from_edge_mask(vertex_count: int, mask: int) -> CompleteTwoColoring:
    edges = complete_edges(vertex_count)
    return CompleteTwoColoring(
        vertex_count=vertex_count,
        red_edges=tuple(
            edge for index, edge in enumerate(edges) if mask & (1 << index)
        ),
    )


class RamseyWireModelTests(unittest.TestCase):
    def test_coloring_round_trip_and_strict_canonical_boundary(self) -> None:
        coloring = k5_cycle_coloring()
        self.assertEqual(
            CompleteTwoColoring.from_bytes(coloring.to_bytes()), coloring
        )
        self.assertEqual(
            CompleteTwoColoring.from_dict(coloring.to_dict()), coloring
        )

        payload = coloring.to_bytes()
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring.from_bytes(payload + b"\n")
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring.from_bytes(
                b'{"red_edges":[],"schema_version":1,"schema_version":1,"vertex_count":5}'
            )
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring.from_dict(
                {
                    **coloring.to_dict(),
                    "unexpected": 0,
                }
            )
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring.from_dict(
                {
                    "red_edges": [],
                    "schema_version": True,
                    "vertex_count": 5,
                }
            )
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring(vertex_count=3, red_edges=((1, 2), (0, 1)))
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring(vertex_count=3, red_edges=((0, 1), (0, 1)))
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring(vertex_count=3, red_edges=((0, 3),))

    def test_triangle_witness_shape_binding_and_semantics(self) -> None:
        coloring = coloring_from_assignment_code(6, 0)
        witness = make_least_triangle_witness(coloring)
        self.assertIsNotNone(witness)
        assert witness is not None
        self.assertEqual(witness.vertices, (0, 1, 2))
        self.assertEqual(witness.color, BLUE)
        self.assertTrue(verify_triangle_witness(coloring, witness))
        self.assertTrue(independent_verify_triangle_witness(coloring, witness))
        self.assertEqual(
            MonochromaticTriangleWitness.from_bytes(witness.to_bytes()), witness
        )

        wrong_binding = MonochromaticTriangleWitness(
            coloring_payload_digest=k5_cycle_coloring().payload_digest,
            vertices=witness.vertices,
            color=witness.color,
        )
        self.assertFalse(verify_triangle_witness(coloring, wrong_binding))
        self.assertFalse(
            independent_verify_triangle_witness(coloring, wrong_binding)
        )
        out_of_range = MonochromaticTriangleWitness(
            coloring_payload_digest=coloring.payload_digest,
            vertices=(0, 1, 6),
            color=BLUE,
        )
        self.assertFalse(verify_triangle_witness(coloring, out_of_range))
        self.assertFalse(
            independent_verify_triangle_witness(coloring, out_of_range)
        )
        with self.assertRaises(RamseySchemaError):
            MonochromaticTriangleWitness(
                coloring_payload_digest=coloring.payload_digest,
                vertices=(0, 0, 1),
                color=BLUE,
            )

    def test_explicit_vertex_count_resolves_empty_bit_ambiguity(self) -> None:
        zero = coloring_from_red_bits(0, "")
        one = coloring_from_red_bits(1, "")
        self.assertNotEqual(zero.payload_digest, one.payload_digest)
        for source in (zero, one):
            canonical, certificate = canonicalize_coloring(source)
            self.assertEqual(canonical.vertex_count, source.vertex_count)
            self.assertTrue(
                verify_canonicalization_certificate(source, certificate)
            )
            self.assertTrue(
                independent_verify_canonicalization(source, certificate)
            )
        with self.assertRaises(RamseySchemaError):
            coloring_from_red_bits(2, "")

    def test_other_wire_models_round_trip(self) -> None:
        source = k5_cycle_coloring()
        _, canonical_certificate = canonicalize_coloring(source)
        self.assertEqual(
            ColorCanonicalizationCertificate.from_bytes(
                canonical_certificate.to_bytes()
            ),
            canonical_certificate,
        )
        coverage = build_k6_coverage_certificate()
        self.assertEqual(
            K6CoverageCertificate.from_bytes(coverage.to_bytes()), coverage
        )
        with self.assertRaises(RamseySchemaError):
            K6CoverageCertificate(entries=(), vertex_count=6.0)  # type: ignore[arg-type]

        class StringSubclass(str):
            pass

        with self.assertRaises(RamseySchemaError):
            K6CoverageCertificate(
                entries=(), algorithm=StringSubclass("complete-assignment-table-least-witness-v1")
            )
        with self.assertRaises(RamseySchemaError):
            ColorCanonicalizationCertificate(
                source_payload_digest=source.payload_digest,
                canonical_payload_digest=source.payload_digest,
                old_to_new=tuple(range(5)),
                canonical_red_bits="0" * 10,
                algorithm=StringSubclass(
                    "exhaustive-color-preserving-lex-red-upper-triangle-v1"
                ),
            )


class RamseySemanticsAndCNFTests(unittest.TestCase):
    def test_every_k5_and_k6_assignment_has_three_way_agreement(self) -> None:
        expected_avoiding = {5: 12, 6: 0}
        for vertex_count in (5, 6):
            formula = encode_triangle_avoidance_cnf(vertex_count)
            avoiding = 0
            for assignment in range(assignment_count(vertex_count)):
                coloring = coloring_from_assignment_code(vertex_count, assignment)
                primary_avoids = not has_monochromatic_triangle(coloring)
                independent_avoids = not independent_has_monochromatic_triangle(
                    coloring
                )
                cnf_avoids = assignment_satisfies_cnf(formula, assignment)
                self.assertEqual(primary_avoids, independent_avoids)
                self.assertEqual(primary_avoids, cnf_avoids)
                self.assertEqual(
                    assignment_code_from_coloring(coloring), assignment
                )
                self.assertEqual(
                    least_monochromatic_witness_code(coloring),
                    independent_least_monochromatic_witness_code(coloring),
                )
                self.assertEqual(
                    least_monochromatic_witness_code(coloring),
                    least_falsified_clause_index(formula, assignment),
                )
                avoiding += primary_avoids
            self.assertEqual(avoiding, expected_avoiding[vertex_count])

    def test_exact_cnf_shape_order_bytes_and_mutations(self) -> None:
        k5 = encode_triangle_avoidance_cnf(5)
        k6 = encode_triangle_avoidance_cnf(6)
        self.assertEqual((k5.variable_count, len(k5.clauses)), (10, 20))
        self.assertEqual((k6.variable_count, len(k6.clauses)), (15, 40))
        self.assertEqual(
            k5.dimacs_digest,
            "sha256:9777c3f26ee788b44c93167eeb0d675e8aeebf02d13080f29a31d885a08e4fe8",
        )
        self.assertEqual(
            k6.dimacs_digest,
            "sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e",
        )
        self.assertEqual(
            k6.variable_edges[:5],
            ((0, 1), (0, 2), (0, 3), (0, 4), (0, 5)),
        )
        self.assertEqual(
            k6.clauses[:4],
            ((-1, -2, -6), (1, 2, 6), (-1, -3, -7), (1, 3, 7)),
        )
        self.assertTrue(verify_canonical_dimacs(5, k5.to_dimacs_bytes()))
        self.assertTrue(verify_canonical_dimacs(6, k6.to_dimacs_bytes()))
        self.assertFalse(
            verify_canonical_dimacs(6, k6.to_dimacs_bytes() + b"\n")
        )
        mutated = list(k6.clauses)
        mutated[0], mutated[1] = mutated[1], mutated[0]
        with self.assertRaises(RamseySchemaError):
            RamseyAvoidanceCNF(
                vertex_count=6,
                variable_edges=k6.variable_edges,
                clauses=tuple(mutated),
            )

    def test_k5_color_preserving_orbits_and_fixed_relabelings(self) -> None:
        canonical_bits: set[str] = set()
        avoiding_bits: set[str] = set()
        for assignment in range(assignment_count(5)):
            coloring = coloring_from_assignment_code(5, assignment)
            _, certificate = canonicalize_coloring(coloring)
            canonical_bits.add(certificate.canonical_red_bits)
            if not has_monochromatic_triangle(coloring):
                avoiding_bits.add(certificate.canonical_red_bits)
        self.assertEqual(len(canonical_bits), 34)
        self.assertEqual(len(avoiding_bits), 1)

        fixture = k5_cycle_coloring()
        target, _ = canonicalize_coloring(fixture)
        for permutation in permutations(range(5)):
            relabeled = relabel_coloring(fixture, permutation)
            canonical, certificate = canonicalize_coloring(relabeled)
            self.assertEqual(canonical.payload_digest, target.payload_digest)
            self.assertTrue(
                verify_canonicalization_certificate(relabeled, certificate)
            )
            self.assertTrue(
                independent_verify_canonicalization(relabeled, certificate)
            )

    def test_global_color_swap_is_not_a_canonicalization_symmetry(self) -> None:
        coloring = CompleteTwoColoring(vertex_count=4, red_edges=((0, 1),))
        red = set(coloring.red_edges)
        complement = CompleteTwoColoring(
            vertex_count=4,
            red_edges=tuple(
                edge
                for edge in (
                    (0, 1),
                    (0, 2),
                    (0, 3),
                    (1, 2),
                    (1, 3),
                    (2, 3),
                )
                if edge not in red
            ),
        )
        _, first = canonicalize_coloring(coloring)
        _, second = canonicalize_coloring(complement)
        self.assertNotEqual(first.canonical_red_bits, second.canonical_red_bits)


class RamseyCanonicalizationDifferentialTests(unittest.TestCase):
    def assert_matches_reference(self, coloring: CompleteTwoColoring) -> None:
        expected = _reference_canonicalize_coloring(coloring)
        actual = canonicalize_coloring(coloring)
        self.assertEqual(actual, expected)
        self.assertTrue(independent_verify_canonicalization(coloring, actual[1]))

    def test_exhaustive_colorings_through_five_vertices(self) -> None:
        for vertex_count in range(6):
            edge_total = len(complete_edges(vertex_count))
            for mask in range(1 << edge_total):
                coloring = _coloring_from_edge_mask(vertex_count, mask)
                self.assert_matches_reference(coloring)

    def test_deterministic_random_colorings_at_six_through_eight_vertices(
        self,
    ) -> None:
        generator = random.Random(0xC0110A)
        for vertex_count, sample_count in ((6, 4), (7, 3), (8, 2)):
            edge_total = len(complete_edges(vertex_count))
            for _ in range(sample_count):
                coloring = _coloring_from_edge_mask(
                    vertex_count,
                    generator.getrandbits(edge_total),
                )
                self.assert_matches_reference(coloring)

    def test_ties_empty_widths_and_leading_zero_bits(self) -> None:
        identity_by_order = {
            vertex_count: tuple(range(vertex_count)) for vertex_count in range(6)
        }
        for vertex_count in range(6):
            edge_total = len(complete_edges(vertex_count))
            for mask in (0, (1 << edge_total) - 1):
                coloring = _coloring_from_edge_mask(vertex_count, mask)
                self.assert_matches_reference(coloring)
                _, certificate = canonicalize_coloring(coloring)
                self.assertEqual(
                    certificate.old_to_new,
                    identity_by_order[vertex_count],
                )

        cycle_six = CompleteTwoColoring(
            vertex_count=6,
            red_edges=((0, 1), (0, 5), (1, 2), (2, 3), (3, 4), (4, 5)),
        )
        self.assert_matches_reference(cycle_six)

        one_edge = CompleteTwoColoring(vertex_count=8, red_edges=((0, 1),))
        self.assert_matches_reference(one_edge)
        _, certificate = canonicalize_coloring(one_edge)
        self.assertEqual(len(certificate.canonical_red_bits), 28)
        self.assertTrue(certificate.canonical_red_bits.startswith("0"))
        self.assertEqual(certificate.canonical_red_bits.count("1"), 1)

    def test_independent_verifier_rejects_nonminimal_and_later_tie_mappings(
        self,
    ) -> None:
        source = CompleteTwoColoring(
            vertex_count=6,
            red_edges=((0, 1), (0, 3), (1, 4), (2, 3), (2, 5), (4, 5)),
        )
        _, expected = canonicalize_coloring(source)
        identity = tuple(range(source.vertex_count))
        self.assertNotEqual(expected.old_to_new, identity)
        identity_coloring = relabel_coloring(source, identity)
        nonminimal = ColorCanonicalizationCertificate(
            source_payload_digest=source.payload_digest,
            canonical_payload_digest=identity_coloring.payload_digest,
            old_to_new=identity,
            canonical_red_bits=red_bits(identity_coloring),
        )
        self.assertFalse(
            independent_verify_canonicalization(source, nonminimal)
        )

        all_red = CompleteTwoColoring(
            vertex_count=5,
            red_edges=complete_edges(5),
        )
        canonical, first = canonicalize_coloring(all_red)
        self.assertEqual(first.old_to_new, tuple(range(5)))
        later_tie = ColorCanonicalizationCertificate(
            source_payload_digest=all_red.payload_digest,
            canonical_payload_digest=canonical.payload_digest,
            old_to_new=(0, 1, 2, 4, 3),
            canonical_red_bits=first.canonical_red_bits,
        )
        self.assertFalse(
            independent_verify_canonicalization(all_red, later_tie)
        )


class RamseyCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.coverage = build_k6_coverage_certificate()

    def test_complete_coverage_replays_three_ways(self) -> None:
        self.assertEqual(len(self.coverage.entries), R33_ASSIGNMENT_COUNT)
        self.assertEqual(
            self.coverage.payload_digest,
            "sha256:c868ab290e57c380cf175315fcbea8a7b82130a55daf869fcf08f675927d4f48",
        )
        self.assertTrue(verify_k6_coverage(self.coverage))
        self.assertTrue(verify_k6_coverage_against_cnf(self.coverage))
        self.assertTrue(independent_verify_k6_coverage(self.coverage))

    def test_bitmask_generation_matches_object_semantics_exhaustively(
        self,
    ) -> None:
        for assignment, claimed_witness in self.coverage.entries:
            coloring = coloring_from_assignment_code(6, assignment)
            self.assertEqual(
                claimed_witness,
                least_monochromatic_witness_code(coloring),
                assignment,
            )
            self.assertEqual(
                claimed_witness,
                independent_least_monochromatic_witness_code(coloring),
                assignment,
            )

    def test_truncation_reordering_and_later_valid_witness_rejected(self) -> None:
        truncated = K6CoverageCertificate(entries=self.coverage.entries[:-1])
        self.assertFalse(verify_k6_coverage(truncated))
        self.assertFalse(verify_k6_coverage_against_cnf(truncated))
        self.assertFalse(independent_verify_k6_coverage(truncated))

        reordered_entries = list(self.coverage.entries)
        reordered_entries[0], reordered_entries[1] = (
            reordered_entries[1],
            reordered_entries[0],
        )
        reordered = K6CoverageCertificate(entries=tuple(reordered_entries))
        self.assertFalse(verify_k6_coverage(reordered))
        self.assertFalse(verify_k6_coverage_against_cnf(reordered))
        self.assertFalse(independent_verify_k6_coverage(reordered))

        # Assignment zero is all blue.  Code 3 is a valid blue-triangle
        # witness, but code 1 is the required least witness.
        later_entries = list(self.coverage.entries)
        later_entries[0] = (0, 3)
        later = K6CoverageCertificate(entries=tuple(later_entries))
        self.assertFalse(verify_k6_coverage(later))
        self.assertFalse(verify_k6_coverage_against_cnf(later))
        self.assertFalse(independent_verify_k6_coverage(later))

        # Flipping the colour bit keeps the same triangle but claims the one
        # colour it cannot have.  Exercise all-blue, mixed, and all-red rows.
        for assignment in (0, 12_345, R33_ASSIGNMENT_COUNT - 1):
            wrong_color_entries = list(self.coverage.entries)
            expected_assignment, witness_code = wrong_color_entries[assignment]
            wrong_color_entries[assignment] = (
                expected_assignment,
                witness_code ^ 1,
            )
            wrong_color = K6CoverageCertificate(
                entries=tuple(wrong_color_entries)
            )
            with self.subTest(assignment=assignment):
                self.assertFalse(verify_k6_coverage(wrong_color))
                self.assertFalse(verify_k6_coverage_against_cnf(wrong_color))
                self.assertFalse(independent_verify_k6_coverage(wrong_color))

    def test_composite_r33_conjunction(self) -> None:
        evidence = R33CalibrationEvidence(
            k5_lower_bound_coloring=k5_cycle_coloring(),
            k6_upper_bound_coverage=self.coverage,
        )
        self.assertTrue(verify_r33_calibration(evidence))
        self.assertTrue(verify_r33_calibration(build_r33_calibration_evidence()))


class RamseyBoundaryTests(unittest.TestCase):
    def test_safety_caps(self) -> None:
        with self.assertRaises(RamseySafetyLimitError):
            assignment_count(7)
        with self.assertRaises(RamseySafetyLimitError):
            canonicalize_coloring(CompleteTwoColoring(vertex_count=9, red_edges=()))
        with self.assertRaises(RamseySafetyLimitError):
            encode_triangle_avoidance_cnf(13)
        with self.assertRaises(RamseySchemaError):
            CompleteTwoColoring(vertex_count=65, red_edges=())

    def test_public_verifiers_fail_closed_on_wrong_exact_types(self) -> None:
        class ColoringSubclass(CompleteTwoColoring):
            pass

        class WitnessSubclass(MonochromaticTriangleWitness):
            pass

        class CoverageSubclass(K6CoverageCertificate):
            pass

        coloring = coloring_from_assignment_code(6, 0)
        witness = make_least_triangle_witness(coloring)
        assert witness is not None
        coloring_subclass = ColoringSubclass(
            vertex_count=coloring.vertex_count, red_edges=coloring.red_edges
        )
        witness_subclass = WitnessSubclass(
            coloring_payload_digest=witness.coloring_payload_digest,
            vertices=witness.vertices,
            color=witness.color,
        )
        coverage_subclass = CoverageSubclass(entries=())
        self.assertFalse(verify_triangle_witness(coloring_subclass, witness))
        self.assertFalse(verify_triangle_witness(coloring, witness_subclass))
        self.assertFalse(
            independent_verify_triangle_witness(coloring_subclass, witness)
        )
        self.assertFalse(verify_k6_coverage(coverage_subclass))
        self.assertFalse(independent_verify_k6_coverage(coverage_subclass))
        self.assertFalse(verify_r33_calibration(object()))  # type: ignore[arg-type]
        with self.assertRaises(RamseySchemaError):
            R33CalibrationEvidence(
                k5_lower_bound_coloring=object(),  # type: ignore[arg-type]
                k6_upper_bound_coverage=K6CoverageCertificate(entries=()),
            )

    def test_independent_import_is_process_isolated_and_source_clean(self) -> None:
        independent_path = ROOT / "src" / "proofgraph_ramsey" / "independent.py"
        tree = ast.parse(independent_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertFalse(
            {"semantics", "canonicalize", "cnf", "calibration"} & imported
        )

        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        script = (
            "import sys; import proofgraph_ramsey.independent; "
            "forbidden={'proofgraph_ramsey.semantics','proofgraph_ramsey.cnf',"
            "'proofgraph_ramsey.canonicalize','proofgraph_ramsey.calibration'}; "
            "assert forbidden.isdisjoint(sys.modules), forbidden & set(sys.modules)"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)


class RamseyHistoricalPackageLockTests(unittest.TestCase):
    FROZEN_C5_PACKAGE_DIGESTS = {
        "acceptance_policy.yaml": (
            "c9afc70d9ce87eaf1cd59ce2af9a1407e644cc980999dfad951a0fb3b3d67d7e"
        ),
        "problem.yaml": (
            "c6bd9fdff4c122cee414f02474dbd79c93ccb49fe46b822696ff9017a7c39b7c"
        ),
        "reproduction_commands.lock.json": (
            "f0e76d5e4c32c749debf271cbfdb7f6240ad42fa764940330f05bba0e593d7e9"
        ),
        "reproduction/Audit.lean": (
            "e512532cfb85f810d9aff233f22377b7c8724fc3037e16b04d951a1dec91b2a3"
        ),
        "reproduction/Verification.lean": (
            "160037618632c7867df27c49529e6c3a80e700ddf7cecd59c3ffc7464b3c8233"
        ),
        "toolchain.lock.json": (
            "564fb48d937e96eb74bc8aa45a7550e069e7df109054c80451f989fd9e6bdcf4"
        ),
        "validator_implementations.lock.json": (
            "b13847a24a14c87f4410f329edc0b53eb824b405a7748203a4fc2143792505b6"
        ),
        "validator_registry.yaml": (
            "8381f7647703a6bd0f16d9f1c72f3b2ee6b7dc7f17e1a165fb0fe06280aeb3e3"
        ),
    }

    def test_existing_c5_package_bytes_remain_frozen(self) -> None:
        package = ROOT / "problems" / "graph_c5_calibration"
        for relative, expected in self.FROZEN_C5_PACKAGE_DIGESTS.items():
            with self.subTest(relative=relative):
                actual = hashlib.sha256((package / relative).read_bytes()).hexdigest()
                self.assertEqual(actual, expected)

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
