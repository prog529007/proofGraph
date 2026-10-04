from __future__ import annotations

from copy import deepcopy
import hashlib
import io
from itertools import product
import unittest

from proofgraph_research.stahl_problem import (
    COLORING_PROFILE, StahlInstance, _Formula, encode, known_126_coloring,
    verify_coloring, verify_coloring_independent, write_cnf,
)


def propagate(clauses, assignments):
    values = dict(assignments)
    while True:
        changed = False
        for clause in clauses:
            if any(values.get(abs(literal)) == (literal > 0) for literal in clause):
                continue
            unknown = [literal for literal in clause if abs(literal) not in values]
            if not unknown:
                return False, values
            if len(unknown) == 1:
                literal = unknown[0]
                values[abs(literal)] = literal > 0
                changed = True
        if not changed:
            return True, values


class StahlProblemTests(unittest.TestCase):
    def test_finite_graph_order_counts_and_every_edge(self):
        instance = StahlInstance(11, 4, 45, 125)
        self.assertEqual(len(instance.vertices), 330)
        self.assertEqual(len(instance.edges), 5775)
        self.assertEqual(instance.vertices[0], (1, 2, 3, 4))
        self.assertEqual(instance.vertices[-1], (8, 9, 10, 11))
        self.assertTrue(all(not set(instance.vertices[a]) & set(instance.vertices[b])
                            for a, b in instance.edges))

    def test_unsupported_and_boolean_parameters_reject(self):
        for parameters in ((True, 1, 1, 1), (3, 2, 1, 1), (13, 1, 1, 1),
                           (2, 1, 0, 1), (2, 1, 1, 513)):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                StahlInstance(*parameters)
        with self.assertRaises(ValueError):
            StahlInstance.from_dict({"n": 2, "k": 1, "multiplicity": 1})

    def test_all_small_cardinality_assignments_match_arithmetic(self):
        # Fixed inputs propagate all bidirectional gates: no solver assumption.
        for width in range(1, 8):
            for threshold in range(1, width + 2):
                clauses = []
                formula = _Formula(width, clauses.append)
                formula.at_least(tuple(range(1, width + 1)), threshold)
                for bits in product((False, True), repeat=width):
                    accepted, values = propagate(clauses, dict(enumerate(bits, 1)))
                    with self.subTest(width=width, threshold=threshold, bits=bits):
                        self.assertEqual(accepted, sum(bits) >= threshold)
                        if accepted:
                            self.assertEqual(len(values), formula.variables)

    def test_full_toy_encoding_matches_direct_membership_predicate(self):
        for instance in (StahlInstance(2, 1, 1, 1), StahlInstance(3, 1, 1, 2),
                         StahlInstance(2, 1, 1, 2), StahlInstance(2, 1, 2, 3)):
            clauses = []
            facts = encode(instance, clauses.append)
            count, size = len(instance.vertices), instance.palette_size
            for bits in product((False, True), repeat=count * size):
                palettes = [{c for c in range(size) if bits[a * size + c]}
                            for a in range(count)]
                expected = (all(len(row) >= instance.multiplicity for row in palettes)
                            and all(not palettes[a] & palettes[b] for a, b in instance.edges))
                accepted, values = propagate(clauses, dict(enumerate(bits, 1)))
                self.assertEqual(accepted, expected)
                if accepted:
                    self.assertEqual(len(values), facts["variables"])

    def test_canonical_stream_digest_and_unrestricted_edge_clauses(self):
        instance = StahlInstance(3, 1, 1, 3)
        first, second = io.BytesIO(), io.BytesIO()
        facts = write_cnf(instance, first)
        self.assertEqual(facts, write_cnf(instance, second))
        self.assertEqual(first.getvalue(), second.getvalue())
        self.assertEqual(facts["formula_bytes"], len(first.getvalue()))
        self.assertEqual(facts["formula_digest"], "sha256:" + hashlib.sha256(first.getvalue()).hexdigest())
        clauses = []
        encode(instance, clauses.append)
        self.assertEqual(clauses[:9], [(-1, -4), (-2, -5), (-3, -6),
                                     (-1, -7), (-2, -8), (-3, -9),
                                     (-4, -7), (-5, -8), (-6, -9)])

    def test_known_upper_bound_passes_both_but_not_target_palette(self):
        certificate = known_126_coloring()
        for verifier in (verify_coloring, verify_coloring_independent):
            self.assertTrue(verifier(StahlInstance(11, 4, 45, 126), certificate))
            self.assertFalse(verifier(StahlInstance(11, 4, 45, 125), certificate))

    def test_short_formula_write_cannot_emit_a_valid_identity(self):
        class ShortSink:
            def write(self, payload):
                return len(payload) - 1

        with self.assertRaisesRegex(ValueError, "short write"):
            write_cnf(StahlInstance(2, 1, 1, 1), ShortSink())

    def test_coloring_scope_order_duplicates_and_edges_fail_closed(self):
        instance = StahlInstance(3, 1, 1, 3)
        certificate = {"profile": COLORING_PROFILE, **instance.to_dict(),
                       "vertex_colors": [[0], [1], [2]]}
        mutations = []
        for key, value in (("palette_size", 4), ("multiplicity", True),
                           ("k", 2), ("profile", "untrusted"),
                           ("vertex_colors", [[0], [0], [2]]),
                           ("vertex_colors", [[0], [1], [True]]),
                           ("vertex_colors", [[0], [1], [3]]),
                           ("vertex_colors", [[0], [1]]),
                           ("vertex_colors", [[0, 0], [1], [2]])):
            changed = deepcopy(certificate)
            changed[key] = value
            mutations.append(changed)
        changed = deepcopy(certificate)
        changed["authority"] = "kernel"
        mutations.append(changed)
        for verifier in (verify_coloring, verify_coloring_independent):
            self.assertTrue(verifier(instance, certificate))
            for changed in mutations:
                with self.subTest(verifier=verifier.__name__, changed=changed):
                    self.assertFalse(verifier(instance, changed))


if __name__ == "__main__":
    unittest.main()
