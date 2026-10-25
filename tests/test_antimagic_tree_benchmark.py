import importlib.util
import itertools
from pathlib import Path
import unittest


SOURCE = Path(__file__).resolve().parents[1] / "benchmarks/antimagic_trees_2026_10_25/check_submission.py"
SPEC = importlib.util.spec_from_file_location("antimagic_tree_check", SOURCE)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AntimagicTreeCheckerTests(unittest.TestCase):
    def test_empty_labeling_of_one_vertex_and_single_edge_exception(self):
        self.assertTrue(MODULE.check({"n": 1, "edges": [], "labels": []})["valid"])
        result = MODULE.check({"n": 2, "edges": [[0, 1]], "labels": [1]})
        self.assertFalse(result["valid"])
        self.assertFalse(result["in_conjecture_domain"])
        self.assertEqual(result["first_collision"], {"vertices": [0, 1], "sum": 1})


    def test_success_checks_nonadjacent_vertices_as_well(self):
        witness = {"n": 4, "edges": [[0, 1], [1, 2], [2, 3]], "labels": [1, 3, 2]}
        self.assertEqual(MODULE.check(witness)["vertex_sums"], [1, 4, 5, 2])
        witness["labels"] = [1, 2, 3]
        result = MODULE.check(witness)
        self.assertFalse(result["valid"])
        self.assertEqual(result["first_collision"], {"vertices": [1, 3], "sum": 3})


    def test_rejects_false_tree_or_nonbijection(self):
        for value in [
            {"n": 4, "edges": [[0, 1], [1, 2], [2, 0]], "labels": [1, 2, 3]},
            {"n": 3, "edges": [[0, 1], [1, 0]], "labels": [1, 2]},
            {"n": 3, "edges": [[0, 1], [1, 2]], "labels": [True, 2]},
            {"n": 3, "edges": [[0, 1], [1, 2]], "labels": [1, 1]},
        ]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                MODULE.check(value)

    def test_all_labelings_of_small_paths_and_stars_against_direct_pair_checks(self):
        for n in range(2, 8):
            for edges in [
                [[i, i + 1] for i in range(n - 1)],
                [[0, i] for i in range(1, n)],
            ]:
                for labels in itertools.permutations(range(1, n)):
                    expected = all(
                        sum(label for edge, label in zip(edges, labels) if u in edge)
                        != sum(label for edge, label in zip(edges, labels) if v in edge)
                        for u, v in itertools.combinations(range(n), 2)
                    )
                    result = MODULE.check({"n": n, "edges": edges, "labels": list(labels)})
                    self.assertEqual(result["valid"], expected)
                    self.assertFalse(result["universal_theorem_certified"])


if __name__ == "__main__":
    unittest.main()
