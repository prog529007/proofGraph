import importlib.util
from pathlib import Path
import random
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("leech_check", ROOT / "benchmarks/leech_trees_2026_10_14/check_submission.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class LeechWitnessTests(unittest.TestCase):
    def test_known_examples_and_positive_relabellings(self):
        for edges in ([[1, 2, 1]], [[1, 2, 1], [2, 3, 2]],
                      [[1, 2, 1], [1, 3, 2], [1, 4, 4]],
                      [[1, 2, 1], [2, 3, 3], [3, 4, 2]]):
            self.assertTrue(checker.check(edges, minimum_order=2)["valid"])
            renamed = [[100 - u * 7, 100 - v * 7, w] for u, v, w in edges]
            self.assertTrue(checker.check(renamed, minimum_order=2)["valid"])
            with self.assertRaises(ValueError):
                checker.check(edges)

    def test_malformed_non_trees_and_wrong_distances(self):
        cases = [None, {}, [], [[True, 2, 1]], [[1, 2, 0]], [[1, 2, -1]],
                 [[1, 2, 1.0]], [[0, 2, 1]], [[1, 1, 1]],
                 [[1, 2, 1], [2, 1, 2]], [[1, 2, 1], [3, 4, 2]],
                 [[1, 2, 1], [2, 3, 2], [1, 3, 3], [4, 5, 4]],
                 [[1, 2, 1], [2, 3, 1]], [[1, 2, 100]],
                 [[1, 2, 1], [2, 3, 2], [3, 1, 3]]]
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                checker.check(value, minimum_order=2)

    def test_crosscheck_random_trees_against_floyd_warshall(self):
        rng = random.Random(20261014)
        for _ in range(300):
            n = rng.randrange(2, 10)
            edges = [[v + 1, rng.randrange(v) + 1, rng.randrange(1, 15)] for v in range(1, n)]
            distances = [[0 if i == j else 10**9 for j in range(n)] for i in range(n)]
            for u, v, w in edges:
                distances[u - 1][v - 1] = distances[v - 1][u - 1] = w
            for k in range(n):
                for i in range(n):
                    for j in range(n):
                        distances[i][j] = min(distances[i][j], distances[i][k] + distances[k][j])
            expected = sorted(distances[i][j] for i in range(n) for j in range(i + 1, n)) == list(range(1, n * (n - 1) // 2 + 1))
            try:
                actual = checker.check(edges, minimum_order=2)["valid"]
            except ValueError:
                actual = False
            self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
