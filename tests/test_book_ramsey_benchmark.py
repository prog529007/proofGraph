import importlib.util
import itertools
import json
from pathlib import Path
import random
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "benchmarks/book_ramsey_2026_10_14"
spec = importlib.util.spec_from_file_location("book_check", PACKAGE / "check_submission.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def encode(n, edges):
    edges = {tuple(sorted(edge)) for edge in edges}
    return {"n": n, "adjacency": "".join("1" if (u, v) in edges else "0"
            for v in range(1, 4*n-2) for u in range(v))}


def brute(n, bits):
    vertices = 4*n-2
    matrix = [[False] * vertices for _ in range(vertices)]
    for (u, v), bit in zip(((u, v) for v in range(1, vertices) for u in range(v)), bits):
        matrix[u][v] = matrix[v][u] = bit == "1"
    for u, v in itertools.combinations(range(vertices), 2):
        color = matrix[u][v]
        pages = n-1 if color else n
        others = [w for w in range(vertices) if w not in (u, v)]
        for subset in itertools.combinations(others, pages):
            if all(matrix[u][w] == color and matrix[v][w] == color for w in subset):
                return False
    return True


class BookRamseyTests(unittest.TestCase):
    def test_known_small_witness_and_relabellings(self):
        self.assertTrue(checker.check({"n": 1, "adjacency": "0"})["valid"])
        for permutation in itertools.permutations(range(6)):
            edges = [(permutation[i], permutation[(i+1) % 6]) for i in range(6)]
            result = checker.check(encode(2, edges))
            self.assertTrue(result["valid"])
            self.assertFalse(result["novelty_certified"])
            self.assertFalse(result["general_construction_certified"])

    def test_forbidden_books_not_induced(self):
        for bits in ("0"*15, "1"*15):
            result = checker.check({"n": 2, "adjacency": bits})
            self.assertFalse(result["valid"])
            self.assertIsNotNone(result["first_forbidden_book"])

    def test_malformed(self):
        for value in (None, [], {}, {"n": True, "adjacency": "0"},
                      {"n": 0, "adjacency": ""}, {"n": 1001, "adjacency": ""},
                      {"n": 2.0, "adjacency": "0"*15}, {"n": 2, "adjacency": [0]*15},
                      {"n": 2, "adjacency": "0"*14}, {"n": 2, "adjacency": "2"*15},
                      {"n": 1, "adjacency": "0", "extra": True}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checker.check(value)

    def test_all_graphs_n2_against_independent_subgraph_enumeration(self):
        for i in range(1 << 15):
            bits = format(i, "015b")
            self.assertEqual(checker.check({"n": 2, "adjacency": bits})["valid"], brute(2, bits))

    def test_larger_random_graphs_against_subgraph_enumeration(self):
        rng = random.Random(20261014)
        for n in (3, 4, 5):
            for _ in range(100):
                bits = "".join(rng.choice("01") for _ in range((4*n-2)*(4*n-3)//2))
                self.assertEqual(checker.check({"n": n, "adjacency": bits})["valid"], brute(n, bits))

    def test_protocol_is_eight_hour_native_control_pair(self):
        protocol = json.loads((PACKAGE / "protocol.json").read_text())
        self.assertEqual(protocol["wall_time_hours_per_arm"], 8)
        self.assertEqual(protocol["final_reporting_minutes_inside_budget"], 48)
        self.assertEqual(protocol["adaptive"]["workers"], 8)
        self.assertEqual(protocol["control"]["researchers"], 1)
        self.assertFalse(protocol["control"]["proofgraph_imports"])
        self.assertEqual(protocol["model"], "gpt-6.1-sol")
        self.assertEqual(protocol["reasoning_effort"], "xhigh")


if __name__ == "__main__":
    unittest.main()
