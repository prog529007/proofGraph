"""Check the benchmark's integer threshold against direct vote enumeration."""

import importlib.util
import hashlib
from itertools import combinations
from pathlib import Path
import random
import tempfile
import unittest


PATH = Path(__file__).resolve().parents[1] / "benchmarks/condorcet_2026_10_21/check_submission.py"
SPEC = importlib.util.spec_from_file_location("condorcet_checker", PATH)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def direct_winning_committee(rankings, size):
    candidates = len(rankings[0])
    positions = [{candidate: rank for rank, candidate in enumerate(row)} for row in rankings]
    for committee in combinations(range(1, candidates + 1), size):
        if all(2 * sum(all(position[outsider] < position[member] for member in committee)
                       for position in positions) < len(rankings)
               for outsider in range(1, candidates + 1) if outsider not in committee):
            return list(committee)
    return None


class CondorcetBenchmarkTests(unittest.TestCase):
    def test_exactly_half_suffices_to_overthrow(self):
        result = checker.evaluate([(1, 2, 3, 4), (4, 3, 2, 1)])
        self.assertFalse(result["accepted"])
        self.assertEqual(result["overthrow_threshold_votes"], 1)
        self.assertEqual(result["winning_committee"], [1, 2, 4])
        self.assertEqual(result["committees_checked"], 2)

    def test_odd_electorate_requires_rounding_up(self):
        rankings = [(1, 2, 3, 4), (4, 3, 2, 1), (1, 4, 2, 3)]
        result = checker.evaluate(rankings)
        self.assertEqual(result["overthrow_threshold_votes"], 2)
        self.assertEqual(result["winning_committee"], [1, 2, 3])

    def test_nonexistence_path_on_known_majority_cycle(self):
        rankings = [(1, 2, 3, 4), (2, 3, 1, 4), (3, 1, 2, 4)]
        result = checker.evaluate(rankings, committee_size=1)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["committees_checked"], 4)
        self.assertNotIn("winning_committee", result)

    def test_bitsets_match_direct_counts(self):
        rng = random.Random(20261021)
        for voters in range(1, 8):
            for candidates in range(4, 8):
                for repeat in range(6):
                    rankings = [tuple(rng.sample(range(1, candidates + 1), candidates)) for _ in range(voters)]
                    for size in (1, 2, 3):
                        expected = direct_winning_committee(rankings, size)
                        actual = checker.evaluate(rankings, size)
                        with self.subTest(voters=voters, candidates=candidates, repeat=repeat, size=size):
                            self.assertEqual(actual["accepted"], expected is None)
                            self.assertEqual(actual.get("winning_committee"), expected)

    def test_matrix_format_rejects_malformed_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "rankings.txt"
            for text in ("", "1 2 3\n", "1 2 3 3\n", "0 1 2 3\n", "1 2 3 4\n1 2 3\n", "1 2 3 4\n\n", "1 2 3 x\n"):
                path.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    checker.load_rankings(path)
            path.write_text("3 1 4 2\n1 2 3 4\n4 2 1 3\n")
            rankings, digest = checker.load_rankings(path)
            self.assertEqual(rankings, [(3, 1, 4, 2), (1, 2, 3, 4), (4, 2, 1, 3)])
            self.assertEqual(digest, hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
