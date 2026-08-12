from __future__ import annotations

import math
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.scheduler import CandidateAction, DeterministicScheduler


def digest(label: str) -> str:
    return sha256_digest(label.encode())


def action(label: str, **changes: float) -> CandidateAction:
    values = {
        "root_leverage": 1.0,
        "probability_of_progress": 0.5,
        "checkability": 1.0,
        "information_gain": 0.0,
        "reuse_value": 0.0,
        "diversity_bonus": 0.0,
        "expected_cost": 1.0,
        "correlation_penalty": 0.0,
    }
    values.update(changes)
    return CandidateAction(
        action_digest=digest(label),
        claim_digest=digest("claim"),
        node_spec_digest=digest(f"node:{label}"),
        strategy_id=label,
        **values,
    )


class SchedulerTests(unittest.TestCase):
    def test_formula_prioritizes_leverage_information_and_cost(self) -> None:
        scheduler = DeterministicScheduler(digest("policy"))
        cheap = action("cheap", expected_cost=0.5)
        informative = action("informative", information_gain=2.0)
        correlated = action(
            "correlated", information_gain=2.0, correlation_penalty=10.0
        )
        decision = scheduler.select((cheap, correlated, informative))
        self.assertEqual(decision.selected, informative)
        self.assertEqual(decision.selection_probability, 1.0)
        self.assertEqual(decision.candidates[-1], correlated)

    def test_ties_break_by_stable_digest(self) -> None:
        scheduler = DeterministicScheduler(digest("policy"))
        left, right = action("left"), action("right")
        decision = scheduler.select((right, left))
        self.assertEqual(
            decision.selected.action_digest,
            min(left.action_digest, right.action_digest),
        )

    def test_invalid_cost_probability_nan_and_duplicates_fail(self) -> None:
        for changes in (
            {"expected_cost": 0.0},
            {"probability_of_progress": 2.0},
            {"information_gain": math.nan},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                action("bad", **changes)
        scheduler = DeterministicScheduler(digest("policy"))
        duplicate = action("same")
        with self.assertRaises(ValueError):
            scheduler.select((duplicate, duplicate))


if __name__ == "__main__":
    unittest.main()

