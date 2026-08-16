from __future__ import annotations

import ast
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
import unittest

from proofgraph_sat.errors import (
    SATDimacsError,
    SATSafetyLimitError,
    SATSchemaError,
)
from proofgraph_sat.lrat import LRATReplayResult, replay_lrat, verify_lrat
from proofgraph_sat.lrat_independent import (
    IndependentLRATReplayResult,
    independent_replay_lrat,
    independent_verify_lrat,
)
from proofgraph_sat.lrat_models import (
    DEFAULT_LRAT_LIMITS,
    LRATLimits,
    MAX_LRAT_REPLAY_LITERAL_VISITS,
)


ROOT = Path(__file__).resolve().parents[1]
LRAT_FAILURE = (SATSchemaError, SATDimacsError, SATSafetyLimitError)

# Initial formula already has an empty clause.  The proof must nevertheless
# add and verify a new, dense-id empty clause.
# These fixtures are independently replayed by the Python, C, and Lean
# conformance slices. That is not ProofGraph validator registration.
INITIAL_EMPTY_CNF = b"p cnf 1 1\n0\n"
INITIAL_EMPTY_LRAT = b"2 0 1 0\n"

# Pigeonhole principle PHP(2,1): both pigeons must use the only hole, while
# the third clause forbids their collision.  Hints 1,2 propagate x1,x2 and
# hint 3 conflicts under the empty learned clause's empty assumptions.
PHP_2_1_CNF = b"p cnf 2 3\n1 0\n2 0\n-1 -2 0\n"
PHP_2_1_RUP = b"4 -2 0 1 3 0\n5 0 2 4 0\n"

# Independently Lean-checked non-vacuous RAT and deletion fixture.  Its first
# addition has pivot 3 and exactly one active -3 partner (clause 5).  LRAT
# checks asymmetric tautology of C ∪ (D \ {-pivot}), negating all of that
# union before replaying group hints.  Deletion consumes no learned-clause id.
RAT_DELETE_CNF = (
    b"p cnf 4 5\n"
    b"1 2 0\n"
    b"1 -2 0\n"
    b"-1 2 0\n"
    b"-1 -2 0\n"
    b"-3 -4 0\n"
)
RAT_DELETE_LRAT = (
    b"6 3 4 0 -5 0\n"
    b"1 d 5 6 0\n"
    b"7 1 0 1 2 0\n"
    b"8 0 7 3 4 0\n"
)

# Two-group fixture makes omitted/duplicate/out-of-order coverage independently
# observable rather than relying only on the one-group lock. It contains no
# initial units, so both the strict profile and the pinned Lean kernel path
# accept the same guided trace.
TWO_GROUP_RAT_CNF = (
    b"p cnf 4 6\n"
    b"1 3 0\n"
    b"1 -3 0\n"
    b"2 4 0\n"
    b"2 -4 0\n"
    b"-1 -2 0\n"
    b"-1 -2 0\n"
)
TWO_GROUP_RAT_LRAT = (
    b"7 1 0 -5 1 2 -6 1 2 0\n"
    b"8 2 0 3 4 0\n"
    b"9 0 7 8 5 0\n"
)


def _both(formula: bytes, proof: bytes) -> tuple[object, object]:
    return replay_lrat(formula, proof), independent_replay_lrat(formula, proof)


def _reject_both(
    testcase: unittest.TestCase,
    formula: bytes,
    proof: bytes,
    *,
    limits: LRATLimits = DEFAULT_LRAT_LIMITS,
) -> None:
    with testcase.assertRaises(LRAT_FAILURE):
        replay_lrat(formula, proof, limits=limits)
    with testcase.assertRaises(LRAT_FAILURE):
        independent_replay_lrat(formula, proof, limits=limits)


class LRATPositiveConformanceTests(unittest.TestCase):
    def assert_same_facts(
        self, primary: LRATReplayResult, independent: IndependentLRATReplayResult
    ) -> None:
        self.assertEqual(primary.formula_payload_digest, independent.formula_payload_digest)
        self.assertEqual(primary.proof_payload_digest, independent.proof_payload_digest)
        self.assertEqual(primary.formula_variable_count, independent.formula_variable_count)
        self.assertEqual(primary.formula_clause_count, independent.formula_clause_count)
        self.assertEqual(primary.proof_byte_count, independent.proof_byte_count)
        self.assertEqual(primary.proof_step_count, independent.proof_step_count)
        self.assertEqual(primary.addition_count, independent.addition_count)
        self.assertEqual(primary.deletion_count, independent.deletion_count)
        self.assertEqual(primary.final_empty_clause_id, independent.final_empty_clause_id)
        self.assertEqual(primary.proof_format, "dense-full-lrat-text-v1")
        self.assertEqual(primary.proof_format, independent.proof_format)

    def test_initial_empty_requires_new_empty_addition(self) -> None:
        primary, independent = _both(INITIAL_EMPTY_CNF, INITIAL_EMPTY_LRAT)
        self.assert_same_facts(primary, independent)
        self.assertEqual(primary.formula_variable_count, 1)
        self.assertEqual(primary.formula_clause_count, 1)
        self.assertEqual(primary.final_empty_clause_id, 2)
        self.assertEqual(primary.addition_count, 1)
        self.assertEqual(primary.deletion_count, 0)
        self.assertEqual(
            primary.formula_payload_digest,
            "sha256:f364ffcd5393d01f269f71f59f1015a0238ca88f3a9b6ae3483961cf0451880b",
        )
        self.assertEqual(
            primary.proof_payload_digest,
            "sha256:c691fcc163ea87984efb492e1e16b69e31c4afb07c47284924aabd3371113d7e",
        )
        self.assertTrue(verify_lrat(INITIAL_EMPTY_CNF, INITIAL_EMPTY_LRAT))
        self.assertTrue(
            independent_verify_lrat(INITIAL_EMPTY_CNF, INITIAL_EMPTY_LRAT)
        )

    def test_php_two_one_flat_rup(self) -> None:
        primary, independent = _both(PHP_2_1_CNF, PHP_2_1_RUP)
        self.assert_same_facts(primary, independent)
        self.assertEqual(primary.formula_variable_count, 2)
        self.assertEqual(primary.formula_clause_count, 3)
        self.assertEqual(primary.proof_step_count, 2)
        self.assertEqual(primary.final_empty_clause_id, 5)
        self.assertEqual(
            primary.formula_payload_digest,
            "sha256:3d47848ba573b90cf78780efbcd7ed77a3f512cd3d63b2923ff20c741651c498",
        )
        self.assertEqual(
            primary.proof_payload_digest,
            "sha256:60651b57937814bf5f76ee9e53567f6e3961f8dbb723caada571694f9f6f313a",
        )

    def test_locked_nonvacuous_rat_and_deletion(self) -> None:
        primary, independent = _both(RAT_DELETE_CNF, RAT_DELETE_LRAT)
        self.assert_same_facts(primary, independent)
        self.assertEqual(primary.proof_step_count, 4)
        self.assertEqual(primary.addition_count, 3)
        self.assertEqual(primary.deletion_count, 1)
        self.assertEqual(primary.final_empty_clause_id, 8)
        self.assertEqual(
            primary.formula_payload_digest,
            "sha256:ab546e6c188c42283be0d14887515bf069e42b2f06430d16688d50ea5ade7a8a",
        )
        self.assertEqual(
            primary.proof_payload_digest,
            "sha256:174a573caf2a23fbde88bf5e65e97343c416af3f2ba61389da64fadb53151124",
        )

    def test_extra_two_group_rat_fixture(self) -> None:
        primary, independent = _both(TWO_GROUP_RAT_CNF, TWO_GROUP_RAT_LRAT)
        self.assert_same_facts(primary, independent)
        self.assertEqual(primary.final_empty_clause_id, 9)
        self.assertEqual(
            primary.formula_payload_digest,
            "sha256:ea80e3b4a6fc664b3784ba8059b12128516096c10ad6c1edbf9e505941670e22",
        )
        self.assertEqual(
            primary.proof_payload_digest,
            "sha256:bc2db4b071890ebc40facb0772be4488466b21aedbee643f0129766525d9e3ad",
        )


class LRATStrictWireMutationTests(unittest.TestCase):
    def test_formula_is_reparsed_raw_and_identity_changes(self) -> None:
        primary, independent = _both(PHP_2_1_CNF, PHP_2_1_RUP)
        reordered = b"p cnf 2 3\n2 0\n1 0\n-1 -2 0\n"
        reordered_proof = b"4 -2 0 2 3 0\n5 0 1 4 0\n"
        # Clause-id-sensitive hints are adjusted for the reordered formula;
        # each verifier still regenerates and reports the new raw identity.
        p2, i2 = _both(reordered, reordered_proof)
        self.assertNotEqual(primary.formula_payload_digest, p2.formula_payload_digest)
        self.assertNotEqual(independent.formula_payload_digest, i2.formula_payload_digest)
        self.assertEqual(p2.formula_payload_digest, i2.formula_payload_digest)
        for bad in (bytearray(PHP_2_1_CNF), memoryview(PHP_2_1_CNF), None):
            with self.subTest(type=type(bad).__name__):
                _reject_both(self, bad, PHP_2_1_RUP)  # type: ignore[arg-type]

        class BytesSubclass(bytes):
            pass

        for formula, proof in (
            (BytesSubclass(PHP_2_1_CNF), PHP_2_1_RUP),
            (PHP_2_1_CNF, BytesSubclass(PHP_2_1_RUP)),
            (PHP_2_1_CNF, True),
        ):
            with self.subTest(formula_type=type(formula), proof_type=type(proof)):
                _reject_both(self, formula, proof)  # type: ignore[arg-type]

    def test_non_dense_and_reused_addition_labels(self) -> None:
        for proof in (
            b"99 0 1 2 3 0\n",
            b"100 0 1 2 3 0\n",
            b"3 0 1 2 3 0\n",
            b"5 1 0 -3 1 -4 1 0\n1 d 5 0\n5 0 1 2 3 0\n",
        ):
            with self.subTest(proof=proof):
                formula = RAT_DELETE_CNF if b"-3" in proof else PHP_2_1_CNF
                _reject_both(self, formula, proof)

    def test_exact_deletion_prefix_sorted_unique_active_targets(self) -> None:
        mutations = (
            RAT_DELETE_LRAT.replace(b"1 d 5 6 0", b"2 d 5 6 0"),
            RAT_DELETE_LRAT.replace(b"1 d 5 6 0", b"d 5 6 0"),
            RAT_DELETE_LRAT.replace(b"1 d 5 6 0", b"1 d 5 5 0"),
            RAT_DELETE_LRAT.replace(b"1 d 5 6 0", b"1 d 6 5 0"),
            RAT_DELETE_LRAT.replace(b"1 d 5 6 0", b"1 d 5 7 0"),
            RAT_DELETE_LRAT.replace(b"1 d 5 6 0", b"1 d 5 99 0"),
            RAT_DELETE_LRAT.replace(b"1 d 5 6 0", b"1 d 0"),
            RAT_DELETE_LRAT.replace(
                b"1 d 5 6 0\n", b"1 d 5 6 0\n1 d 5 0\n"
            ),
        )
        for proof in mutations:
            with self.subTest(proof=proof):
                _reject_both(self, RAT_DELETE_CNF, proof)

    def test_empty_clause_must_be_new_final_action_and_eof(self) -> None:
        mutations = (
            b"",
            PHP_2_1_RUP[:-1],
            PHP_2_1_RUP + b"\n",
            PHP_2_1_RUP + b"1 d 1 0\n",
            b"4 0 1 2 3 0\n5 1 0 1 0\n",
            b"1 d 1 0\n",
        )
        for proof in mutations:
            with self.subTest(proof=proof):
                _reject_both(self, PHP_2_1_CNF, proof)
        _reject_both(self, INITIAL_EMPTY_CNF, b"1 d 0\n")

    def test_ascii_lf_spacing_decimal_and_comment_profile(self) -> None:
        mutations = (
            PHP_2_1_RUP.replace(b" ", b"  ", 1),
            PHP_2_1_RUP.replace(b" ", b"\t", 1),
            PHP_2_1_RUP.replace(b"\n", b"\r\n"),
            PHP_2_1_RUP.replace(b"4", b"+4", 1),
            PHP_2_1_RUP.replace(b"4", b"04", 1),
            PHP_2_1_RUP.replace(b"1", b"-0", 1),
            PHP_2_1_RUP.replace(b"1", b"01", 1),
            b"c comment\n" + PHP_2_1_RUP,
            PHP_2_1_RUP.replace(b"0\n", b"0\x00\n"),
            PHP_2_1_RUP.replace(b"0\n", b"0 \n"),
            PHP_2_1_RUP.replace(b"4", b"\xff", 1),
        )
        for proof in mutations:
            with self.subTest(proof=proof):
                _reject_both(self, PHP_2_1_CNF, proof)

    def test_clause_order_unique_non_tautological_and_no_extension_variables(self) -> None:
        mutations = (
            TWO_GROUP_RAT_LRAT.replace(b"7 1 0", b"7 1 1 0"),
            TWO_GROUP_RAT_LRAT.replace(b"7 1 0", b"7 1 -1 0"),
            TWO_GROUP_RAT_LRAT.replace(b"7 1 0", b"7 5 0"),
            TWO_GROUP_RAT_LRAT.replace(b"7 1 0", b"7 +1 0"),
        )
        for proof in mutations:
            with self.subTest(proof=proof):
                _reject_both(self, TWO_GROUP_RAT_CNF, proof)

    def test_learned_literals_cannot_use_only_declared_unused_variables(self) -> None:
        # Lean Std conversion bounds learned literals by the largest variable
        # actually occurring initially, not merely by header V. Its compact
        # replay can silently skip an unconvertible action and still accept a
        # later conclusion; strict v1 rejects here so every action is
        # representable and none can be dropped.
        formula = b"p cnf 3 3\n1 0\n2 0\n-1 -2 0\n"
        for unused_literal in (b"3", b"-3"):
            proof = b"4 " + unused_literal + b" 0 1 2 3 0\n5 0 1 2 3 0\n"
            with self.subTest(path="primary", literal=unused_literal):
                with self.assertRaises(SATSchemaError):
                    replay_lrat(formula, proof)
            with self.subTest(path="independent", literal=unused_literal):
                with self.assertRaises(SATSchemaError):
                    independent_replay_lrat(formula, proof)

        # A formula with no occurring variables may still conclude through a
        # newly verified empty clause; the empty learned clause has no bound
        # to violate.
        primary, independent = _both(INITIAL_EMPTY_CNF, INITIAL_EMPTY_LRAT)
        self.assertEqual(primary.final_empty_clause_id, 2)
        self.assertEqual(independent.final_empty_clause_id, 2)


class LRATLogicalMutationTests(unittest.TestCase):
    def test_bad_rup_order_missing_conflict_and_trailing_hints(self) -> None:
        mutations = (
            b"4 0 3 1 2 0\n",
            b"4 0 1 3 0\n",
            b"4 0 1 2 0\n",
            b"4 0 1 2 3 1 0\n",
            b"4 0 1 99 0\n",
        )
        for proof in mutations:
            with self.subTest(proof=proof):
                _reject_both(self, PHP_2_1_CNF, proof)

    def test_deleted_future_and_nonactive_hints_are_rejected(self) -> None:
        mutations = (
            b"1 d 1 0\n4 0 1 2 3 0\n",
            b"4 0 1 2 4 0\n",
            b"4 0 1 2 99 0\n",
            b"4 1 0 -3 4 0\n5 0 1 2 3 0\n",
        )
        for proof in mutations:
            with self.subTest(proof=proof):
                _reject_both(self, PHP_2_1_CNF, proof)

    def test_rat_pivot_groups_must_be_exact_complete_unique_ascending(self) -> None:
        first = b"7 1 0 -5 1 2 -6 1 2 0"
        mutations = (
            TWO_GROUP_RAT_LRAT.replace(first, b"7 1 0 -5 1 2 0"),
            TWO_GROUP_RAT_LRAT.replace(first, b"7 1 0 -6 1 2 -5 1 2 0"),
            TWO_GROUP_RAT_LRAT.replace(first, b"7 1 0 -5 1 2 -5 1 2 -6 1 2 0"),
            TWO_GROUP_RAT_LRAT.replace(first, b"7 1 0 -5 1 2 -6 1 2 -6 1 2 0"),
            TWO_GROUP_RAT_LRAT.replace(first, b"7 1 0 -5 1 3 -6 1 2 0"),
            TWO_GROUP_RAT_LRAT.replace(first, b"7 1 0 -5 1 2 -6 99 0"),
            TWO_GROUP_RAT_LRAT.replace(first, b"7 -1 0 0"),
            TWO_GROUP_RAT_LRAT.replace(first, b"7 1 0 1 -5 1 2 -6 1 2 0"),
        )
        for proof in mutations:
            with self.subTest(proof=proof):
                _reject_both(self, TWO_GROUP_RAT_CNF, proof)

    def test_nonvacuous_rat_cannot_omit_required_group(self) -> None:
        formula = b"p cnf 1 1\n1 0\n"
        _reject_both(self, formula, b"2 -1 0 0\n3 0 1 2 0\n")

    def test_v1_deliberately_rejects_vacuous_rat_only_flat_actions(self) -> None:
        # Lean 4.32.2 parses a line without a negative group as RUP.  For exact
        # interoperability, v1 is the safe subset that rejects a mathematical
        # vacuous-RAT-only addition when its flat list does not conflict.
        formula = b"p cnf 2 2\n2 0\n-2 0\n"
        proof = b"3 1 0 0\n4 0 1 2 0\n"
        _reject_both(self, formula, proof)
        proof_with_prefix = b"3 1 0 1 0\n4 0 1 2 0\n"
        _reject_both(self, formula, proof_with_prefix)

    def test_vacuous_rat_rejects_satisfied_nonunit_and_inactive_prefixes(self) -> None:
        # Pivot 1 has no active -1 partner.  Under negated C=(1,2), clause 1
        # (-2) is satisfied, so it cannot be a propagation prefix hint.
        satisfied_formula = b"p cnf 3 3\n-2 0\n3 0\n-3 0\n"
        _reject_both(
            self,
            satisfied_formula,
            b"4 1 2 0 1 0\n5 0 2 3 0\n",
        )
        # Clause 1 remains nonunit under negated C=(1), and 99 is inactive.
        nonunit_formula = b"p cnf 3 3\n2 3 0\n2 0\n-2 0\n"
        for prefix in (b"1", b"99"):
            proof = b"4 1 0 " + prefix + b" 0\n5 0 2 3 0\n"
            _reject_both(self, nonunit_formula, proof)


class LRATLimitAndIsolationTests(unittest.TestCase):
    def test_replay_literal_visit_absolute_and_exact_fixture_boundary(self) -> None:
        self.assertEqual(MAX_LRAT_REPLAY_LITERAL_VISITS, 64 * 1024 * 1024)
        # PHP fixture accounting: four initial-index visits; then five for the
        # first addition and two for the final addition.  A scan is charged at
        # full width before it starts, including learned-index insertion.
        exact = replace(DEFAULT_LRAT_LIMITS, max_replay_literal_visits=11)
        primary = replay_lrat(PHP_2_1_CNF, PHP_2_1_RUP, limits=exact)
        independent = independent_replay_lrat(
            PHP_2_1_CNF, PHP_2_1_RUP, limits=exact
        )
        self.assertEqual(primary.final_empty_clause_id, 5)
        self.assertEqual(independent.final_empty_clause_id, 5)
        too_small = replace(DEFAULT_LRAT_LIMITS, max_replay_literal_visits=10)
        for verifier in (replay_lrat, independent_replay_lrat):
            with self.subTest(verifier=verifier.__name__):
                with self.assertRaises(SATSafetyLimitError):
                    verifier(PHP_2_1_CNF, PHP_2_1_RUP, limits=too_small)

        # This exact boundary also freezes RAT assignment-copy and partner
        # scans plus learned-index insertion and deletion-index traversal.
        rat_exact = replace(DEFAULT_LRAT_LIMITS, max_replay_literal_visits=33)
        rat_primary = replay_lrat(
            RAT_DELETE_CNF, RAT_DELETE_LRAT, limits=rat_exact
        )
        rat_independent = independent_replay_lrat(
            RAT_DELETE_CNF, RAT_DELETE_LRAT, limits=rat_exact
        )
        self.assertEqual(rat_primary.final_empty_clause_id, 8)
        self.assertEqual(rat_independent.final_empty_clause_id, 8)
        rat_too_small = replace(
            DEFAULT_LRAT_LIMITS, max_replay_literal_visits=32
        )
        for verifier in (replay_lrat, independent_replay_lrat):
            with self.subTest(verifier=verifier.__name__, fixture="RAT_DELETE"):
                with self.assertRaises(SATSafetyLimitError):
                    verifier(
                        RAT_DELETE_CNF,
                        RAT_DELETE_LRAT,
                        limits=rat_too_small,
                    )

    def test_repeated_wide_hint_scans_are_cumulatively_bounded(self) -> None:
        # Every repeated learned unit starts a fresh replay assignment, visits
        # 255 negative units, and then scans the same 256-literal clause.  File
        # token caps alone do not bound that repeated semantic work.
        width = 256
        repetitions = 128
        formula = (
            f"p cnf {width} {width + 1}\n".encode("ascii")
            + b" ".join(str(variable).encode("ascii") for variable in range(1, width + 1))
            + b" 0\n"
            + b"".join(
                f"-{variable} 0\n".encode("ascii")
                for variable in range(2, width + 1)
            )
            + b"-1 0\n"
        )
        repeated_hints = b" ".join(
            str(identifier).encode("ascii") for identifier in range(2, width + 1)
        )
        first_addition_id = width + 2
        repeated_actions = b"".join(
            str(first_addition_id + offset).encode("ascii")
            + b" 1 0 "
            + repeated_hints
            + b" 1 0\n"
            for offset in range(repetitions)
        )
        last_unit_id = first_addition_id + repetitions - 1
        final_id = first_addition_id + repetitions
        proof = (
            repeated_actions
            + f"{final_id} 0 {last_unit_id} {width + 1} 0\n".encode("ascii")
        )
        # Initial index: 2W. Each repeated addition: assumptions 1,
        # unit hints W-1, wide hint W, learned index 1. Final RUP: two units.
        exact_visits = 2 * width + repetitions * (2 * width + 1) + 2
        exact = replace(
            DEFAULT_LRAT_LIMITS,
            max_replay_literal_visits=exact_visits,
        )
        primary = replay_lrat(formula, proof, limits=exact)
        independent = independent_replay_lrat(formula, proof, limits=exact)
        self.assertEqual(primary.final_empty_clause_id, final_id)
        self.assertEqual(independent.final_empty_clause_id, final_id)
        bounded = replace(
            DEFAULT_LRAT_LIMITS,
            max_replay_literal_visits=exact_visits - 1,
        )
        for verifier in (replay_lrat, independent_replay_lrat):
            with self.subTest(verifier=verifier.__name__):
                with self.assertRaises(SATSafetyLimitError):
                    verifier(formula, proof, limits=bounded)

    def test_every_limit_is_positive_exact_bounded_and_publicly_rechecked(self) -> None:
        for name in LRATLimits.__dataclass_fields__:
            with self.subTest(name=name, value=0):
                with self.assertRaises(SATSafetyLimitError):
                    replace(DEFAULT_LRAT_LIMITS, **{name: 0})
            with self.subTest(name=name, value=True):
                with self.assertRaises(SATSafetyLimitError):
                    replace(DEFAULT_LRAT_LIMITS, **{name: True})
            with self.subTest(name=name, value="1"):
                with self.assertRaises(SATSafetyLimitError):
                    replace(DEFAULT_LRAT_LIMITS, **{name: "1"})
            with self.subTest(name=name, value="subclass/expanded"):
                with self.assertRaises(SATSafetyLimitError):
                    replace(
                        DEFAULT_LRAT_LIMITS,
                        **{name: getattr(DEFAULT_LRAT_LIMITS, name) + 1},
                    )

        class LimitsSubclass(LRATLimits):
            pass

        with self.assertRaises(SATSafetyLimitError):
            replay_lrat(PHP_2_1_CNF, PHP_2_1_RUP, limits=LimitsSubclass())
        with self.assertRaises(SATSafetyLimitError):
            independent_replay_lrat(
                PHP_2_1_CNF, PHP_2_1_RUP, limits=LimitsSubclass()
            )
        damaged = LRATLimits()
        object.__setattr__(damaged, "max_actions", True)
        with self.assertRaises(SATSafetyLimitError):
            replay_lrat(PHP_2_1_CNF, PHP_2_1_RUP, limits=damaged)
        with self.assertRaises(SATSafetyLimitError):
            independent_replay_lrat(PHP_2_1_CNF, PHP_2_1_RUP, limits=damaged)
        missing = LRATLimits()
        object.__delattr__(missing, "max_actions")
        with self.assertRaises(SATSafetyLimitError):
            replay_lrat(PHP_2_1_CNF, PHP_2_1_RUP, limits=missing)
        with self.assertRaises(SATSafetyLimitError):
            independent_replay_lrat(PHP_2_1_CNF, PHP_2_1_RUP, limits=missing)

    def test_each_resource_dimension_rejects_before_crossing_cap(self) -> None:
        cases = (
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_formula_bytes": len(PHP_2_1_CNF) - 1}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_formula_line_bytes": 8}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_variables": 1}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_initial_clauses": 2}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_initial_literals": 3}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_initial_clause_width": 1}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_proof_bytes": len(PHP_2_1_RUP) - 1}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_proof_line_bytes": 8}),
            (RAT_DELETE_CNF, RAT_DELETE_LRAT, {"max_actions": 2}),
            (RAT_DELETE_CNF, RAT_DELETE_LRAT, {"max_additions": 1}),
            (RAT_DELETE_CNF, RAT_DELETE_LRAT, {"max_deletions": 1 - 0}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_tokens": 5}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_clause_id": 3}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_live_clauses": 3}),
            (RAT_DELETE_CNF, RAT_DELETE_LRAT, {"max_literals": 1}),
            (PHP_2_1_CNF, PHP_2_1_RUP, {"max_hints": 2}),
            (RAT_DELETE_CNF, RAT_DELETE_LRAT, {"max_deletion_ids": 1 - 0}),
        )
        # max_deletions=1 and max_deletion_ids=1 are exactly met; use doubled
        # deletion fixtures for those two dimensions.
        for formula, proof, mutation in cases:
            if mutation in ({"max_deletions": 1}, {"max_deletion_ids": 1}):
                continue
            with self.subTest(mutation=mutation):
                limits = replace(DEFAULT_LRAT_LIMITS, **mutation)
                _reject_both(self, formula, proof, limits=limits)

        two_deletes = RAT_DELETE_LRAT.replace(
            b"1 d 5 6 0\n", b"1 d 5 0\n1 d 6 0\n"
        )
        for mutation in ({"max_deletions": 1}, {"max_deletion_ids": 1}):
            with self.subTest(mutation=mutation):
                _reject_both(
                    self,
                    RAT_DELETE_CNF,
                    two_deletes,
                    limits=replace(DEFAULT_LRAT_LIMITS, **mutation),
                )

    def test_huge_decimal_and_deep_long_trace_fail_typed_no_recursion_leak(self) -> None:
        huge = b"9" * 5000
        _reject_both(self, PHP_2_1_CNF, huge + b" 0 1 2 3 0\n")
        many_actions = (b"1 d 0\n" * 200) + PHP_2_1_RUP
        limits = replace(DEFAULT_LRAT_LIMITS, max_actions=100)
        _reject_both(self, PHP_2_1_CNF, many_actions, limits=limits)

    def test_long_lines_hit_tight_span_caps_before_token_materialization(self) -> None:
        import unittest.mock

        long_literals = b"3 " + (b"1 " * 4000) + b"0 1 0\n"
        long_hints = b"3 1 0 " + (b"1 " * 4000) + b"0\n"
        long_deletion = b"1 d " + (b"1 " * 4000) + b"0\n"
        primary_cases = (
            (long_literals, {"max_literals": 1}),
            (long_hints, {"max_hints": 1}),
            (long_deletion, {"max_deletion_ids": 1}),
        )
        for proof, tightened in primary_cases:
            with self.subTest(path="primary", tightened=tightened):
                with unittest.mock.patch(
                    "proofgraph_sat.lrat._materialize_action_tokens",
                    side_effect=AssertionError("materialized before span cap"),
                ):
                    with self.assertRaises(SATSafetyLimitError):
                        replay_lrat(
                            PHP_2_1_CNF,
                            proof,
                            limits=replace(DEFAULT_LRAT_LIMITS, **tightened),
                        )
            with self.subTest(path="independent", tightened=tightened):
                with unittest.mock.patch(
                    "proofgraph_sat.lrat_independent._tokenize_line",
                    side_effect=AssertionError("materialized before span cap"),
                ):
                    with self.assertRaises(SATSafetyLimitError):
                        independent_replay_lrat(
                            PHP_2_1_CNF,
                            proof,
                            limits=replace(DEFAULT_LRAT_LIMITS, **tightened),
                        )

    def test_independent_raw_line_caps_precede_decode_and_split(self) -> None:
        import unittest.mock

        long_formula = b"p cnf 1 1\n" + (b"1 " * 2000) + b"0\n"
        with unittest.mock.patch(
            "proofgraph_sat.lrat_independent._CNF_HEADER",
            new=object(),
        ):
            with self.assertRaises(SATSafetyLimitError):
                independent_replay_lrat(
                    long_formula,
                    INITIAL_EMPTY_LRAT,
                    limits=replace(
                        DEFAULT_LRAT_LIMITS, max_formula_line_bytes=32
                    ),
                )

        long_proof = b"4 0 " + (b"1 " * 2000) + b"0\n"
        with unittest.mock.patch(
            "proofgraph_sat.lrat_independent._PROOF_LINE",
            new=object(),
        ):
            with self.assertRaises(SATSafetyLimitError):
                independent_replay_lrat(
                    PHP_2_1_CNF,
                    long_proof,
                    limits=replace(
                        DEFAULT_LRAT_LIMITS, max_proof_line_bytes=32
                    ),
                )

    def test_independent_semantic_span_caps_precede_regex_work(self) -> None:
        import unittest.mock

        formula = b"p cnf 2 1\n1 2 0\n"
        for tightened in (
            {"max_initial_clause_width": 1},
            {"max_initial_literals": 1},
        ):
            with self.subTest(kind="formula", tightened=tightened):
                pattern = unittest.mock.Mock()
                pattern.fullmatch.side_effect = AssertionError(
                    "formula regex reached before semantic span cap"
                )
                with unittest.mock.patch(
                    "proofgraph_sat.lrat_independent._CNF_CLAUSE",
                    new=pattern,
                ):
                    with self.assertRaises(SATSafetyLimitError):
                        independent_replay_lrat(
                            formula,
                            INITIAL_EMPTY_LRAT,
                            limits=replace(DEFAULT_LRAT_LIMITS, **tightened),
                        )

        proof_cases = (
            (b"4 0 1 2 3 0\n", {"max_tokens": 5}),
            (b"4 1 2 0 1 0\n", {"max_literals": 1}),
            (b"4 0 1 2 3 0\n", {"max_hints": 2}),
            (b"1 d 1 2 0\n", {"max_deletion_ids": 1}),
        )
        for proof, tightened in proof_cases:
            with self.subTest(kind="proof", tightened=tightened):
                pattern = unittest.mock.Mock()
                pattern.fullmatch.side_effect = AssertionError(
                    "proof regex reached before action span cap"
                )
                with unittest.mock.patch(
                    "proofgraph_sat.lrat_independent._PROOF_LINE",
                    new=pattern,
                ):
                    with self.assertRaises(SATSafetyLimitError):
                        independent_replay_lrat(
                            PHP_2_1_CNF,
                            proof,
                            limits=replace(DEFAULT_LRAT_LIMITS, **tightened),
                        )

    def test_independent_mass_deletion_index_is_ordered_o1_map(self) -> None:
        # Many clauses share literal 1.  One sorted deletion removes all of
        # them; the independent occurrence index must not use list.remove
        # (quadratic repeated shifts).  A retained empty clause then supports
        # the required newly added empty conclusion.
        width = 2000
        formula = (
            f"p cnf 1 {width + 1}\n".encode("ascii")
            + (b"1 0\n" * width)
            + b"0\n"
        )
        deletion = (
            b"1 d "
            + b" ".join(str(index).encode("ascii") for index in range(1, width + 1))
            + b" 0\n"
        )
        final_id = width + 2
        proof = deletion + f"{final_id} 0 {width + 1} 0\n".encode("ascii")
        primary, independent = _both(formula, proof)
        self.assertEqual(primary.final_empty_clause_id, final_id)
        self.assertEqual(independent.final_empty_clause_id, final_id)

        tree = ast.parse(
            (ROOT / "src" / "proofgraph_sat" / "lrat_independent.py").read_text(
                encoding="utf-8"
            )
        )
        calls = {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        self.assertNotIn("remove", calls)
        direct_calls = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertNotIn("sorted", direct_calls)

    def test_parser_and_replay_differential_on_mutation_corpus(self) -> None:
        corpus: list[tuple[bytes, bytes]] = [
            (INITIAL_EMPTY_CNF, INITIAL_EMPTY_LRAT),
            (PHP_2_1_CNF, PHP_2_1_RUP),
            (RAT_DELETE_CNF, RAT_DELETE_LRAT),
        ]
        base = RAT_DELETE_LRAT
        for index in range(len(base)):
            byte = base[index]
            if byte not in (10, 32):
                corpus.append(
                    (RAT_DELETE_CNF, base[:index] + bytes([(byte + 1) % 128]) + base[index + 1 :])
                )
        corpus.extend(
            (RAT_DELETE_CNF, base[:cut]) for cut in range(0, len(base), 5)
        )
        for ordinal, (formula, proof) in enumerate(corpus):
            with self.subTest(ordinal=ordinal, proof=proof):
                accepted: list[bool] = []
                for verifier in (replay_lrat, independent_replay_lrat):
                    try:
                        verifier(formula, proof)
                    except LRAT_FAILURE:
                        accepted.append(False)
                    else:
                        accepted.append(True)
                self.assertEqual(accepted[0], accepted[1])

    def test_fresh_process_import_isolation_and_no_core_authority(self) -> None:
        primary_script = r'''
import importlib.abc
import sys

class Blocked(importlib.abc.MetaPathFinder):
    blocked = {
        'proofgraph_sat.dimacs',
        'proofgraph_sat.independent',
        'proofgraph_sat.lrat_independent',
        'proofgraph_sat.models',
        'proofgraph_sat.sat',
    }
    def find_spec(self, fullname, path, target=None):
        if fullname in self.blocked:
            raise ImportError('blocked dependency: ' + fullname)
        return None
sys.meta_path.insert(0, Blocked())
import proofgraph_sat.lrat as primary
assert not any('Certificate' in name or 'UNSAT' in name for name in primary.__all__)
primary.verify_lrat(b'p cnf 1 1\n0\n', b'2 0 1 0\n')
print('primary-isolated')
'''
        environment = dict(os.environ)
        source = str(ROOT / "src")
        environment["PYTHONPATH"] = source + (
            os.pathsep + environment["PYTHONPATH"]
            if environment.get("PYTHONPATH")
            else ""
        )
        completed = subprocess.run(
            [sys.executable, "-c", primary_script],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "primary-isolated\n")

        independent_script = r'''
import importlib.abc
import sys

class Blocked(importlib.abc.MetaPathFinder):
    blocked = {
        'proofgraph_sat.dimacs',
        'proofgraph_sat.independent',
        'proofgraph_sat.lrat',
        'proofgraph_sat.models',
        'proofgraph_sat.sat',
    }
    def find_spec(self, fullname, path, target=None):
        if fullname in self.blocked:
            raise ImportError('blocked dependency: ' + fullname)
        return None
sys.meta_path.insert(0, Blocked())
import proofgraph_sat.lrat_independent as independent
assert not any('Certificate' in name or 'UNSAT' in name for name in independent.__all__)
independent.independent_verify_lrat(b'p cnf 1 1\n0\n', b'2 0 1 0\n')
print('independent-isolated')
'''
        completed = subprocess.run(
            [sys.executable, "-c", independent_script],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "independent-isolated\n")

    def test_two_implementations_do_not_import_each_other_or_sat_semantics(self) -> None:
        forbidden = {
            "proofgraph_sat.dimacs",
            "proofgraph_sat.independent",
            "proofgraph_sat.lrat",
            "proofgraph_sat.lrat_independent",
            "proofgraph_sat.models",
            "proofgraph_sat.sat",
        }
        for name in ("lrat.py", "lrat_independent.py"):
            source = ROOT / "src" / "proofgraph_sat" / name
            tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    if node.level:
                        imports.add("proofgraph_sat." + node.module)
                    else:
                        imports.add(node.module)
            # Each file's own module name is harmless in this static set; the
            # source must not import *any* forbidden peer/primary module.
            self.assertTrue(imports.isdisjoint(forbidden), (name, imports))


if __name__ == "__main__":
    unittest.main()
