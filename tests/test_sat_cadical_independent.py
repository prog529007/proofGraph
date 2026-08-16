from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
from pathlib import Path
import random
import unittest

from proofgraph_sat.cadical import normalize_cadical_lrat
from proofgraph_sat.cadical_independent import (
    CADICAL_NATIVE_LRAT_PROFILE,
    IndependentCadicalLRATNormalizationFacts,
    independent_normalize_cadical_lrat,
)
from proofgraph_sat.errors import (
    SATDimacsError,
    SATSafetyLimitError,
    SATSchemaError,
)
from proofgraph_sat.lrat_independent import independent_replay_lrat
from proofgraph_sat.lrat_models import DEFAULT_LRAT_LIMITS


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "sat_cadical" / "fixtures"
MODULE = ROOT / "src" / "proofgraph_sat" / "cadical_independent.py"
LRAT_FAILURE = (SATDimacsError, SATSafetyLimitError, SATSchemaError)

PHP_FORMULA = (FIXTURES / "php_5_4.cnf").read_bytes()
PHP_RAW = (FIXTURES / "php_5_4.raw.lrat").read_bytes()
PHP_NORMALIZED = (FIXTURES / "php_5_4.normalized.lrat").read_bytes()
R33_FORMULA = (FIXTURES / "r33_k6.cnf").read_bytes()
R33_RAW = (FIXTURES / "r33_k6.raw.lrat").read_bytes()
R33_NORMALIZED = (FIXTURES / "r33_k6.normalized.lrat").read_bytes()

SMALL_FORMULA = b"p cnf 2 3\n1 0\n2 0\n-1 -2 0\n"
SMALL_NATIVE = b"4 -2 0 1 3 0\n4 d 1 0\n5 0 2 4 0\n"
SMALL_NORMALIZED = b"4 -2 0 1 3 0\n1 d 1 0\n5 0 2 4 0\n"
INITIAL_EMPTY_FORMULA = b"p cnf 1 1\n0\n"
INITIAL_EMPTY_NATIVE = b"2 0 1 0\n"


def _sha(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


class IndependentCadicalNativePositiveTests(unittest.TestCase):
    def assert_common_facts(
        self,
        primary: object,
        independent: IndependentCadicalLRATNormalizationFacts,
    ) -> None:
        for field in (
            "formula_payload_digest",
            "raw_proof_payload_digest",
            "normalized_proof_payload_digest",
            "raw_proof_byte_count",
            "normalized_proof_byte_count",
            "proof_step_count",
            "addition_count",
            "deletion_count",
            "final_empty_clause_id",
            "source_proof_format",
            "normalized_proof_format",
        ):
            self.assertEqual(getattr(primary, field), getattr(independent, field))

    def assert_agrees(
        self, formula: bytes, raw: bytes, expected: bytes
    ) -> IndependentCadicalLRATNormalizationFacts:
        primary_bytes, primary_facts = normalize_cadical_lrat(formula, raw)
        independent_bytes, independent_facts = independent_normalize_cadical_lrat(
            formula, raw
        )
        self.assertEqual(primary_bytes, expected)
        self.assertEqual(independent_bytes, expected)
        self.assert_common_facts(primary_facts, independent_facts)
        replay = independent_replay_lrat(formula, independent_bytes)
        self.assertEqual(
            replay.formula_payload_digest,
            independent_facts.formula_payload_digest,
        )
        self.assertEqual(
            replay.proof_payload_digest,
            independent_facts.normalized_proof_payload_digest,
        )
        self.assertEqual(replay.proof_step_count, independent_facts.proof_step_count)
        self.assertEqual(replay.addition_count, independent_facts.addition_count)
        self.assertEqual(replay.deletion_count, independent_facts.deletion_count)
        self.assertEqual(
            replay.final_empty_clause_id,
            independent_facts.final_empty_clause_id,
        )
        return independent_facts

    def test_php_fixture_exact_bytes_digests_and_facts(self) -> None:
        facts = self.assert_agrees(PHP_FORMULA, PHP_RAW, PHP_NORMALIZED)
        self.assertEqual(facts.formula_variable_count, 20)
        self.assertEqual(facts.formula_clause_count, 45)
        self.assertEqual(facts.raw_proof_byte_count, 1807)
        self.assertEqual(facts.normalized_proof_byte_count, 1800)
        self.assertEqual(facts.proof_step_count, 55)
        self.assertEqual(facts.addition_count, 48)
        self.assertEqual(facts.deletion_count, 7)
        self.assertEqual(facts.final_empty_clause_id, 93)
        self.assertEqual(
            facts.formula_payload_digest,
            "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a",
        )
        self.assertEqual(
            facts.raw_proof_payload_digest,
            "sha256:48af7ef8461ac63263c9d99a561b40428349890f6bd7dd3f21e8d061faa8aa72",
        )
        self.assertEqual(
            facts.normalized_proof_payload_digest,
            "sha256:38cf4cfafe7e4e93970566711bb60154c95bbec746903c47f1eac5d7452df534",
        )
        self.assertEqual(facts.source_proof_format, CADICAL_NATIVE_LRAT_PROFILE)
        self.assertEqual(facts.normalized_proof_format, "dense-full-lrat-text-v1")

    def test_r33_fixture_exact_bytes_digests_and_facts(self) -> None:
        facts = self.assert_agrees(R33_FORMULA, R33_RAW, R33_NORMALIZED)
        self.assertEqual(facts.formula_variable_count, 15)
        self.assertEqual(facts.formula_clause_count, 40)
        self.assertEqual(facts.raw_proof_byte_count, 699)
        self.assertEqual(facts.normalized_proof_byte_count, 695)
        self.assertEqual(facts.proof_step_count, 29)
        self.assertEqual(facts.addition_count, 25)
        self.assertEqual(facts.deletion_count, 4)
        self.assertEqual(facts.final_empty_clause_id, 65)
        self.assertEqual(
            facts.formula_payload_digest,
            "sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e",
        )
        self.assertEqual(
            facts.raw_proof_payload_digest,
            "sha256:9b3aa3a61daeb04daa152d9e7266f088378fa54e0233a076f0c63d172c13974d",
        )
        self.assertEqual(
            facts.normalized_proof_payload_digest,
            "sha256:581ae4c7d73af9e777ea8b5293680cb9fb6b6bc6ac0caab5bc69668d13dbd150",
        )

    def test_small_native_traces_normalize_and_replay(self) -> None:
        small = self.assert_agrees(SMALL_FORMULA, SMALL_NATIVE, SMALL_NORMALIZED)
        self.assertEqual(small.proof_step_count, 3)
        self.assertEqual(small.deletion_count, 1)
        self.assertEqual(small.final_empty_clause_id, 5)

        initial = self.assert_agrees(
            INITIAL_EMPTY_FORMULA,
            INITIAL_EMPTY_NATIVE,
            INITIAL_EMPTY_NATIVE,
        )
        self.assertEqual(initial.proof_step_count, 1)
        self.assertEqual(initial.deletion_count, 0)
        self.assertEqual(initial.final_empty_clause_id, 2)

    def test_random_native_deletion_orders_have_one_canonical_result(self) -> None:
        for fixture_name, formula, raw, expected in (
            ("php", PHP_FORMULA, PHP_RAW, PHP_NORMALIZED),
            ("r33", R33_FORMULA, R33_RAW, R33_NORMALIZED),
        ):
            original_lines = raw.splitlines()
            for seed in range(32):
                generator = random.Random(seed)
                changed: list[bytes] = []
                for line in original_lines:
                    tokens = line.split(b" ")
                    if len(tokens) >= 4 and tokens[1] == b"d":
                        targets = tokens[2:-1]
                        generator.shuffle(targets)
                        line = b" ".join((*tokens[:2], *targets, b"0"))
                    changed.append(line)
                candidate = b"\n".join(changed) + b"\n"
                with self.subTest(fixture=fixture_name, seed=seed):
                    self.assert_agrees(formula, candidate, expected)

    def test_module_has_no_primary_parser_or_normalizer_import(self) -> None:
        source = MODULE.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=MODULE.as_posix())
        forbidden = {
            "proofgraph_sat.cadical",
            "proofgraph_sat.dimacs",
            "proofgraph_sat.lrat",
            "proofgraph_sat.lrat_independent",
            "cadical",
            "dimacs",
            "lrat",
            "lrat_independent",
        }
        imports: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imports.add(node.module)
        self.assertTrue(imports.isdisjoint(forbidden), sorted(imports & forbidden))
        calls = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertNotIn("normalize_cadical_lrat", calls)
        self.assertNotIn("parse_dimacs_cnf", calls)


class IndependentCadicalNativeHostileTests(unittest.TestCase):
    def assert_rejected(
        self,
        proof: object,
        *,
        formula: object = SMALL_FORMULA,
        limits=DEFAULT_LRAT_LIMITS,
    ) -> None:
        with self.assertRaises(LRAT_FAILURE):
            independent_normalize_cadical_lrat(  # type: ignore[arg-type]
                formula, proof, limits=limits
            )

    def test_exact_bytes_types_are_required(self) -> None:
        class BytesSubclass(bytes):
            pass

        for formula, proof in (
            (bytearray(SMALL_FORMULA), SMALL_NATIVE),
            (memoryview(SMALL_FORMULA), SMALL_NATIVE),
            (BytesSubclass(SMALL_FORMULA), SMALL_NATIVE),
            (SMALL_FORMULA, bytearray(SMALL_NATIVE)),
            (SMALL_FORMULA, memoryview(SMALL_NATIVE)),
            (SMALL_FORMULA, BytesSubclass(SMALL_NATIVE)),
            (SMALL_FORMULA, None),
            (None, SMALL_NATIVE),
        ):
            with self.subTest(formula_type=type(formula), proof_type=type(proof)):
                self.assert_rejected(proof, formula=formula)

    def test_truncation_missing_empty_and_material_after_empty_are_rejected(
        self,
    ) -> None:
        for proof in (
            b"",
            SMALL_NATIVE[:-1],
            SMALL_NATIVE[:-2] + b"\n",
            b"\n".join(SMALL_NATIVE.splitlines()[:-1]) + b"\n",
            SMALL_NATIVE + b"6 0 5 0\n",
            SMALL_NATIVE + b"5 d 2 0\n",
        ):
            with self.subTest(digest=_sha(proof)):
                self.assert_rejected(proof)

    def test_reordered_dense_actions_ids_and_early_empty_are_rejected(self) -> None:
        lines = PHP_RAW.splitlines()
        reordered = b"\n".join((lines[1], lines[0], *lines[2:])) + b"\n"
        for formula, proof in (
            (PHP_FORMULA, reordered),
            (SMALL_FORMULA, SMALL_NATIVE.replace(b"4 -2", b"5 -2", 1)),
            (SMALL_FORMULA, SMALL_NATIVE.replace(b"5 0", b"6 0", 1)),
            (
                SMALL_FORMULA,
                b"4 0 1 2 3 0\n" + SMALL_NATIVE,
            ),
        ):
            with self.subTest(digest=_sha(proof)):
                self.assert_rejected(proof, formula=formula)

    def test_deletion_prefix_duplicate_inactive_and_future_ids_are_rejected(
        self,
    ) -> None:
        for proof in (
            SMALL_NATIVE.replace(b"4 d 1 0", b"3 d 1 0"),
            SMALL_NATIVE.replace(b"4 d 1 0", b"5 d 1 0"),
            SMALL_NATIVE.replace(b"4 d 1 0", b"4 d 1 1 0"),
            SMALL_NATIVE.replace(b"4 d 1 0", b"4 d 5 0"),
            SMALL_NATIVE.replace(b"4 d 1 0\n", b"4 d 1 0\n4 d 1 0\n"),
            SMALL_NATIVE.replace(b"4 d 1 0", b"4 d 2 0"),
            SMALL_NATIVE.replace(b"1 3 0", b"1 5 0", 1),
        ):
            with self.subTest(digest=_sha(proof)):
                self.assert_rejected(proof)

    def test_noncanonical_spacing_ascii_and_decimal_tokens_are_rejected(self) -> None:
        first = SMALL_NATIVE.splitlines()[0]
        malformed_lines = (
            b" " + first,
            first + b" ",
            first.replace(b"4 -2", b"4  -2"),
            first.replace(b"4 -2", b"4\t-2"),
            first.replace(b"4 -2", b"4\r-2"),
            first.replace(b"4 -2", b"4\x00-2"),
            first.replace(b"4 -2", b"4 \xff"),
            first.replace(b"4 -2", b"04 -2"),
            first.replace(b"4 -2", b"+4 -2"),
            first.replace(b"-2", b"-02"),
            first.replace(b"1 3", b"01 3"),
            first.replace(b"1 3", b"-1 3"),
            first.replace(b"0 1", b"d 1"),
        )
        tail = b"\n".join(SMALL_NATIVE.splitlines()[1:]) + b"\n"
        for line in malformed_lines:
            proof = line + b"\n" + tail
            with self.subTest(digest=_sha(proof)):
                self.assert_rejected(proof)

    def test_learned_clause_and_hint_profile_mutations_are_rejected(self) -> None:
        for proof in (
            SMALL_NATIVE.replace(b"4 -2 0", b"4 -2 -2 0", 1),
            SMALL_NATIVE.replace(b"4 -2 0", b"4 -2 2 0", 1),
            SMALL_NATIVE.replace(b"4 -2 0", b"4 -3 0", 1),
            SMALL_NATIVE.replace(b"1 3 0", b"1 -3 0", 1),
            SMALL_NATIVE.replace(b"1 3 0", b"1 4 0", 1),
            SMALL_NATIVE.replace(b"1 3 0", b"0", 1),
            SMALL_NATIVE.replace(b"5 0 2 4 0", b"5 0 0"),
            SMALL_NATIVE.replace(b"5 0 2 4 0", b"5 0 2 4"),
        ):
            with self.subTest(digest=_sha(proof)):
                self.assert_rejected(proof)

    def test_formula_wire_and_semantic_shape_mutations_are_rejected(self) -> None:
        formulas = (
            SMALL_FORMULA[:-1],
            SMALL_FORMULA.replace(b"p cnf", b"p  cnf"),
            SMALL_FORMULA.replace(b"p cnf 2 3", b"p cnf 02 3"),
            SMALL_FORMULA.replace(b"p cnf 2 3", b"p cnf 2 2"),
            SMALL_FORMULA.replace(b"1 0\n", b"3 0\n", 1),
            SMALL_FORMULA.replace(b"1 0\n", b"1 1 0\n", 1),
            SMALL_FORMULA.replace(b"1 0\n", b"1 -1 0\n", 1),
            SMALL_FORMULA.replace(b"1 0\n", b"1  0\n", 1),
            SMALL_FORMULA.replace(b"1 0\n", b"1\t0\n", 1),
            SMALL_FORMULA + b"\n",
        )
        for formula in formulas:
            with self.subTest(digest=_sha(formula)):
                self.assert_rejected(SMALL_NATIVE, formula=formula)

    def test_every_native_resource_span_has_a_tight_limit(self) -> None:
        literal_count = sum(
            len(tokens[1 : tokens.index(b"0")])
            for tokens in map(bytes.split, PHP_RAW.splitlines())
            if len(tokens) >= 2 and tokens[1] != b"d"
        )
        hint_count = sum(
            len(tokens[tokens.index(b"0") + 1 : -1])
            for tokens in map(bytes.split, PHP_RAW.splitlines())
            if len(tokens) >= 2 and tokens[1] != b"d"
        )
        deletion_id_count = sum(
            len(tokens[2:-1])
            for tokens in map(bytes.split, PHP_RAW.splitlines())
            if len(tokens) >= 2 and tokens[1] == b"d"
        )
        mutations = (
            {"max_formula_bytes": len(PHP_FORMULA) - 1},
            {
                "max_formula_line_bytes": max(map(len, PHP_FORMULA.splitlines()))
                - 1
            },
            {"max_initial_clauses": 44},
            {"max_initial_literals": 99},
            {"max_initial_clause_width": 3},
            {"max_proof_bytes": len(PHP_RAW) - 1},
            {"max_proof_line_bytes": max(map(len, PHP_RAW.splitlines())) - 1},
            {"max_actions": 54},
            {"max_additions": 47},
            {"max_deletions": 6},
            {
                "max_tokens": sum(len(line.split()) for line in PHP_RAW.splitlines())
                - 1
            },
            {"max_clause_id": 92},
            {"max_live_clauses": 45},
            {"max_literals": literal_count - 1},
            {"max_hints": hint_count - 1},
            {"max_deletion_ids": deletion_id_count - 1},
        )
        for mutation in mutations:
            limits = replace(DEFAULT_LRAT_LIMITS, **mutation)
            with self.subTest(mutation=mutation):
                self.assert_rejected(PHP_RAW, formula=PHP_FORMULA, limits=limits)

    def test_limit_record_substitution_is_rejected(self) -> None:
        class LimitsSubclass(type(DEFAULT_LRAT_LIMITS)):
            pass

        with self.assertRaises(SATSafetyLimitError):
            independent_normalize_cadical_lrat(
                SMALL_FORMULA,
                SMALL_NATIVE,
                limits=LimitsSubclass(),
            )


if __name__ == "__main__":
    unittest.main()
