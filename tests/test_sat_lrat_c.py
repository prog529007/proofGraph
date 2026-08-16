from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile
import unittest

from proofgraph_sat.errors import (
    SATDimacsError,
    SATSafetyLimitError,
    SATSchemaError,
)
from proofgraph_sat.lrat import replay_lrat
from tests.test_sat_lrat import (
    INITIAL_EMPTY_CNF,
    INITIAL_EMPTY_LRAT,
    PHP_2_1_CNF,
    PHP_2_1_RUP,
    RAT_DELETE_CNF,
    RAT_DELETE_LRAT,
    TWO_GROUP_RAT_CNF,
    TWO_GROUP_RAT_LRAT,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "sat_lrat_c" / "checker.c"
FIXTURES = ROOT / "sat_lrat_c" / "fixtures"
LEAN_FIXTURES = ROOT / "sat_lrat_lean_pack" / "fixtures"
PYTHON_REJECTIONS = (SATDimacsError, SATSafetyLimitError, SATSchemaError)

LOCKED_COMPILE_ARGV = (
    "/usr/bin/gcc",
    "-std=c11",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Wpedantic",
    "-Wconversion",
    "-Wshadow",
    "-Wstrict-prototypes",
    "-Werror",
    "-fno-common",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=3",
    "-fPIE",
    str(SOURCE),
    "-Wl,-z,relro,-z,now",
    "-pie",
)


class StandaloneCLratConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._build = tempfile.TemporaryDirectory(prefix="proofgraph-lrat-c-")
        cls.binary = Path(cls._build.name) / "proofgraph-lrat-conformance-c"
        completed = subprocess.run(
            [*LOCKED_COMPILE_ARGV, "-o", str(cls.binary)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if completed.returncode != 0:
            raise AssertionError(completed.stdout + completed.stderr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._build.cleanup()

    def run_checker(
        self,
        formula: bytes,
        proof: bytes,
        *,
        timeout: int = 20,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        with tempfile.TemporaryDirectory(prefix="proofgraph-lrat-c-input-") as raw:
            directory = Path(raw)
            formula_path = directory / "formula.cnf"
            proof_path = directory / "proof.lrat"
            formula_path.write_bytes(formula)
            proof_path.write_bytes(proof)
            completed = subprocess.run(
                [str(self.binary), str(formula_path), str(proof_path)],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        self.assertEqual(completed.stderr, "")
        self.assertEqual(completed.stdout.count("\n"), 1, completed.stdout)
        result = json.loads(completed.stdout)
        self.assertEqual(result["result_version"], 1)
        return completed, result

    def assert_rejected(
        self,
        formula: bytes,
        proof: bytes,
        *,
        reason: str | None = None,
    ) -> None:
        completed, result = self.run_checker(formula, proof)
        self.assertIn(completed.returncode, (2, 3))
        self.assertEqual(result["status"], "rejected")
        if reason is not None:
            self.assertEqual(result["reason"], reason)

    def fixture(self, name: str) -> tuple[bytes, bytes]:
        return (
            (FIXTURES / f"{name}.cnf").read_bytes(),
            (FIXTURES / f"{name}.lrat").read_bytes(),
        )

    def test_all_four_locked_fixtures_and_exact_facts(self) -> None:
        expected = {
            "initial_empty": (1, 1, 0, 2),
            "php_2_1": (2, 2, 11, 5),
            "rat_delete": (4, 3, 33, 8),
            "two_group_rat": (3, 3, 38, 9),
        }
        for name, (steps, additions, visits, final_id) in expected.items():
            formula, proof = self.fixture(name)
            with self.subTest(name=name):
                completed, result = self.run_checker(formula, proof)
                self.assertEqual(completed.returncode, 0)
                self.assertEqual(result["status"], "conformant")
                self.assertEqual(result["profile"], "dense-full-lrat-text-v1")
                self.assertEqual(result["proof_step_count"], steps)
                self.assertEqual(result["addition_count"], additions)
                self.assertEqual(result["replay_literal_visits"], visits)
                self.assertEqual(result["final_empty_clause_id"], final_id)
                self.assertEqual(
                    result["formula_payload_digest"],
                    "sha256:" + hashlib.sha256(formula).hexdigest(),
                )
                self.assertEqual(
                    result["proof_payload_digest"],
                    "sha256:" + hashlib.sha256(proof).hexdigest(),
                )
                if name == "two_group_rat":
                    self.assertEqual(
                        result["formula_payload_digest"],
                        "sha256:ea80e3b4a6fc664b3784ba8059b12128516096c10ad6c1edbf9e505941670e22",
                    )
                    self.assertEqual(
                        result["proof_payload_digest"],
                        "sha256:bc2db4b071890ebc40facb0772be4488466b21aedbee643f0129766525d9e3ad",
                    )

    def test_fixture_bytes_are_identical_across_python_c_and_lean(self) -> None:
        python_fixtures = {
            "initial_empty": (INITIAL_EMPTY_CNF, INITIAL_EMPTY_LRAT),
            "php_2_1": (PHP_2_1_CNF, PHP_2_1_RUP),
            "rat_delete": (RAT_DELETE_CNF, RAT_DELETE_LRAT),
            "two_group_rat": (TWO_GROUP_RAT_CNF, TWO_GROUP_RAT_LRAT),
        }
        for name, (python_formula, python_proof) in python_fixtures.items():
            with self.subTest(name=name):
                c_formula, c_proof = self.fixture(name)
                self.assertEqual(c_formula, python_formula)
                self.assertEqual(c_proof, python_proof)
                self.assertEqual(
                    (LEAN_FIXTURES / f"{name}.cnf").read_bytes(),
                    python_formula,
                )
                self.assertEqual(
                    (LEAN_FIXTURES / f"{name}.lrat").read_bytes(),
                    python_proof,
                )

    def test_output_is_one_deterministic_json_line(self) -> None:
        formula, proof = self.fixture("rat_delete")
        first, _ = self.run_checker(formula, proof)
        second, _ = self.run_checker(formula, proof)
        self.assertEqual(first.stdout, second.stdout)
        usage = subprocess.run(
            [str(self.binary)],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(usage.returncode, 64)
        self.assertEqual(
            usage.stdout,
            '{"result_version":1,"status":"rejected","reason":"usage"}\n',
        )
        self.assertEqual(usage.stderr, "")

    def test_strict_wire_and_dense_identifier_mutations(self) -> None:
        php_formula, php_proof = self.fixture("php_2_1")
        rat_formula, rat_proof = self.fixture("rat_delete")
        mutations = (
            (php_formula, b""),
            (php_formula, php_proof[:-1]),
            (php_formula, php_proof + b"\n"),
            (php_formula, php_proof.replace(b" ", b"  ", 1)),
            (php_formula, php_proof.replace(b"\n", b"\r\n")),
            (php_formula, php_proof.replace(b"4", b"04", 1)),
            (php_formula, php_proof.replace(b"4", b"+4", 1)),
            (php_formula, b"c comment\n" + php_proof),
            (php_formula, php_proof.replace(b"0\n", b"0\x00\n", 1)),
            (php_formula, php_proof.replace(b"4", b"99", 1)),
            (rat_formula, rat_proof.replace(b"1 d 5 6 0", b"2 d 5 6 0")),
            (rat_formula, rat_proof.replace(b"1 d 5 6 0", b"1 d 6 5 0")),
            (rat_formula, rat_proof.replace(b"1 d 5 6 0", b"1 d 5 5 0")),
            (rat_formula, rat_proof + b"1 d 1 0\n"),
        )
        for formula, proof in mutations:
            with self.subTest(proof=proof[:80]):
                self.assert_rejected(formula, proof)

    def test_complete_rup_rat_deletion_semantics_are_hostile(self) -> None:
        php_formula, _ = self.fixture("php_2_1")
        two_formula, two_proof = self.fixture("two_group_rat")
        first = b"7 1 0 -5 1 2 -6 1 2 0"
        mutations = (
            (php_formula, b"4 0 3 1 2 0\n"),
            (php_formula, b"4 0 1 2 0\n"),
            (php_formula, b"4 0 1 2 3 1 0\n"),
            (php_formula, b"1 d 1 0\n4 0 1 2 3 0\n"),
            (php_formula, b"4 0 1 2 4 0\n"),
            (two_formula, two_proof.replace(first, b"7 1 0 -5 1 2 0")),
            (two_formula, two_proof.replace(first, b"7 1 0 -6 1 2 -5 1 2 0")),
            (
                two_formula,
                two_proof.replace(first, b"7 1 0 -5 1 2 -5 1 2 -6 1 2 0"),
            ),
            (two_formula, two_proof.replace(first, b"7 1 0 -5 1 3 -6 1 2 0")),
            (two_formula, two_proof.replace(first, b"7 1 0 1 -5 1 2 -6 1 2 0")),
        )
        for formula, proof in mutations:
            with self.subTest(proof=proof):
                self.assert_rejected(formula, proof)

    def test_actual_initial_max_and_vacuous_rat_boundaries(self) -> None:
        unused_formula = b"p cnf 3 3\n1 0\n2 0\n-1 -2 0\n"
        for literal in (b"3", b"-3"):
            self.assert_rejected(
                unused_formula,
                b"4 " + literal + b" 0 1 2 3 0\n5 0 1 2 3 0\n",
                reason="wire",
            )
        vacuous_formula = b"p cnf 2 2\n2 0\n-2 0\n"
        self.assert_rejected(
            vacuous_formula,
            b"3 1 0 0\n4 0 1 2 0\n",
            reason="semantic",
        )

    def test_formula_raw_profile_is_independently_enforced(self) -> None:
        _, proof = self.fixture("initial_empty")
        formulas = (
            b"p cnf 1 1\n0",  # missing LF
            b"p cnf 1 1\r\n0\r\n",
            b"p cnf 01 1\n0\n",
            b"p cnf 1 2\n0\n",
            b"p cnf 1 1\n1 -1 0\n",
            b"p cnf 1 1\n1 1 0\n",
            b"c comment\np cnf 1 1\n0\n",
            b"p cnf 0 1\n1 0\n",
        )
        for formula in formulas:
            with self.subTest(formula=formula):
                self.assert_rejected(formula, proof)

    def test_proof_line_cap_precedes_action_allocation(self) -> None:
        formula, _ = self.fixture("initial_empty")
        overlong = b"1" * (2 * 1024 * 1024 + 1) + b"\n"
        completed, result = self.run_checker(formula, overlong)
        self.assertEqual(completed.returncode, 3)
        self.assertEqual(result, {
            "result_version": 1,
            "status": "rejected",
            "reason": "resource",
        })

    def test_huge_decimal_and_global_action_cap_fail_closed(self) -> None:
        formula, _ = self.fixture("initial_empty")
        huge_decimal = b"9" * 5000 + b" 0 1 0\n"
        completed, result = self.run_checker(formula, huge_decimal)
        self.assertEqual(completed.returncode, 3)
        self.assertEqual(result["reason"], "resource")

        too_many_actions = b"1 d 0\n" * 1_000_001
        completed, result = self.run_checker(
            formula, too_many_actions, timeout=30
        )
        self.assertEqual(completed.returncode, 3)
        self.assertEqual(result["reason"], "resource")

    def test_absolute_literal_visit_cap_rejects_rat_amplification(self) -> None:
        width = 100_000
        partners = 700
        wide = b" ".join(str(value).encode("ascii") for value in range(1, width + 1))
        formula = (
            f"p cnf {width} {partners + 1}\n".encode("ascii")
            + wide
            + b" 0\n"
            + b"-1 -2 0\n" * partners
        )
        groups = b" ".join(
            f"-{identifier}".encode("ascii")
            for identifier in range(2, partners + 2)
        )
        proof = (
            str(partners + 2).encode("ascii")
            + b" "
            + wide
            + b" 0 "
            + groups
            + b" 0\n"
        )
        completed, result = self.run_checker(formula, proof, timeout=40)
        self.assertEqual(completed.returncode, 3)
        self.assertEqual(result["reason"], "resource")

    def test_mutation_differential_with_python_profile(self) -> None:
        formula, proof = self.fixture("rat_delete")
        generator = random.Random(529007)
        corpus: list[bytes] = [proof[:cut] for cut in range(0, len(proof), 4)]
        for _ in range(128):
            mutated = bytearray(proof)
            position = generator.randrange(len(mutated))
            mutated[position] = generator.randrange(128)
            corpus.append(bytes(mutated))
        for ordinal, candidate in enumerate(corpus):
            try:
                replay_lrat(formula, candidate)
            except PYTHON_REJECTIONS:
                python_accepts = False
            else:
                python_accepts = True
            completed, result = self.run_checker(formula, candidate)
            c_accepts = completed.returncode == 0
            with self.subTest(ordinal=ordinal, candidate=candidate):
                self.assertEqual(c_accepts, python_accepts, result)

    def test_regular_nonsymlink_input_boundary(self) -> None:
        formula, proof = self.fixture("initial_empty")
        with tempfile.TemporaryDirectory(prefix="proofgraph-lrat-c-link-") as raw:
            directory = Path(raw)
            target = directory / "target.cnf"
            link = directory / "link.cnf"
            proof_path = directory / "proof.lrat"
            target.write_bytes(formula)
            link.symlink_to(target)
            proof_path.write_bytes(proof)
            completed = subprocess.run(
                [str(self.binary), str(link), str(proof_path)],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
        self.assertEqual(completed.returncode, 66)
        self.assertEqual(
            json.loads(completed.stdout)["reason"],
            "input",
        )

    def test_fifo_inputs_reject_without_waiting_for_a_writer(self) -> None:
        formula, proof = self.fixture("initial_empty")
        with tempfile.TemporaryDirectory(prefix="proofgraph-lrat-c-fifo-") as raw:
            directory = Path(raw)
            regular_formula = directory / "formula.cnf"
            regular_proof = directory / "proof.lrat"
            formula_fifo = directory / "formula.fifo"
            proof_fifo = directory / "proof.fifo"
            regular_formula.write_bytes(formula)
            regular_proof.write_bytes(proof)
            os.mkfifo(formula_fifo)
            os.mkfifo(proof_fifo)
            invocations = (
                (formula_fifo, regular_proof),
                (regular_formula, proof_fifo),
            )
            for formula_path, proof_path in invocations:
                with self.subTest(formula=formula_path.name, proof=proof_path.name):
                    completed = subprocess.run(
                        [str(self.binary), str(formula_path), str(proof_path)],
                        cwd=ROOT,
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=2,
                    )
                    self.assertEqual(completed.returncode, 66)
                    self.assertEqual(completed.stderr, "")
                    self.assertEqual(
                        json.loads(completed.stdout),
                        {
                            "result_version": 1,
                            "status": "rejected",
                            "reason": "input",
                        },
                    )

    def test_source_is_standalone_and_has_no_authority_vocabulary(self) -> None:
        source = SOURCE.read_text(encoding="utf-8")
        for forbidden in (
            "#include <Python.h>",
            "proofgraph_sat",
            "system(",
            "popen(",
            "execv(",
            "CNFUnsatCertificate",
        ):
            self.assertNotIn(forbidden, source)
        self.assertIn("MAX_REPLAY_LITERAL_VISITS UINT64_C(67108864)", source)

    def test_source_toolchain_and_binary_lock(self) -> None:
        lock = json.loads(
            (ROOT / "sat_lrat_c" / "BUILD_LOCK.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(lock["schema_version"], 1)
        self.assertEqual(lock["authority"], "none-local-conformance-only")
        self.assertEqual(lock["profile"], "dense-full-lrat-text-v1")
        locked_argv = [
            str(ROOT / value) if value == "sat_lrat_c/checker.c" else value
            for value in lock["compiler"]["argv_before_output"]
        ]
        self.assertEqual(tuple(locked_argv), LOCKED_COMPILE_ARGV)
        self.assertEqual(
            lock["source"]["sha256"],
            "sha256:" + hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        )
        compiler = subprocess.run(
            [lock["compiler"]["path"], "--version"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(compiler.returncode, 0, compiler.stderr)
        self.assertEqual(
            compiler.stdout.splitlines()[0],
            lock["compiler"]["version_first_line"],
        )
        self.assertEqual(
            lock["binary"]["expected_elf_sha256"],
            "sha256:" + hashlib.sha256(self.binary.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            lock["binary"]["expected_size"], self.binary.stat().st_size
        )


if __name__ == "__main__":
    unittest.main()
