from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "stahl_lrat_profile", ROOT / "benchmarks/stahl_k4_2026_10_03/lrat_profile.py"
)
assert SPEC is not None and SPEC.loader is not None
PROFILE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROFILE)
FIXTURES = ROOT / "sat_lrat_c/fixtures"


@unittest.skipUnless(
    sys.platform == "linux" and sys.maxsize >= 2**63 - 1 and PROFILE.COMPILER.is_file(),
    "native Stahl LRAT qualification requires 64-bit Linux and /usr/bin/gcc",
)
class StahlLratProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build_directory = tempfile.TemporaryDirectory(prefix="stahl-lrat-tests-")
        cls.binary = Path(cls.build_directory.name) / "checker"
        cls.metadata = PROFILE.build_checker(cls.binary)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.build_directory.cleanup()

    def replay(self, formula: bytes, proof: bytes, *, memory_bytes=None):
        with tempfile.TemporaryDirectory(prefix="stahl-lrat-inputs-") as temporary:
            formula_path = Path(temporary) / "formula.cnf"
            proof_path = Path(temporary) / "proof.lrat"
            formula_path.write_bytes(formula)
            proof_path.write_bytes(proof)
            options = {} if memory_bytes is None else {"memory_bytes": memory_bytes}
            return PROFILE.run_checker(
                self.binary, formula_path, proof_path,
                expected_binary_digest=self.metadata["binary_digest"],
                timeout_seconds=60, **options,
            )

    def test_original_source_and_profile_remain_exactly_unchanged(self):
        source = (ROOT / "sat_lrat_c/checker.c").read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(), PROFILE.SOURCE_SHA256)
        original_lock = json.loads((ROOT / "sat_lrat_c/BUILD_LOCK.json").read_bytes())
        self.assertEqual(original_lock["profile"], "dense-full-lrat-text-v1")
        generated = PROFILE.derive_source(source)
        self.assertEqual(
            generated.replace(PROFILE.STAHL_DECLARATIONS, PROFILE.ORIGINAL_DECLARATIONS),
            source,
        )
        self.assertEqual(generated.count(PROFILE.STAHL_DECLARATIONS), 1)
        self.assertEqual(PROFILE.derive_source(source), generated)
        with self.assertRaises(PROFILE.ProfileError):
            PROFILE.derive_source(source + b"\n")

    def test_build_metadata_binds_source_compiler_binary_and_authority(self):
        report = self.metadata
        self.assertEqual(report["profile"], "stahl-full-lrat-text-v1")
        self.assertEqual(report["authority"], "benchmark-computational-replay-only")
        self.assertEqual(report["original_source_digest"], "sha256:" + PROFILE.SOURCE_SHA256)
        compiler = subprocess.run([str(PROFILE.COMPILER), "--version"],
                                  check=True, capture_output=True, text=True)
        self.assertEqual(report["compiler_version"], compiler.stdout.splitlines()[0])
        self.assertEqual(report["binary_digest"], "sha256:" + hashlib.sha256(self.binary.read_bytes()).hexdigest())
        generated = PROFILE.derive_source((ROOT / "sat_lrat_c/checker.c").read_bytes())
        self.assertEqual(report["generated_source_digest"], "sha256:" + hashlib.sha256(generated).hexdigest())
        with self.assertRaises(PROFILE.ProfileError):
            PROFILE.build_checker(self.binary)

    def test_compiler_choice_and_optional_reproduction_version(self):
        output = Path(self.build_directory.name) / "other-checker"
        with self.assertRaises(PROFILE.ProfileError):
            PROFILE.build_checker(output, compiler=Path("gcc"))
        with self.assertRaises(PROFILE.ProfileError):
            PROFILE.build_checker(output, required_version="not the installed compiler")
        report = PROFILE.build_checker(output, compiler=PROFILE.COMPILER,
                                       required_version=self.metadata["compiler_version"])
        self.assertEqual(report["binary_digest"], self.metadata["binary_digest"])

    def test_all_four_original_fixtures_and_exact_replay_facts(self):
        for name, visits in (("initial_empty", 0), ("php_2_1", 11),
                             ("rat_delete", 33), ("two_group_rat", 38)):
            formula = (FIXTURES / f"{name}.cnf").read_bytes()
            proof = (FIXTURES / f"{name}.lrat").read_bytes()
            with self.subTest(name=name):
                result = self.replay(formula, proof)
                self.assertEqual(result["status"], "conformant")
                self.assertEqual(result["profile"], PROFILE.PROFILE_NAME)
                self.assertEqual(result["replay_literal_visits"], visits)
                self.assertEqual(result["formula_payload_digest"], "sha256:" + hashlib.sha256(formula).hexdigest())
                self.assertEqual(result["proof_payload_digest"], "sha256:" + hashlib.sha256(proof).hexdigest())

    def test_formula_above_old_byte_and_million_clause_limits(self):
        # Empty initial clause makes this a cheap, already-known contradiction.
        # Repeated units exercise storage/parsing only, not frontier solving.
        repeated_units = 1_700_000
        count = repeated_units + 1
        formula = f"p cnf 1000000 {count}\n0\n".encode() + b"1000000 0\n" * repeated_units
        proof = f"{count + 1} 0 1 0\n".encode()
        self.assertGreater(len(formula), 16 * 1024 * 1024)
        result = self.replay(formula, proof)
        self.assertEqual(result["status"], "conformant")
        self.assertEqual(result["formula_clause_count"], count)
        self.assertEqual(result["formula_byte_count"], len(formula))
        self.assertEqual(result["replay_literal_visits"], repeated_units)

    def test_proof_above_old_sixteen_mib_limit(self):
        formula = b"p cnf 2000 3\n0\n1 0\n2000 0\n"
        literals = " ".join(map(str, range(1, 2001))).encode()
        additions = 2000
        proof = b"".join(str(index + 4).encode() + b" " + literals + b" 0 2 0\n"
                         for index in range(additions))
        proof += f"{additions + 4} 0 1 0\n".encode()
        self.assertGreater(len(proof), 16 * 1024 * 1024)
        result = self.replay(formula, proof)
        self.assertEqual(result["status"], "conformant")
        self.assertEqual(result["addition_count"], additions + 1)
        self.assertEqual(result["proof_byte_count"], len(proof))

    def test_strict_parser_semantic_and_final_eof_mutations_reject(self):
        formula = (FIXTURES / "php_2_1.cnf").read_bytes()
        proof = (FIXTURES / "php_2_1.lrat").read_bytes()
        for bad_formula, bad_proof in (
            (formula, b"4 0 1 2 0\n"),  # No guided final conflict.
            (formula, proof[:-1]),
            (formula, proof + b"1 d 1 0\n"),
            (formula, proof.replace(b" ", b"  ", 1)),
            (formula, proof.replace(b"\n", b"\r\n")),
            (formula, proof.replace(b"4", b"99", 1)),
            (formula, b"1 d 1 0\n4 0 1 2 3 0\n"),
            (formula, b"4 0 1 2 3 1 0\n"),
            (b"p cnf 2 1\n1 -1 0\n", b"2 0 1 0\n"),
        ):
            with self.subTest(proof=bad_proof[:80]):
                self.assertEqual(self.replay(bad_formula, bad_proof)["status"], "rejected")

    def test_rat_coverage_and_deletion_mutations_reject(self):
        formula = (FIXTURES / "two_group_rat.cnf").read_bytes()
        proof = (FIXTURES / "two_group_rat.lrat").read_bytes()
        first = b"7 1 0 -5 1 2 -6 1 2 0"
        for replacement in (
            b"7 1 0 -5 1 2 0",
            b"7 1 0 -6 1 2 -5 1 2 0",
            b"7 1 0 -5 1 2 -5 1 2 -6 1 2 0",
            b"7 1 0 -5 1 3 -6 1 2 0",
        ):
            with self.subTest(replacement=replacement):
                self.assertEqual(self.replay(formula, proof.replace(first, replacement))["status"], "rejected")
        formula = (FIXTURES / "rat_delete.cnf").read_bytes()
        proof = (FIXTURES / "rat_delete.lrat").read_bytes()
        for replacement in (b"2 d 5 6 0", b"1 d 6 5 0", b"1 d 5 5 0"):
            self.assertEqual(self.replay(formula, proof.replace(b"1 d 5 6 0", replacement))["status"], "rejected")

    def test_new_header_and_line_resource_caps_reject(self):
        proof = b"2 0 1 0\n"
        for formula in (b"p cnf 2000001 1\n0\n", b"p cnf 0 6000001\n0\n"):
            self.assertEqual(self.replay(formula, proof)["reason"], "resource")
        result = self.replay(b"p cnf 0 1\n0\n", b"1" * (2 * 1024 * 1024 + 1) + b"\n")
        self.assertEqual(result["reason"], "resource")

    def test_file_size_caps_reject_before_buffer_allocation(self):
        with tempfile.TemporaryDirectory(prefix="stahl-lrat-caps-") as temporary:
            formula = Path(temporary) / "formula"
            proof = Path(temporary) / "proof"
            formula.write_bytes(b"p cnf 0 1\n0\n")
            proof.write_bytes(b"2 0 1 0\n")
            for path, maximum in ((formula, PROFILE.FORMULA_BYTES), (proof, PROFILE.PROOF_BYTES)):
                original = path.read_bytes()
                with path.open("r+b") as stream:
                    stream.truncate(maximum + 1)
                result = PROFILE.run_checker(self.binary, formula, proof, timeout_seconds=10)
                self.assertEqual(result["reason"], "resource")
                path.write_bytes(original)

    def test_symlinks_and_fifos_reject_without_waiting(self):
        with tempfile.TemporaryDirectory(prefix="stahl-lrat-links-") as temporary:
            directory = Path(temporary)
            formula = directory / "formula"
            proof = directory / "proof"
            formula.write_bytes(b"p cnf 0 1\n0\n")
            proof.write_bytes(b"2 0 1 0\n")
            link = directory / "formula-link"
            link.symlink_to(formula)
            fifo = directory / "formula-fifo"
            os.mkfifo(fifo)
            for selected in (link, fifo):
                result = PROFILE.run_checker(self.binary, selected, proof, timeout_seconds=3)
                self.assertEqual(result["reason"], "input")

    def test_process_identity_and_limits_fail_closed(self):
        for kwargs in ({"timeout_seconds": 0}, {"timeout_seconds": float("nan")},
                       {"timeout_seconds": 1801}, {"memory_bytes": 0},
                       {"memory_bytes": PROFILE.MAX_MEMORY_BYTES + 1},
                       {"expected_binary_digest": "sha256:" + "0" * 64}):
            with self.subTest(kwargs=kwargs), self.assertRaises(PROFILE.ProfileError):
                PROFILE.run_checker(self.binary, Path("unused"), Path("unused"), **kwargs)

    def test_contradictory_or_unrecognized_output_cannot_accept(self):
        for returncode, output in (
            (0, b'{"result_version":1,"status":"rejected","reason":"wire"}\n'),
            (0, b'{"result_version":1,"status":"conformant","profile":"dense-full-lrat-text-v1"}\n'),
            (0, b'{"result_version":1,"status":"conformant"}\n'),
            (0, b'{"result_version":1,"result_version":1,"status":"rejected","reason":"wire"}\n'),
            (0, b"not json\n"),
            (-9, b""),
        ):
            completed = subprocess.CompletedProcess([], returncode, stdout=output, stderr=b"")
            with self.subTest(output=output), patch.object(PROFILE.subprocess, "run", return_value=completed):
                with self.assertRaises(PROFILE.ProfileError):
                    PROFILE.run_checker(self.binary, Path("unused"), Path("unused"))
        with patch.object(PROFILE.subprocess, "run", side_effect=subprocess.TimeoutExpired([], 1)):
            with self.assertRaises(PROFILE.ProfileError):
                PROFILE.run_checker(self.binary, Path("unused"), Path("unused"))


if __name__ == "__main__":
    unittest.main()
