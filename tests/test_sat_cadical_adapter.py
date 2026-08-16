from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest

from proofgraph_sat.cadical import (
    CADICAL_NATIVE_LRAT_PROFILE,
    CADICAL_SOURCE_COMMIT,
    CADICAL_SOURCE_TREE,
    CADICAL_VERSION,
    OUTCOME_FOUND_ASSIGNMENT,
    OUTCOME_REFUTED_CANDIDATE,
    OUTCOME_UNKNOWN,
    analyze_cadical_run,
    normalize_cadical_lrat,
    normalize_cadical_lrat_stream,
    parse_cadical_result,
)
from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
from proofgraph_sat.lrat import replay_lrat
from proofgraph_sat.lrat_independent import independent_replay_lrat
from proofgraph_sat.lrat_models import DEFAULT_LRAT_LIMITS
from proofgraph_ramsey.cnf import encode_triangle_avoidance_cnf


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "sat_cadical"
FIXTURES = PACK / "fixtures"
FORMULA = (FIXTURES / "php_5_4.cnf").read_bytes()
RESULT = (FIXTURES / "php_5_4.result").read_bytes()
RAW = (FIXTURES / "php_5_4.raw.lrat").read_bytes()
NORMALIZED = (FIXTURES / "php_5_4.normalized.lrat").read_bytes()
R33_FORMULA = (FIXTURES / "r33_k6.cnf").read_bytes()
R33_RESULT = (FIXTURES / "r33_k6.result").read_bytes()
R33_RAW = (FIXTURES / "r33_k6.raw.lrat").read_bytes()
R33_NORMALIZED = (FIXTURES / "r33_k6.normalized.lrat").read_bytes()
LRAT_FAILURE = (SATSafetyLimitError, SATSchemaError)

SOURCE = ROOT / "sat_lrat_c" / "checker.c"
LOCKED_C_COMPILE_ARGV = (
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


class CadicalResultParserTests(unittest.TestCase):
    def test_sat_model_is_complete_canonical_and_double_checked(self) -> None:
        formula = b"p cnf 3 2\n1 -2 0\n3 0\n"
        result = b"s SATISFIABLE\nv 1 -2 3 0\n"
        facts = parse_cadical_result(formula, result, exit_code=10)
        self.assertEqual(facts.outcome, OUTCOME_FOUND_ASSIGNMENT)
        self.assertEqual(facts.exit_code, 10)
        self.assertEqual(facts.result_byte_count, len(result))
        self.assertEqual(
            facts.result_payload_digest,
            "sha256:" + hashlib.sha256(result).hexdigest(),
        )
        self.assertIsNotNone(facts.model_certificate)
        assert facts.model_certificate is not None
        self.assertEqual(facts.model_certificate.values, "101")
        self.assertEqual(facts.model_certificate.variable_count, 3)

    def test_unsat_and_unknown_markers_are_exact(self) -> None:
        unsat = parse_cadical_result(FORMULA, RESULT, exit_code=20)
        self.assertEqual(unsat.outcome, OUTCOME_REFUTED_CANDIDATE)
        self.assertIsNone(unsat.model_certificate)
        unknown = parse_cadical_result(
            b"p cnf 0 0\n", b"c UNKNOWN\n", exit_code=0
        )
        self.assertEqual(unknown.outcome, OUTCOME_UNKNOWN)
        self.assertIsNone(unknown.model_certificate)

    def test_missing_contradictory_duplicate_and_wrong_exit_fail(self) -> None:
        formula = b"p cnf 1 1\n1 0\n"
        malformed = (
            (b"s SATISFIABLE\n", 10),
            (b"s UNSATISFIABLE\n", 10),
            (b"s SATISFIABLE\nv 1 0\ns UNSATISFIABLE\n", 10),
            (b"s UNSATISFIABLE\ns UNSATISFIABLE\n", 20),
            (b"s SATISFIABLE\nv -1 0\n", 10),
            (b"s SATISFIABLE\nv 1 0\n", 20),
            (b"c UNKNOWN\ns SATISFIABLE\n", 0),
            (b"c UNKNOWN\n", 1),
            (b"s SATISFIABLE\nv +1 0\n", 10),
            (b"s SATISFIABLE\nv 01 0\n", 10),
            (b"s SATISFIABLE\nv 1 0 0\n", 10),
            (b"s SATISFIABLE\nv 1 2 0\n", 10),
            (b"s SATISFIABLE\nv 1 0", 10),
            (b"s SATISFIABLE\r\nv 1 0\r\n", 10),
        )
        for payload, exit_code in malformed:
            with self.subTest(payload=payload, exit_code=exit_code):
                with self.assertRaises(LRAT_FAILURE):
                    parse_cadical_result(formula, payload, exit_code=exit_code)

        with self.assertRaises(SATSchemaError):
            parse_cadical_result(formula, b"c UNKNOWN\n", exit_code=True)
        with self.assertRaises(SATSchemaError):
            parse_cadical_result(
                formula, bytearray(b"c UNKNOWN\n"), exit_code=0  # type: ignore[arg-type]
            )

    def test_model_tokens_are_bounded_before_flattening(self) -> None:
        formula = b"p cnf 1 1\n1 0\n"
        with self.assertRaises(SATSchemaError):
            parse_cadical_result(
                formula,
                b"s SATISFIABLE\nv " + b"1 " * 1000 + b"0\n",
                exit_code=10,
            )

        wrapped_formula = b"p cnf 3 2\n1 -2 0\n3 0\n"
        wrapped = parse_cadical_result(
            wrapped_formula,
            b"s SATISFIABLE\nv 1\nv -2\nv 3\nv 0\n",
            exit_code=10,
        )
        self.assertIsNotNone(wrapped.model_certificate)
        assert wrapped.model_certificate is not None
        self.assertEqual(wrapped.model_certificate.values, "101")

    def test_result_line_count_is_bounded_before_split(self) -> None:
        formula = b"p cnf 1 1\n1 0\n"
        with self.assertRaises(SATSafetyLimitError):
            parse_cadical_result(
                formula,
                b"s SATISFIABLE\nv 1\nv 0\nv 0\n",
                exit_code=10,
            )
        many_lines = b"s SATISFIABLE\n" + b"v 1\n" * 10_000 + b"v 0\n"
        with self.assertRaises(SATSafetyLimitError):
            parse_cadical_result(formula, many_lines, exit_code=10)
        for marker, exit_code in (
            (b"s UNSATISFIABLE\n", 20),
            (b"c UNKNOWN\n", 0),
        ):
            with self.subTest(exit_code=exit_code):
                with self.assertRaises(SATSafetyLimitError):
                    parse_cadical_result(
                        formula,
                        marker + b"x\n" * 10_000,
                        exit_code=exit_code,
                    )

    def test_tight_formula_limits_apply_to_every_solver_outcome(self) -> None:
        formula = b"p cnf 1 2\n1 0\n-1 0\n"
        limits = replace(DEFAULT_LRAT_LIMITS, max_initial_clauses=1)
        cases = (
            (b"s SATISFIABLE\nv 1 0\n", 10),
            (b"s UNSATISFIABLE\n", 20),
            (b"c UNKNOWN\n", 0),
        )
        for result, exit_code in cases:
            with self.subTest(exit_code=exit_code):
                with self.assertRaises(SATSafetyLimitError):
                    parse_cadical_result(
                        formula,
                        result,
                        exit_code=exit_code,
                        limits=limits,
                    )
                with self.assertRaises(SATSafetyLimitError):
                    analyze_cadical_run(
                        formula,
                        result,
                        b"untrusted producer bytes\n",
                        exit_code=exit_code,
                        limits=limits,
                    )
class CadicalNormalizerTests(unittest.TestCase):
    def test_locked_fixture_normalizes_exactly_and_records_identities(self) -> None:
        normalized, facts = normalize_cadical_lrat(FORMULA, RAW)
        self.assertEqual(normalized, NORMALIZED)
        self.assertEqual(facts.source_proof_format, CADICAL_NATIVE_LRAT_PROFILE)
        self.assertEqual(facts.normalized_proof_format, "dense-full-lrat-text-v1")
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

    def test_only_deletion_lines_change(self) -> None:
        raw_lines = RAW.splitlines(keepends=True)
        normalized_lines = NORMALIZED.splitlines(keepends=True)
        self.assertEqual(len(raw_lines), len(normalized_lines))
        changed = 0
        for raw_line, normalized_line in zip(raw_lines, normalized_lines):
            raw_tokens = raw_line.removesuffix(b"\n").split(b" ")
            if len(raw_tokens) >= 2 and raw_tokens[1] == b"d":
                changed += 1
                deletion_ids = sorted(int(token) for token in raw_tokens[2:-1])
                self.assertEqual(
                    normalized_line,
                    b"1 d "
                    + b" ".join(str(value).encode() for value in deletion_ids)
                    + b" 0\n",
                )
            else:
                self.assertEqual(normalized_line, raw_line)
        self.assertEqual(changed, 7)

    def assert_rejected(self, proof: bytes) -> None:
        with self.assertRaises(LRAT_FAILURE):
            normalize_cadical_lrat(FORMULA, proof)

    def test_native_wire_id_activity_and_final_empty_mutations_fail(self) -> None:
        mutations = (
            RAW.replace(b"48 d 47 46 0", b"47 d 47 46 0"),
            RAW.replace(b"48 d 47 46 0", b"48 d 47 47 0"),
            RAW.replace(b"48 d 47 46 0", b"48 d 47 99 0"),
            RAW.replace(b"48 d 47 46 0", b"48 d 47 46 46 0"),
            RAW.replace(b"46 -18", b"47 -18", 1),
            RAW.replace(b"46 -18", b"46 -18 -18", 1),
            RAW.replace(b"46 -18", b"46 -18 18", 1),
            RAW.replace(b"30 24 40", b"30 -24 40", 1),
            RAW + b"94 0 93 0\n",
            RAW.rsplit(b"\n", 2)[0] + b"\n",
            RAW[:-1],
            RAW.replace(b"46 -18", b"46  -18", 1),
            RAW.replace(b"46 -18", b"46\t-18", 1),
            RAW.replace(b"46 -18", b"46 \xff", 1),
        )
        for proof in mutations:
            with self.subTest(proof_digest=hashlib.sha256(proof).hexdigest()):
                self.assert_rejected(proof)

    def test_every_relevant_limit_fails_closed(self) -> None:
        mutations = (
            {"max_proof_bytes": len(RAW) - 1},
            {"max_proof_line_bytes": max(map(len, RAW.splitlines())) - 1},
            {"max_actions": 54},
            {"max_additions": 47},
            {"max_deletions": 6},
            {"max_tokens": sum(len(line.split()) for line in RAW.splitlines()) - 1},
            {"max_clause_id": 92},
            {"max_live_clauses": 45},
            {
                "max_literals": sum(
                    len(line.split()[1 : line.split().index(b"0")])
                    for line in RAW.splitlines()
                    if len(line.split()) >= 2 and line.split()[1] != b"d"
                )
                - 1
            },
            {
                "max_hints": sum(
                    len(line.split()[line.split().index(b"0") + 1 : -1])
                    for line in RAW.splitlines()
                    if len(line.split()) >= 2 and line.split()[1] != b"d"
                )
                - 1
            },
            {
                "max_deletion_ids": sum(
                    len(line.split()[2:-1])
                    for line in RAW.splitlines()
                    if len(line.split()) >= 2 and line.split()[1] == b"d"
                )
                - 1
            },
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(SATSafetyLimitError):
                    normalize_cadical_lrat(
                        FORMULA,
                        RAW,
                        limits=replace(DEFAULT_LRAT_LIMITS, **mutation),
                    )

    def test_initial_live_clause_cap_precedes_proof_deletion(self) -> None:
        formula = b"p cnf 1 3\n1 0\n-1 0\n1 0\n"
        proof = b"3 d 1 2 0\n4 0 3 0\n"
        with self.assertRaises(SATSafetyLimitError):
            normalize_cadical_lrat(
                formula,
                proof,
                limits=replace(DEFAULT_LRAT_LIMITS, max_live_clauses=2),
            )

    def test_streaming_sink_is_staging_and_partial_output_is_discarded(self) -> None:
        invalid = RAW.replace(b"48 d 47 46 0", b"47 d 47 46 0")
        sink = BytesIO()
        with self.assertRaises(SATSchemaError):
            normalize_cadical_lrat_stream(FORMULA, BytesIO(invalid), sink)
        self.assertEqual(sink.getvalue(), b"".join(RAW.splitlines(keepends=True)[:3]))
        self.assertNotEqual(sink.getvalue(), NORMALIZED)

        class ShortSink:
            def write(self, payload: bytes) -> int:
                return len(payload) - 1

        with self.assertRaises(SATSchemaError):
            normalize_cadical_lrat_stream(FORMULA, BytesIO(RAW), ShortSink())

        class TextSource:
            def readline(self, _limit: int) -> str:
                return ""

        with self.assertRaises(SATSchemaError):
            normalize_cadical_lrat_stream(FORMULA, TextSource(), BytesIO())

    def test_run_analysis_normalizes_only_exit_twenty(self) -> None:
        unsat = analyze_cadical_run(
            FORMULA, RESULT, RAW, exit_code=20
        )
        self.assertEqual(unsat.normalized_proof_payload, NORMALIZED)
        self.assertIsNotNone(unsat.normalization)

        sat_formula = b"p cnf 1 1\n1 0\n"
        partial = b"untrusted partial producer trace\n"
        sat = analyze_cadical_run(
            sat_formula,
            b"s SATISFIABLE\nv 1 0\n",
            partial,
            exit_code=10,
        )
        self.assertIsNone(sat.normalization)
        self.assertIsNone(sat.normalized_proof_payload)
        self.assertEqual(sat.raw_proof_byte_count, len(partial))

        unknown = analyze_cadical_run(
            sat_formula,
            b"c UNKNOWN\n",
            partial,
            exit_code=0,
        )
        self.assertIsNone(unknown.normalization)
        self.assertIsNone(unknown.normalized_proof_payload)

        with self.assertRaises(SATSchemaError):
            analyze_cadical_run(FORMULA, RESULT, b"", exit_code=20)


class CadicalReplayAndLockTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._build = tempfile.TemporaryDirectory(prefix="proofgraph-cadical-c-")
        cls.c_binary = Path(cls._build.name) / "proofgraph-lrat-conformance-c"
        completed = subprocess.run(
            [*LOCKED_C_COMPILE_ARGV, "-o", str(cls.c_binary)],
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

    def run_c(
        self, proof: bytes, *, formula: bytes = FORMULA
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cadical-c-input-") as raw:
            directory = Path(raw)
            formula_path = directory / "formula.cnf"
            proof_path = directory / "proof.lrat"
            formula_path.write_bytes(formula)
            proof_path.write_bytes(proof)
            return subprocess.run(
                [str(self.c_binary), str(formula_path), str(proof_path)],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                timeout=20,
            )

    def test_raw_mismatch_then_python_and_c_accept_normalized(self) -> None:
        for replay in (replay_lrat, independent_replay_lrat):
            with self.subTest(replay=replay.__module__, proof="raw"):
                with self.assertRaises(LRAT_FAILURE):
                    replay(FORMULA, RAW)
            result = replay(FORMULA, NORMALIZED)
            self.assertEqual(result.proof_step_count, 55)
            self.assertEqual(result.addition_count, 48)
            self.assertEqual(result.deletion_count, 7)
            self.assertEqual(result.final_empty_clause_id, 93)

        raw_c = self.run_c(RAW)
        self.assertEqual(raw_c.returncode, 2)
        self.assertEqual(json.loads(raw_c.stdout)["reason"], "wire")
        normalized_c = self.run_c(NORMALIZED)
        self.assertEqual(normalized_c.returncode, 0)
        facts = json.loads(normalized_c.stdout)
        self.assertEqual(facts["status"], "conformant")
        self.assertEqual(facts["proof_step_count"], 55)
        self.assertEqual(facts["replay_literal_visits"], 1223)

    def test_lean_runtime_conformance_accepts_both_exact_normalized_files(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        built = subprocess.run(
            ["lake", "build"],
            cwd=ROOT / "sat_lrat_lean_pack",
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=90,
        )
        self.assertEqual(built.returncode, 0, built.stdout)
        source = (
            "import ProofGraphSatLRAT\n\n"
            "def main (args : List String) : IO UInt32 := do\n"
            "  match args with\n"
            "  | [formulaPath, proofPath] =>\n"
            "      let formulaBytes <- IO.FS.readBinFile formulaPath\n"
            "      let proofBytes <- IO.FS.readBinFile proofPath\n"
            "      let accepted := ProofGraphSatLRAT.check formulaBytes proofBytes\n"
            "      IO.println accepted\n"
            "      return if accepted then 0 else 1\n"
            "  | _ =>\n"
            "      IO.eprintln \"expected FORMULA NORMALIZED_LRAT\"\n"
            "      return 2\n"
        )
        with tempfile.TemporaryDirectory(prefix="proofgraph-cadical-lean-") as raw:
            probe = Path(raw) / "CadicalNormalizedFixture.lean"
            probe.write_text(source, encoding="utf-8")
            for stem in ("php_5_4", "r33_k6"):
                with self.subTest(stem=stem):
                    process = subprocess.Popen(
                        [
                            "lake",
                            "-q",
                            "env",
                            "lean",
                            "--run",
                            str(probe),
                            str(FIXTURES / f"{stem}.cnf"),
                            str(FIXTURES / f"{stem}.normalized.lrat"),
                        ],
                        cwd=ROOT / "sat_lrat_lean_pack",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        start_new_session=True,
                    )
                    try:
                        stdout, stderr = process.communicate(timeout=20)
                    except subprocess.TimeoutExpired:
                        # Lake can leave Lean descendants behind unless its
                        # entire fresh process group is killed on timeout.
                        os.killpg(process.pid, signal.SIGKILL)
                        stdout, stderr = process.communicate()
                        self.fail(
                            f"Lean conformance probe timed out for {stem}: "
                            + stdout
                            + stderr
                        )
                    self.assertEqual(process.returncode, 0, stdout + stderr)
                    self.assertEqual(stdout, "true\n")
                    self.assertEqual(stderr, "")

    def test_r33_k6_incubator_raw_normalize_then_python_and_c(self) -> None:
        # This calibrates the generic adapter against the existing known-UNSAT
        # boundary.  It is not an R33 package artifact or approved evidence.
        self.assertEqual(
            R33_FORMULA,
            encode_triangle_avoidance_cnf(6).to_dimacs_bytes(),
        )
        analyzed = analyze_cadical_run(
            R33_FORMULA,
            R33_RESULT,
            R33_RAW,
            exit_code=20,
        )
        self.assertEqual(analyzed.normalized_proof_payload, R33_NORMALIZED)
        self.assertIsNotNone(analyzed.normalization)
        assert analyzed.normalization is not None
        self.assertEqual(analyzed.normalization.raw_proof_byte_count, 699)
        self.assertEqual(analyzed.normalization.normalized_proof_byte_count, 695)
        self.assertEqual(analyzed.normalization.proof_step_count, 29)
        self.assertEqual(analyzed.normalization.addition_count, 25)
        self.assertEqual(analyzed.normalization.deletion_count, 4)
        self.assertEqual(analyzed.normalization.final_empty_clause_id, 65)
        self.assertEqual(
            analyzed.normalization.raw_proof_payload_digest,
            "sha256:9b3aa3a61daeb04daa152d9e7266f088378fa54e0233a076f0c63d172c13974d",
        )
        self.assertEqual(
            analyzed.normalization.normalized_proof_payload_digest,
            "sha256:581ae4c7d73af9e777ea8b5293680cb9fb6b6bc6ac0caab5bc69668d13dbd150",
        )

        for replay in (replay_lrat, independent_replay_lrat):
            with self.subTest(replay=replay.__module__, proof="raw"):
                with self.assertRaises(LRAT_FAILURE):
                    replay(R33_FORMULA, R33_RAW)
            facts = replay(R33_FORMULA, R33_NORMALIZED)
            self.assertEqual(facts.proof_step_count, 29)
            self.assertEqual(facts.final_empty_clause_id, 65)

        raw_c = self.run_c(R33_RAW, formula=R33_FORMULA)
        self.assertEqual(raw_c.returncode, 2)
        self.assertEqual(json.loads(raw_c.stdout)["reason"], "wire")
        normalized_c = self.run_c(R33_NORMALIZED, formula=R33_FORMULA)
        self.assertEqual(normalized_c.returncode, 0)
        c_facts = json.loads(normalized_c.stdout)
        self.assertEqual(c_facts["status"], "conformant")
        self.assertEqual(c_facts["proof_step_count"], 29)
        self.assertEqual(c_facts["replay_literal_visits"], 520)

    def test_source_toolchain_license_fixture_and_authority_lock(self) -> None:
        lock = json.loads((PACK / "BUILD_LOCK.json").read_text(encoding="utf-8"))
        self.assertEqual(lock["schema_version"], 1)
        self.assertEqual(lock["authority"], "none-local-producer-conformance-only")
        self.assertEqual(lock["source"]["commit"], CADICAL_SOURCE_COMMIT)
        self.assertEqual(lock["source"]["tree"], CADICAL_SOURCE_TREE)
        self.assertEqual(
            lock["source"],
            {
                "commit": CADICAL_SOURCE_COMMIT,
                "repository": "https://github.com/arminbiere/cadical",
                "tag": "rel-3.0.1",
                "tree": CADICAL_SOURCE_TREE,
            },
        )
        self.assertEqual(lock["solver"]["version"], CADICAL_VERSION)
        self.assertEqual(
            lock["solver"]["native_proof_profile"], CADICAL_NATIVE_LRAT_PROFILE
        )
        self.assertEqual(
            lock["solver"]["argv_template"],
            [
                "CADICAL",
                "--strict",
                "--lrat",
                "--no-binary",
                "--factor=false",
                "--seed=0",
                "-w",
                "RESULT",
                "FORMULA",
                "RAW_LRAT",
            ],
        )
        self.assertEqual(
            lock["build"]["configure_argv"],
            ["./configure", "--competition", "-static"],
        )
        self.assertEqual(
            lock["build"]["make_argv"],
            ["make", "-C", "build", "-j1", "cadical"],
        )
        self.assertEqual(
            lock["build"]["environment"],
            {
                "CC": "/usr/bin/gcc",
                "CFLAGS": "-DNBUILD",
                "CXX": "/usr/bin/g++",
                "CXXFLAGS": "-DNBUILD",
                "LC_ALL": "C",
                "PATH": "/usr/bin:/bin",
                "SOURCE_DATE_EPOCH": "1784475655",
                "TZ": "UTC",
            },
        )
        self.assertEqual(
            lock["toolchain"],
            {
                "ar_path": "/usr/bin/ar",
                "binutils_version_first_line":
                    "GNU ld (GNU Binutils for Ubuntu) 2.46",
                "gcc_path": "/usr/bin/gcc",
                "gcc_version_first_line":
                    "gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0",
                "gxx_path": "/usr/bin/g++",
                "gxx_version_first_line":
                    "g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0",
                "make_path": "/usr/bin/make",
                "make_version_first_line": "GNU Make 4.4.1",
            },
        )
        self.assertFalse(lock["build"]["offline_source_vendoring_complete"])
        self.assertFalse(
            lock["local_reproduction"]["executor_build_receipt_complete"]
        )
        self.assertEqual(
            lock["local_reproduction"]["binary_expected_sha256"],
            "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb",
        )
        self.assertEqual(
            lock["local_reproduction"]["binary_expected_size"], 2_747_456
        )
        self.assertIs(lock["local_reproduction"]["binary_is_static"], True)
        self.assertEqual(
            lock["normalizer"],
            {
                "normalized_profile": "dense-full-lrat-text-v1",
                "operation": (
                    "validate native text LRAT; preserve additions; rewrite "
                    "deletion prefix to 1 and sort unique targets"
                ),
                "trust": "untrusted-producer-transform",
            },
        )
        self.assertFalse((PACK / "cadical").exists())
        self.assertEqual(
            "sha256:" + hashlib.sha256((PACK / "LICENSE").read_bytes()).hexdigest(),
            lock["license"]["expected_sha256"],
        )
        expected = {
            "php_5_4.cnf": "6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a",
            "php_5_4.result": "bde6e1eede96772c07c8ce29fd18088863815bd043aa59a06f11f5838cf8a162",
            "php_5_4.raw.lrat": "48af7ef8461ac63263c9d99a561b40428349890f6bd7dd3f21e8d061faa8aa72",
            "php_5_4.normalized.lrat": "38cf4cfafe7e4e93970566711bb60154c95bbec746903c47f1eac5d7452df534",
            "r33_k6.cnf": "0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e",
            "r33_k6.result": "bde6e1eede96772c07c8ce29fd18088863815bd043aa59a06f11f5838cf8a162",
            "r33_k6.raw.lrat": "9b3aa3a61daeb04daa152d9e7266f088378fa54e0233a076f0c63d172c13974d",
            "r33_k6.normalized.lrat": "581ae4c7d73af9e777ea8b5293680cb9fb6b6bc6ac0caab5bc69668d13dbd150",
        }
        for name, digest in expected.items():
            with self.subTest(name=name):
                self.assertEqual(
                    hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest(), digest
                )

        readme = (PACK / "README.md").read_text(encoding="utf-8")
        for exact in (
            CADICAL_SOURCE_COMMIT,
            CADICAL_SOURCE_TREE,
            "CaDiCaL 3.0.1",
            "CADICAL --strict --lrat --no-binary --factor=false --seed=0",
            "dense-full-lrat-text-v1",
            "none-local-producer-conformance-only",
        ):
            with self.subTest(readme_constant=exact):
                self.assertIn(exact, readme if exact != "none-local-producer-conformance-only" else json.dumps(lock))

    def test_module_is_isolated_from_core_execution_and_authority(self) -> None:
        source_path = ROOT / "src" / "proofgraph_sat" / "cadical.py"
        source = source_path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imports = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imports.update(
            (node.module or "")
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        )
        self.assertNotIn("subprocess", imports)
        self.assertNotIn("proofgraph", imports)
        for forbidden in (
            "ArtifactRegistry",
            "Policy",
            "close_claim",
            "CNFUnsatCertificate",
            "NEGATIVE_EVIDENCE_AUTHORIZED = True",
        ):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
