from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.manifest import load_problem_package
from tools.lock_ramsey_r33_package import build_outputs


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "ramsey_r33_calibration"
JSON_SOURCES = (
    "assignment.schema.json",
    "counterexample.schema.json",
    "problem.source.json",
    "refutation.schema.json",
    "sanity/examples.json",
)
SEMANTIC_MARKDOWN = (
    "README.md",
    "statement.md",
    "claims/assembly.md",
    "claims/k5_lower.md",
    "claims/k6_upper.md",
    "exact_negation.md",
    "literature.md",
)
GENERATED_PREAPPROVAL = {
    "acceptance_policy.yaml",
    "problem.yaml",
    "reproduction_commands.lock.json",
    "toolchain.lock.json",
    "validator_implementations.lock.json",
    "validator_registry.yaml",
}


def _run(script: str, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = ""
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, str(PACKAGE / script), *arguments],
        cwd=PACKAGE,
        env=environment,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
    )


class R33PackageSourceTests(unittest.TestCase):
    def test_package_is_explicitly_preapproval_and_ineligible(self) -> None:
        readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
        self.assertIn("PREAPPROVAL LOCKED PACKAGE", readme)
        self.assertIn("not an activated campaign", readme)
        expected = build_outputs(ROOT)
        self.assertEqual(
            {path.name for path in expected}, GENERATED_PREAPPROVAL
        )
        for relative, payload in expected.items():
            self.assertEqual((ROOT / relative).read_bytes(), payload)
        loaded = load_problem_package(PACKAGE)
        self.assertIsNone(loaded.approval)
        self.assertFalse(loaded.eligible_for_search)
        self.assertFalse(any(PACKAGE.rglob("*approval*.json")))
        self.assertFalse(any(PACKAGE.rglob("*activation*.json")))
        self.assertFalse(any(PACKAGE.rglob("*claim*.json")))
        self.assertFalse(any(PACKAGE.rglob("*edge*.json")))
        self.assertFalse(any(PACKAGE.rglob("*closure*.json")))

    def test_problem_source_exact_scope_and_formal_root(self) -> None:
        payload = (PACKAGE / "problem.source.json").read_bytes()
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        source = json.loads(payload)
        self.assertEqual(source["version"], "1.0.0")
        self.assertEqual(source["symmetries"], ["vertex relabeling"])
        self.assertEqual(
            source["formal_theorem"],
            "ProofGraphRamseyR33Calibration.target",
        )
        self.assertEqual(
            source["parameters"]["target_region"],
            {
                "obligations": ["k5_lower_boundary", "k6_upper_boundary"],
                "schema_version": 1,
                "scope_type": "r33-boundary-obligation-set-v1",
            },
        )

    def test_semantic_json_is_sorted_canonical_source(self) -> None:
        for relative in JSON_SOURCES:
            with self.subTest(relative=relative):
                payload = (PACKAGE / relative).read_bytes()
                parsed = json.loads(payload)
                self.assertEqual(payload, canonical_json_bytes(parsed))
                self.assertEqual(payload.count(b"\n"), 0)

    def test_exact_schemas_have_closed_shapes(self) -> None:
        assignment = json.loads((PACKAGE / "assignment.schema.json").read_bytes())
        self.assertFalse(assignment["additionalProperties"])
        self.assertEqual(assignment["properties"]["assignment_code"]["maximum"], 1023)
        self.assertEqual(
            assignment["properties"]["formula_dimacs_digest"]["const"],
            "sha256:9777c3f26ee788b44c93167eeb0d675e8aeebf02d13080f29a31d885a08e4fe8",
        )
        refutation = json.loads((PACKAGE / "refutation.schema.json").read_bytes())
        self.assertFalse(refutation["additionalProperties"])
        self.assertEqual(refutation["properties"]["nodes"]["maxItems"], 65535)
        counterexample = json.loads((PACKAGE / "counterexample.schema.json").read_bytes())
        self.assertEqual(len(counterexample["oneOf"]), 2)
        self.assertTrue(all(not branch["additionalProperties"] for branch in counterexample["oneOf"]))
        self.assertNotIn("additionalProperties", counterexample)

    def test_statement_negation_and_claim_split_are_not_conflated(self) -> None:
        statement = (PACKAGE / "statement.md").read_text(encoding="utf-8")
        negation = (PACKAGE / "exact_negation.md").read_text(encoding="utf-8")
        lower = (PACKAGE / "claims" / "k5_lower.md").read_text(encoding="utf-8")
        upper = (PACKAGE / "claims" / "k6_upper.md").read_text(encoding="utf-8")
        assembly = (PACKAGE / "claims" / "assembly.md").read_text(encoding="utf-8")
        self.assertIn("least", statement.lower())
        self.assertIn("m < 6", statement)
        self.assertIn("K6", negation)
        self.assertIn("m < 6", negation)
        self.assertIn("220", lower)
        self.assertIn("node limit is not negative evidence", upper.lower())
        self.assertIn("does not parse, bind, or claim to replay", upper)
        self.assertIn("operationalBoundary_to_leastOrder", assembly)
        self.assertIn("restricting", assembly)

    def test_lean_source_is_standalone_exact_and_audited(self) -> None:
        self.assertEqual(
            (PACKAGE / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )
        lakefile = (PACKAGE / "lakefile.toml").read_text(encoding="utf-8")
        self.assertNotIn("[[require]]", lakefile)
        self.assertIn('name = "Verification"', lakefile)
        verification = (PACKAGE / "reproduction" / "Verification.lean").read_text(
            encoding="utf-8"
        )
        imports = [
            line for line in verification.splitlines() if line.startswith("import ")
        ]
        self.assertEqual(imports, ["import Std"])
        self.assertIn("theorem assignment220_bits", verification)
        self.assertIn("coloringFromAssignmentCode5 220", verification)
        self.assertIn(
            "theorem everyK6ColoringHasMonochromaticTriangle_structural",
            verification,
        )
        self.assertIn("theorem target : IsLeastRamsey33Order 6", verification)
        self.assertIn("def ExactNegation : Prop := ¬ IsLeastRamsey33Order 6", verification)
        self.assertIn("theorem not_exactNegation : ¬ ExactNegation", verification)
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        for source in (PACKAGE / "lean").rglob("*.lean"):
            self.assertIsNone(forbidden.search(source.read_text(encoding="utf-8")), source)
        self.assertIsNone(forbidden.search(verification))
        self.assertNotRegex(
            verification,
            r"(?m)^\s*(?:#(?:check|print|eval|reduce|synth)\b|run_cmd\b|set_option\s+trace\.)",
        )

    def test_clean_lean_build_and_flattened_reproduction_audit(self) -> None:
        if shutil.which("lake") is None or shutil.which("lean") is None:
            self.skipTest("Lean toolchain is unavailable")
        with tempfile.TemporaryDirectory(prefix="r33-lean-") as directory:
            clean = Path(directory) / "package"
            shutil.copytree(
                PACKAGE,
                clean,
                ignore=shutil.ignore_patterns(".lake", "lake-manifest.json", "*.olean", "__pycache__"),
            )
            environment = dict(os.environ)
            unavailable = "http://127.0.0.1:9"
            environment.update(
                {
                    "ALL_PROXY": unavailable,
                    "HTTP_PROXY": unavailable,
                    "HTTPS_PROXY": unavailable,
                    "NO_PROXY": "",
                }
            )
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean,
                env=environment,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
            self.assertEqual(built.returncode, 0, built.stdout)
            output = built.stdout.decode("utf-8")
            self.assertIn(
                "ProofGraphRamseyR33Calibration.target : "
                "ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6",
                output,
            )
            for theorem in (
                "assignment220_bits",
                "assignment220_noMonochromaticTriangle",
                "everyK6ColoringHasMonochromaticTriangle_structural",
                "operationalBoundary_to_leastOrder",
                "target",
                "not_exactNegation",
            ):
                self.assertIn(
                    f"'ProofGraphRamseyR33Calibration.{theorem}' does not depend on any axioms",
                    output,
                )
            reproduction = clean / "reproduction"
            compiled = subprocess.run(
                ["lean", "-j", "1", "-o", "Verification.olean", "Verification.lean"],
                cwd=reproduction,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertEqual(compiled.stdout, b"")
            self.assertEqual(compiled.stderr, b"")
            audit_environment = dict(environment)
            audit_environment["LEAN_PATH"] = "."
            audited = subprocess.run(
                ["lean", "-j", "1", "Audit.lean"],
                cwd=reproduction,
                env=audit_environment,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
            )
        self.assertEqual(audited.returncode, 0, audited.stderr)
        self.assertEqual(
            audited.stdout,
            (
                "ProofGraphRamseyR33Calibration.assignment220_noMonochromaticTriangle :\n"
                "  ProofGraphRamseyR33Calibration.NoMonochromaticTriangle\n"
                "    (ProofGraphRamseyR33Calibration.coloringFromAssignmentCode5 220)\n"
                "'ProofGraphRamseyR33Calibration.assignment220_noMonochromaticTriangle' "
                "does not depend on any axioms\n"
                "ProofGraphRamseyR33Calibration.everyK6ColoringHasMonochromaticTriangle_structural\n"
                "  (coloring : ProofGraphRamseyR33Calibration.EdgeColoring 6) :\n"
                "  ProofGraphRamseyR33Calibration.MonochromaticTriangle coloring\n"
                "'ProofGraphRamseyR33Calibration.everyK6ColoringHasMonochromaticTriangle_structural' "
                "does not depend on any axioms\n"
                "ProofGraphRamseyR33Calibration.operationalBoundary_to_leastOrder\n"
                "  (boundary : ProofGraphRamseyR33Calibration.Ramsey33OperationalBoundary) :\n"
                "  ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6\n"
                "'ProofGraphRamseyR33Calibration.operationalBoundary_to_leastOrder' "
                "does not depend on any axioms\n"
                "ProofGraphRamseyR33Calibration.target : "
                "ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6\n"
                "'ProofGraphRamseyR33Calibration.target' does not depend on any axioms\n"
                "ProofGraphRamseyR33Calibration.not_exactNegation : "
                "¬ProofGraphRamseyR33Calibration.ExactNegation\n"
                "'ProofGraphRamseyR33Calibration.not_exactNegation' does not depend on any axioms\n"
            ).encode("utf-8"),
        )
        self.assertEqual(audited.stderr, b"")


class R33PackageExecutableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="r33-package-")
        directory = Path(cls.temporary.name)
        cls.lower = directory / "lower.json"
        cls.upper = directory / "upper.json"
        lower = _run("discover_lower.py")
        upper = _run("discover_upper.py")
        assert lower.returncode == 0, lower.stderr
        assert upper.returncode == 0, upper.stderr
        cls.lower.write_bytes(lower.stdout)
        cls.upper.write_bytes(upper.stdout)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_producers_emit_exact_current_certificate_bytes(self) -> None:
        lower = self.lower.read_bytes()
        upper = self.upper.read_bytes()
        self.assertEqual(len(lower), 328)
        self.assertEqual(
            hashlib.sha256(lower).hexdigest(),
            "df2d507c3adb6d4accbd425c2de223caccb472d0e5ee0ecfcb71f33f0b3a433d",
        )
        self.assertEqual(json.loads(lower)["assignment_code"], 220)
        self.assertEqual(len(upper), 99_439)
        self.assertEqual(
            hashlib.sha256(upper).hexdigest(),
            "0411f29007662887c23f26414ef73d3c8ed843b45b4f787450dd93844608aa45",
        )
        self.assertEqual(len(json.loads(upper)["nodes"]), 1_975)
        self.assertNotEqual(lower[-1:], b"\n")
        self.assertNotEqual(upper[-1:], b"\n")

    def test_each_discovery_producer_is_a_standalone_single_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="r33-standalone-producers-") as directory:
            staged = Path(directory)
            for producer, expected in (
                ("discover_lower.py", self.lower.read_bytes()),
                ("discover_upper.py", self.upper.read_bytes()),
            ):
                with self.subTest(producer=producer):
                    destination = staged / producer
                    shutil.copy2(PACKAGE / producer, destination)
                    environment = dict(os.environ)
                    environment["PYTHONPATH"] = ""
                    environment["PYTHONDONTWRITEBYTECODE"] = "1"
                    completed = subprocess.run(
                        [sys.executable, destination.name],
                        cwd=staged,
                        env=environment,
                        check=False,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=30,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stdout, expected)
                    destination.unlink()

    def test_all_three_checkers_accept_both_exact_artifacts(self) -> None:
        for checker in ("verify_direct.py", "verify_cnf.py", "verify_independent.py"):
            for candidate in (self.lower, self.upper):
                with self.subTest(checker=checker, candidate=candidate.name):
                    completed = _run(checker, str(candidate))
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(completed.stderr, b"")
                    self.assertEqual(completed.stdout.count(b"\n"), 1)
                    result = json.loads(completed.stdout)
                    self.assertTrue(result["accepted"])

    def test_checkers_reject_semantic_and_structural_mutations(self) -> None:
        lower = json.loads(self.lower.read_bytes())
        lower["assignment_code"] = 0
        upper = json.loads(self.upper.read_bytes())
        upper["nodes"][0]["variable"] = 2
        with tempfile.TemporaryDirectory() as directory:
            bad_lower = Path(directory) / "lower.json"
            bad_upper = Path(directory) / "upper.json"
            bad_lower.write_bytes(canonical_json_bytes(lower))
            bad_upper.write_bytes(canonical_json_bytes(upper))
            for checker in ("verify_direct.py", "verify_cnf.py", "verify_independent.py"):
                for candidate in (bad_lower, bad_upper):
                    with self.subTest(checker=checker, candidate=candidate.name):
                        completed = _run(checker, str(candidate))
                        self.assertEqual(completed.returncode, 1, completed.stderr)
                        self.assertFalse(json.loads(completed.stdout)["accepted"])

    def test_noncanonical_and_deep_payloads_fail_at_cli_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            newline = Path(directory) / "newline.json"
            deep = Path(directory) / "deep.json"
            newline.write_bytes(self.lower.read_bytes() + b"\n")
            deep.write_bytes(b'{"x":' + b"[" * 1_000 + b"0" + b"]" * 1_000 + b"}")
            for checker in ("verify_direct.py", "verify_cnf.py", "verify_independent.py"):
                for candidate in (newline, deep):
                    with self.subTest(checker=checker, candidate=candidate.name):
                        completed = _run(checker, str(candidate))
                        self.assertEqual(completed.returncode, 2, completed.stderr)
                        self.assertFalse(json.loads(completed.stdout)["accepted"])

    def test_independent_checker_has_no_shared_or_repository_import(self) -> None:
        path = PACKAGE / "verify_independent.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertNotIn("_self_contained", imported)
        self.assertFalse(any(name.startswith("proofgraph") for name in imported))

    def test_direct_path_does_not_call_cnf_tree_replay(self) -> None:
        path = PACKAGE / "verify_direct.py"
        source = path.read_text(encoding="utf-8")
        self.assertIn("verify_refutation_direct", source)
        self.assertNotIn("verify_refutation_cnf", source)

    def test_sanity_suite_and_executable_target_pass(self) -> None:
        target = _run("executable_model.py")
        self.assertEqual(target.returncode, 0, target.stderr)
        sanity = _run(
            "executable_model.py",
            "--sanity",
            str(PACKAGE / "sanity" / "examples.json"),
        )
        self.assertEqual(sanity.returncode, 0, sanity.stderr)
        report = json.loads(sanity.stdout)
        self.assertTrue(report["all_passed"])
        self.assertEqual(len(report["cases"]), 7)

    def test_scripts_are_package_local_and_do_not_leave_bytecode(self) -> None:
        forbidden = re.compile(r"(?:from|import)\s+proofgraph")
        for relative in (
            "_self_contained.py",
            "discover_lower.py",
            "discover_upper.py",
            "executable_model.py",
            "verify_cnf.py",
            "verify_direct.py",
            "verify_independent.py",
        ):
            self.assertIsNone(
                forbidden.search((PACKAGE / relative).read_text(encoding="utf-8")),
                relative,
            )

    @unittest.skipUnless(
        os.environ.get("PROOFGRAPH_CHECK_HISTORICAL_C5_GENERATOR") == "1",
        "current-generator equality is an explicit historical-baseline check",
    )
    def test_existing_c5_lock_remains_current(self) -> None:
        completed = subprocess.run(
            [sys.executable, "tools/lock_graph_c5_package.py", "--check"],
            cwd=ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)


if __name__ == "__main__":
    unittest.main()
