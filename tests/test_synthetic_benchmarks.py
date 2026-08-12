from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TRUE = ROOT / "problems" / "synthetic_true"
FALSE = ROOT / "problems" / "synthetic_false"


def run_python(script: Path, *arguments: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [os.environ.get("PYTHON", "python3"), str(script), *(str(p) for p in arguments)],
        cwd=ROOT,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class SyntheticBenchmarkTests(unittest.TestCase):
    def test_known_true_candidate_is_independently_accepted(self) -> None:
        generated = run_python(TRUE / "discover.py")
        self.assertEqual(generated.returncode, 0, generated.stderr)
        candidate = json.loads(generated.stdout)
        self.assertEqual(candidate, {"schema_version": 1, "value": 8})

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.json"
            path.write_text(generated.stdout, encoding="utf-8")
            checked = run_python(TRUE / "verify_certificate.py", path)

        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertTrue(json.loads(checked.stdout)["accepted"])

    def test_known_true_checker_rejects_mutations(self) -> None:
        mutations: list[object] = [
            {"schema_version": 1, "value": 7},
            {"schema_version": 1, "value": 9},
            {"schema_version": 1, "value": True},
            {"schema_version": 1, "value": 8, "trusted": True},
        ]
        with tempfile.TemporaryDirectory() as directory:
            for index, mutation in enumerate(mutations):
                path = Path(directory) / f"mutation-{index}.json"
                path.write_text(json.dumps(mutation), encoding="utf-8")
                checked = run_python(TRUE / "verify_certificate.py", path)
                self.assertNotEqual(checked.returncode, 0, mutation)
                self.assertFalse(json.loads(checked.stdout)["accepted"])

    def test_known_false_witness_is_independently_accepted(self) -> None:
        generated = run_python(FALSE / "search.py")
        self.assertEqual(generated.returncode, 0, generated.stderr)
        witness = json.loads(generated.stdout)
        self.assertEqual(witness, {"schema_version": 1, "value": 8})

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "witness.json"
            path.write_text(generated.stdout, encoding="utf-8")
            checked = run_python(FALSE / "check_witness.py", path)

        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertTrue(json.loads(checked.stdout)["accepted"])

    def test_known_false_checker_rejects_mutations(self) -> None:
        mutations: list[object] = [
            {"schema_version": 1, "value": 7},
            {"schema_version": 1, "value": 9},
            {"schema_version": 1, "value": False},
            {"schema_version": 2, "value": 8},
        ]
        with tempfile.TemporaryDirectory() as directory:
            for index, mutation in enumerate(mutations):
                path = Path(directory) / f"mutation-{index}.json"
                path.write_text(json.dumps(mutation), encoding="utf-8")
                checked = run_python(FALSE / "check_witness.py", path)
                self.assertNotEqual(checked.returncode, 0, mutation)
                self.assertFalse(json.loads(checked.stdout)["accepted"])

    def test_executable_targets_have_expected_truth_values(self) -> None:
        true_model = run_python(TRUE / "executable_model.py")
        false_model = run_python(FALSE / "executable_model.py")
        self.assertEqual(true_model.returncode, 0)
        self.assertEqual(false_model.returncode, 1)

    def test_formal_sources_have_no_forbidden_escape_hatches(self) -> None:
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        for problem in (TRUE, FALSE):
            for source in sorted((problem / "lean").rglob("*.lean")):
                self.assertIsNone(forbidden.search(source.read_text(encoding="utf-8")), source)

    def test_clean_offline_lean_build_and_axiom_audit(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            clean_root = Path(directory) / "proofgraph-synthetic"
            (clean_root / "problems").mkdir(parents=True)
            shutil.copy2(ROOT / "lakefile.toml", clean_root / "lakefile.toml")
            shutil.copy2(ROOT / "lean-toolchain", clean_root / "lean-toolchain")
            shutil.copytree(TRUE, clean_root / "problems" / "synthetic_true")
            shutil.copytree(FALSE, clean_root / "problems" / "synthetic_false")
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean_root,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
        self.assertEqual(built.returncode, 0, built.stdout)
        self.assertIn("does not depend on any axioms", built.stdout)
        self.assertNotIn("depends on axioms:", built.stdout)


if __name__ == "__main__":
    unittest.main()

