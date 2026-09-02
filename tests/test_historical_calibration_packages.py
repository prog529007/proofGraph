from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from tools.check_historical_calibration_packages import (  # noqa: E402
    HISTORICAL_EXECUTOR_AUTHORITY,
    check_historical_calibration_package,
    check_historical_calibration_packages,
    historical_calibration_specs,
)


CHECKER = ROOT / "tools" / "check_historical_calibration_packages.py"


class HistoricalCalibrationPackageTests(unittest.TestCase):
    def _copy_subject(self, calibration_id: str) -> tuple[tempfile.TemporaryDirectory[str], Path]:
        temporary = tempfile.TemporaryDirectory(
            prefix=f"historical-{calibration_id}-"
        )
        destination = Path(temporary.name)
        spec = historical_calibration_specs()[calibration_id]
        package_target = destination / spec.package_path
        package_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(ROOT / spec.package_path, package_target)
        for relative in (spec.locker_path, spec.verifier_path):
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        return temporary, destination

    def test_checked_in_historical_trees_lockers_and_verifiers_are_exact(self) -> None:
        checks = check_historical_calibration_packages(ROOT)
        self.assertEqual(
            tuple(check.calibration_id for check in checks),
            tuple(sorted(historical_calibration_specs())),
        )
        self.assertTrue(all(check.valid for check in checks))
        self.assertTrue(all(check.authority_effect == "none" for check in checks))
        by_id = {check.calibration_id: check for check in checks}
        self.assertIsNone(by_id["ramsey-r33"].executor_authority_digest)
        for calibration_id in (
            "generated-gf2-negative",
            "generated-gf2-positive",
            "php54-negative",
            "spider-s2x6",
        ):
            self.assertEqual(
                by_id[calibration_id].executor_authority_digest,
                HISTORICAL_EXECUTOR_AUTHORITY,
            )

    def test_any_historical_package_byte_mutation_is_rejected(self) -> None:
        temporary, repository = self._copy_subject("php54-negative")
        self.addCleanup(temporary.cleanup)
        target = (
            repository
            / historical_calibration_specs()["php54-negative"].package_path
            / "README.md"
        )
        target.write_bytes(target.read_bytes() + b"mutation\n")
        check = check_historical_calibration_package(repository, "php54-negative")
        self.assertFalse(check.valid)
        self.assertIn("historical package tree bytes drift", check.errors)

    def test_extra_file_and_empty_directory_are_inventory_drift(self) -> None:
        for kind in ("file", "directory"):
            with self.subTest(kind=kind):
                temporary, repository = self._copy_subject("generated-gf2-positive")
                try:
                    package = (
                        repository
                        / historical_calibration_specs()[
                            "generated-gf2-positive"
                        ].package_path
                    )
                    if kind == "file":
                        (package / "extra.txt").write_bytes(b"extra\n")
                    else:
                        (package / "extra").mkdir()
                    check = check_historical_calibration_package(
                        repository, "generated-gf2-positive"
                    )
                    self.assertFalse(check.valid)
                    self.assertTrue(
                        any(
                            "inventory" in error or "more entries" in error
                            for error in check.errors
                        )
                    )
                finally:
                    temporary.cleanup()

    def test_file_and_directory_symlinks_are_rejected_without_following(self) -> None:
        for kind in ("file", "directory"):
            with self.subTest(kind=kind):
                temporary, repository = self._copy_subject("spider-s2x6")
                try:
                    package = (
                        repository
                        / historical_calibration_specs()["spider-s2x6"].package_path
                    )
                    if kind == "file":
                        target = package / "README.md"
                        target.unlink()
                        link_target = package / "statement.md"
                    else:
                        target = package / "sanity"
                        shutil.rmtree(target)
                        link_target = package / "reproduction"
                    try:
                        target.symlink_to(
                            link_target,
                            target_is_directory=(kind == "directory"),
                        )
                    except OSError as exc:
                        self.skipTest(f"symlinks unavailable: {exc}")
                    check = check_historical_calibration_package(
                        repository, "spider-s2x6"
                    )
                    self.assertFalse(check.valid)
                    self.assertTrue(
                        any("symbolic link" in error for error in check.errors)
                    )
                finally:
                    temporary.cleanup()

    def test_special_object_in_place_of_expected_file_is_rejected(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFOs are unavailable")
        temporary, repository = self._copy_subject("ramsey-r33")
        self.addCleanup(temporary.cleanup)
        package = repository / historical_calibration_specs()["ramsey-r33"].package_path
        target = package / "README.md"
        target.unlink()
        try:
            os.mkfifo(target)
        except OSError as exc:
            self.skipTest(f"FIFOs unavailable: {exc}")
        check = check_historical_calibration_package(repository, "ramsey-r33")
        self.assertFalse(check.valid)
        self.assertIn(
            "package tree contains special object: README.md",
            check.errors,
        )

    def test_verifier_bytes_and_embedded_executor_authority_are_both_bound(self) -> None:
        temporary, repository = self._copy_subject("generated-gf2-negative")
        self.addCleanup(temporary.cleanup)
        spec = historical_calibration_specs()["generated-gf2-negative"]
        verifier = repository / spec.verifier_path
        payload = verifier.read_bytes()
        replacement = "sha256:" + "0" * 64
        self.assertEqual(payload.count(HISTORICAL_EXECUTOR_AUTHORITY.encode()), 1)
        verifier.write_bytes(
            payload.replace(
                HISTORICAL_EXECUTOR_AUTHORITY.encode(), replacement.encode()
            )
        )
        check = check_historical_calibration_package(
            repository, "generated-gf2-negative"
        )
        self.assertFalse(check.valid)
        self.assertIn("historical replay verifier bytes drift", check.errors)
        self.assertIn(
            "historical replay verifier executor authority drift", check.errors
        )

    def test_locker_bytes_are_checked_without_executing_locker_code(self) -> None:
        temporary, repository = self._copy_subject("php54-negative")
        self.addCleanup(temporary.cleanup)
        spec = historical_calibration_specs()["php54-negative"]
        locker = repository / spec.locker_path
        locker.write_bytes(locker.read_bytes() + b"# mutation\n")
        check = check_historical_calibration_package(repository, "php54-negative")
        self.assertFalse(check.valid)
        self.assertIn("historical locker payload drift", check.errors)

    def test_checker_is_stdlib_only_authority_inert_and_cli_is_deterministic(self) -> None:
        tree = ast.parse(CHECKER.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertFalse(any(name.startswith("proofgraph") for name in imported))
        source = CHECKER.read_text(encoding="utf-8")
        for forbidden in (
            "load_problem_package",
            "write_outputs",
            "publish_campaign_package",
            "SemanticLockApproval",
        ):
            self.assertNotIn(forbidden, source)

        first = subprocess.run(
            [sys.executable, "-B", str(CHECKER), "--root", str(ROOT)],
            check=False,
            capture_output=True,
        )
        second = subprocess.run(
            [sys.executable, "-B", str(CHECKER), "--root", str(ROOT)],
            check=False,
            capture_output=True,
        )
        self.assertEqual(first.returncode, 0)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(first.stderr, b"")
        report = json.loads(first.stdout)
        self.assertTrue(report["valid"])
        self.assertEqual(report["authority_effect"], "none")


if __name__ == "__main__":
    unittest.main()
