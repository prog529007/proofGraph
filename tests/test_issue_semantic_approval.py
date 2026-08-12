from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.manifest import SemanticLockApproval, load_problem_package


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "issue_semantic_approval.py"
SOURCE_PACKAGE = ROOT / "problems" / "synthetic_true"
ACKNOWLEDGEMENT = "--acknowledge-semantic-equivalence-only"


class SemanticApprovalIssuanceToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "repository"
        package_parent = self.root / "problems"
        package_parent.mkdir(parents=True)
        shutil.copytree(SOURCE_PACKAGE, package_parent / "synthetic_true")

    def run_tool(
        self,
        *arguments: str,
        root: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            str(TOOL),
            "problems/synthetic_true",
            "--approved-by",
            "explicit-reviewer",
            "--approved-at",
            "2026-08-12T00:00:00Z",
            ACKNOWLEDGEMENT,
            "--root",
            str(self.root if root is None else root),
            *arguments,
        ]
        return subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def parsed_success(
        self, result: subprocess.CompletedProcess[str]
    ) -> tuple[dict[str, object], Path, str]:
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 3, result.stdout)
        record = json.loads(lines[0])
        self.assertIsInstance(record, dict)
        self.assertEqual(lines[0].encode("utf-8"), canonical_json_bytes(record))
        self.assertTrue(lines[1].startswith("approval_path="))
        self.assertTrue(lines[2].startswith("status="))
        return (
            record,
            Path(lines[1].removeprefix("approval_path=")),
            lines[2].removeprefix("status="),
        )

    def test_default_is_read_only_and_prints_bound_canonical_record(self) -> None:
        result = self.run_tool()
        record, target, status = self.parsed_success(result)

        self.assertEqual(status, "dry-run")
        self.assertFalse(target.exists())
        self.assertFalse((self.root / "approvals").exists())
        self.assertEqual(record["approved_by"], "explicit-reviewer")
        self.assertEqual(record["approved_at"], "2026-08-12T00:00:00Z")
        self.assertEqual(record["decision"], "approve_for_search")
        self.assertEqual(record["type"], "proofgraph.semantic_lock.approval.v1")

        approval = SemanticLockApproval.from_dict(record)
        self.assertEqual(
            target,
            self.root
            / "approvals"
            / "v1"
            / "sha256"
            / f"{approval.digest.removeprefix('sha256:')}.json",
        )
        loaded = load_problem_package(
            self.root / "problems" / "synthetic_true",
            approval=record,
        )
        self.assertTrue(loaded.eligible_for_search)
        self.assertEqual(loaded.reverify(), loaded)

    def test_write_is_exclusive_and_identical_retry_is_validated_noop(self) -> None:
        first = self.run_tool("--write")
        first_record, target, status = self.parsed_success(first)
        self.assertEqual(status, "written")
        expected = canonical_json_bytes(first_record)
        self.assertEqual(target.read_bytes(), expected)
        before = target.stat()

        second = self.run_tool("--write")
        second_record, second_target, second_status = self.parsed_success(second)
        self.assertEqual(second_record, first_record)
        self.assertEqual(second_target, target)
        self.assertEqual(second_status, "already-exists")
        after = target.stat()
        self.assertEqual(after.st_ino, before.st_ino)
        self.assertEqual(after.st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(target.read_bytes(), expected)

    def test_noncanonical_or_conflicting_target_is_never_overwritten(self) -> None:
        dry_run = self.run_tool()
        record, target, _ = self.parsed_success(dry_run)
        target.parent.mkdir(parents=True)
        conflicting = canonical_json_bytes(record) + b"\n"
        target.write_bytes(conflicting)

        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("not canonical JSON", result.stderr)
        self.assertEqual(target.read_bytes(), conflicting)

    def test_non_file_target_is_rejected_without_mutation(self) -> None:
        dry_run = self.run_tool()
        _, target, _ = self.parsed_success(dry_run)
        target.mkdir(parents=True)
        marker = target / "do-not-touch"
        marker.write_text("preserve", encoding="utf-8")

        result = self.run_tool("--write")
        self.assertEqual(result.returncode, 2)
        self.assertIn("regular non-symlink file", result.stderr)
        self.assertEqual(marker.read_text(encoding="utf-8"), "preserve")

    def test_explicit_identity_timestamp_and_acknowledgement_are_required(self) -> None:
        base = [
            sys.executable,
            str(TOOL),
            "problems/synthetic_true",
            "--root",
            str(self.root),
        ]
        cases = (
            (*base, "--approved-at", "2026-08-12T00:00:00Z", ACKNOWLEDGEMENT),
            (*base, "--approved-by", "reviewer", ACKNOWLEDGEMENT),
            (
                *base,
                "--approved-by",
                "reviewer",
                "--approved-at",
                "2026-08-12T00:00:00Z",
            ),
        )
        for command in cases:
            with self.subTest(command=command):
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    check=False,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                self.assertEqual(result.returncode, 2)
                self.assertFalse((self.root / "approvals").exists())

    def test_timestamp_must_be_explicit_rfc3339_utc(self) -> None:
        command = [
            sys.executable,
            str(TOOL),
            "problems/synthetic_true",
            "--approved-by",
            "reviewer",
            "--approved-at",
            "2026-08-12T00:00:00+00:00",
            ACKNOWLEDGEMENT,
            "--root",
            str(self.root),
            "--write",
        ]
        result = subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("RFC 3339 UTC timestamp", result.stderr)
        self.assertFalse((self.root / "approvals").exists())

    def test_package_and_output_paths_must_stay_beneath_repository(self) -> None:
        cases = (
            ("../synthetic_true", ()),
            (str(self.root / "problems" / "synthetic_true"), ()),
            ("C:/synthetic_true", ()),
            ("problems/synthetic_true", ("--out-root", "../outside")),
            ("problems/synthetic_true", ("--out-root", "nested//approvals")),
        )
        for package, extra in cases:
            with self.subTest(package=package, extra=extra):
                command = [
                    sys.executable,
                    str(TOOL),
                    package,
                    "--approved-by",
                    "reviewer",
                    "--approved-at",
                    "2026-08-12T00:00:00Z",
                    ACKNOWLEDGEMENT,
                    "--root",
                    str(self.root),
                    *extra,
                    "--write",
                ]
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    check=False,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                self.assertEqual(result.returncode, 2)
        self.assertFalse((Path(self.temporary.name) / "outside").exists())

    def test_package_path_with_symlink_ancestor_is_rejected(self) -> None:
        linked_parent = self.root / "linked-problems"
        linked_parent.symlink_to(self.root / "problems", target_is_directory=True)
        command = [
            sys.executable,
            str(TOOL),
            "linked-problems/synthetic_true",
            "--approved-by",
            "reviewer",
            "--approved-at",
            "2026-08-12T00:00:00Z",
            ACKNOWLEDGEMENT,
            "--root",
            str(self.root),
            "--write",
        ]
        result = subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("symbolic link", result.stderr)
        self.assertFalse((self.root / "approvals").exists())

    def test_output_symlink_is_rejected_even_when_it_resolves_beneath_root(self) -> None:
        real_output = self.root / "real-approvals"
        real_output.mkdir()
        linked_output = self.root / "linked-approvals"
        linked_output.symlink_to(real_output, target_is_directory=True)

        result = self.run_tool("--out-root", "linked-approvals", "--write")
        self.assertEqual(result.returncode, 2)
        self.assertIn("symbolic link", result.stderr)
        self.assertEqual(tuple(real_output.iterdir()), ())


if __name__ == "__main__":
    unittest.main()
