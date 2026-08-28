from __future__ import annotations

from contextlib import redirect_stderr
from dataclasses import replace
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes
import proofgraph.verification_deployment_review_v2 as deployment_review_v2
from proofgraph.verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    read_reviewed_verifier_deployment_v3,
)
import proofgraph.verification_native_linux_deployment_review_cli_v2 as review_cli_v2
import proofgraph.verification_native_linux_deployment_review_v2 as review_v2
from proofgraph.verification_native_linux_deployment_review_v2 import (
    NativeLinuxDeploymentReviewV2Error,
    acquire_native_linux_qualification_publication_v2,
    review_native_linux_qualification_publication_v2,
)
from tests import test_verification_native_linux_operator_v2 as operator_tests


class NativeLinuxDeploymentReviewHandoffV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        base = operator_tests.NativeLinuxQualificationOperatorV2Tests
        base.setUpClass()
        cls.addClassCleanup(base.doClassCleanups)
        for name in (
            "qualification_fixture",
            "candidate",
            "qualification_archive",
            "closure",
            "corpus_archive",
            "execution_root",
            "external_root",
            "closure_path",
            "corpus_path",
            "substituted_candidate",
        ):
            setattr(cls, name, getattr(base, name))

    def setUp(self) -> None:
        operator_tests.NativeLinuxQualificationOperatorV2Tests.setUp(self)

    def _request(self, *, publication: Path | None = None):
        return operator_tests.NativeLinuxQualificationOperatorV2Tests._request(
            self,
            publication=publication,
        )

    def _run_success(self, *, request=None):
        return operator_tests.NativeLinuxQualificationOperatorV2Tests._run_success(
            self,
            request=request,
        )

    def _copy_publication(self, name: str) -> Path:
        copied = self.root / name
        shutil.copytree(self.publication, copied, copy_function=shutil.copy2)
        copied.chmod(0o700)
        return copied

    def _review_arguments(self, *, output: Path | None = None) -> tuple[str, ...]:
        selected = self.root / "reviewed-deployment.json" if output is None else output
        return (
            "review-output",
            self.publication.as_posix(),
            "--reviewer-conclusion",
            DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE.value,
            "--reviewed-by",
            "independent-native-reviewer",
            "--reviewed-at",
            "2026-08-28T00:00:00Z",
            "--reviewer-statement",
            "Reviewed the exact completed native qualification publication.",
            "--review-output",
            selected.as_posix(),
        )

    def _cli(self, *arguments: str) -> subprocess.CompletedProcess[bytes]:
        environment = dict(os.environ)
        source_root = Path(__file__).resolve().parents[1] / "src"
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            source_root.as_posix()
            if not existing
            else os.pathsep.join((source_root.as_posix(), existing))
        )
        return subprocess.run(
            (
                sys.executable,
                "-B",
                "-m",
                "proofgraph.verification_native_linux_deployment_review_cli_v2",
                *arguments,
            ),
            cwd=Path(__file__).resolve().parents[1],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_acquisition_and_review_replay_the_exact_publication(self) -> None:
        manifest = self._run_success()
        with mock.patch.object(
            review_v2,
            "verify_native_linux_qualification_output_v2",
            wraps=review_v2.verify_native_linux_qualification_output_v2,
        ) as replay:
            acquired = acquire_native_linux_qualification_publication_v2(
                self.publication
            )
        self.assertEqual(replay.call_count, 2)
        self.assertEqual(acquired.output_manifest, manifest)
        self.assertEqual(acquired.request, self._request())
        self.assertEqual(acquired.runtime_closure_review, self.closure)
        self.assertEqual(acquired.candidate, self.candidate)
        self.assertEqual(
            acquired.operational_corpus_input_archive.archive_bytes,
            self.corpus_archive.archive_bytes,
        )
        self.assertEqual(
            acquired.operational_corpus_input_archive.archive_digest,
            self.corpus_archive.archive_digest,
        )
        self.assertEqual(
            acquired.qualification_archive.archive_bytes,
            self.qualification_archive.archive_bytes,
        )
        self.assertEqual(
            acquired.qualification_archive.archive_digest,
            self.qualification_archive.archive_digest,
        )
        self.assertEqual(acquired.authority_effect, "none")
        self.assertFalse(acquired.qualification_created)
        self.assertFalse(acquired.deployment_review_created)
        self.assertFalse(acquired.approval_created)
        self.assertFalse(acquired.activation_created)
        self.assertFalse(acquired.trust_allowlist_modified)
        self.assertFalse(acquired.claim_status_modified)
        self.assertFalse(acquired.research_journal_modified)
        with self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "authority-inert",
        ):
            replace(acquired, approval_created=True)

        with mock.patch.object(
            review_v2,
            "verify_native_linux_qualification_output_v2",
            wraps=review_v2.verify_native_linux_qualification_output_v2,
        ) as replay:
            review = review_native_linux_qualification_publication_v2(
                self.publication,
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-native-reviewer",
                reviewed_at="2026-08-28T00:00:00Z",
                reviewer_statement=(
                    "Reviewed the exact completed native qualification publication."
                ),
            )
        self.assertEqual(replay.call_count, 3)
        self.assertEqual(review.candidate, self.candidate)
        self.assertEqual(
            review.qualification_archive_digest,
            manifest.qualification_archive_digest,
        )
        self.assertEqual(
            review.runtime_closure_digest,
            manifest.runtime_closure_review_digest,
        )
        self.assertEqual(
            canonical_json_bytes(review.native_qualification_output_manifest),
            canonical_json_bytes(manifest.to_dict()),
        )
        self.assertEqual(review.reviewed_by, "independent-native-reviewer")
        self.assertEqual(review.reviewed_at, "2026-08-28T00:00:00Z")
        self.assertEqual(review.authority_effect, "none")
        self.assertFalse(review.qualification_created)
        self.assertFalse(review.approval_created)
        self.assertFalse(review.activation_created)
        self.assertFalse(review.trust_allowlist_modified)

    def test_acquisition_rejects_reader_substitution_and_post_read_mutation(
        self,
    ) -> None:
        self._run_success()
        with mock.patch.object(
            review_v2,
            "read_verifier_candidate_v2",
            return_value=self.substituted_candidate,
        ), self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "retained candidate differs",
        ):
            acquire_native_linux_qualification_publication_v2(self.publication)

        copied = self._copy_publication("mutated-during-acquisition")
        real_reader = review_v2.read_verifier_candidate_v2

        def mutate_after_read(path: Path):
            candidate = real_reader(path)
            path.chmod(0o600)
            path.write_bytes(path.read_bytes() + b"\n")
            path.chmod(0o400)
            return candidate

        with mock.patch.object(
            review_v2,
            "read_verifier_candidate_v2",
            side_effect=mutate_after_read,
        ), self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "acquisition failed closed",
        ):
            acquire_native_linux_qualification_publication_v2(copied)

    def test_review_revalidates_after_record_construction(self) -> None:
        self._run_success()
        real_review = review_v2.review_verifier_deployment_v3

        def mutate_after_review(**arguments):
            review = real_review(**arguments)
            (self.publication / "manifest.json").chmod(0o600)
            return review

        with mock.patch.object(
            review_v2,
            "review_verifier_deployment_v3",
            side_effect=mutate_after_review,
        ), self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "could not enter deployment review",
        ):
            review_native_linux_qualification_publication_v2(
                self.publication,
                reviewer_conclusion=(
                    DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
                ),
                reviewed_by="independent-native-reviewer",
                reviewed_at="2026-08-28T00:00:00Z",
                reviewer_statement="Reviewed exact retained evidence.",
            )

    def test_relocated_publication_remains_reviewable(self) -> None:
        self._run_success()
        relocated = self._copy_publication("relocated-publication")
        review = review_native_linux_qualification_publication_v2(
            relocated,
            reviewer_conclusion=DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE,
            reviewed_by="independent-native-reviewer",
            reviewed_at="2026-08-28T00:00:00Z",
            reviewer_statement="Reviewed relocated content-addressed evidence.",
        )
        manifest = review.native_qualification_output_manifest
        assert manifest is not None
        self.assertNotEqual(
            manifest["qualification_root"],
            relocated.as_posix(),
        )
        self.assertEqual(review.candidate_digest, self.candidate.candidate_digest)

    def test_cli_exclusively_writes_one_private_review_record(self) -> None:
        manifest = self._run_success()
        output = self.root / "reviewed-deployment.json"
        result = self._cli(*self._review_arguments(output=output))
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        retained = read_reviewed_verifier_deployment_v3(output)
        self.assertEqual(
            result.stdout,
            canonical_json_bytes(retained.to_dict()) + b"\n",
        )
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o400)
        self.assertEqual(
            canonical_json_bytes(retained.native_qualification_output_manifest),
            canonical_json_bytes(manifest.to_dict()),
        )
        self.assertEqual(retained.reviewed_by, "independent-native-reviewer")

        repeated = self._cli(*self._review_arguments(output=output))
        self.assertEqual(repeated.returncode, 1)
        self.assertEqual(repeated.stdout, b"")
        self.assertNotIn(b"Traceback", repeated.stderr)

        abbreviated = self._cli(
            "review-output",
            self.publication.as_posix(),
            "--reviewer",
            "complete-for-baseline",
        )
        self.assertEqual(abbreviated.returncode, 2)
        self.assertNotIn(b"Traceback", abbreviated.stderr)

    def test_cli_rejects_overlap_and_nonprivate_parent_before_review(self) -> None:
        self._run_success()
        nonprivate = self.root / "nonprivate"
        nonprivate.mkdir(mode=0o700)
        nonprivate.chmod(0o755)
        cases = (
            self.publication,
            self.publication / "review.json",
            self.root,
            nonprivate / "review.json",
        )
        expected_names = {
            "candidate.json",
            "manifest.json",
            "operational-corpus-input-v2.json",
            "qualification.tar",
            "request.json",
            "runtime-closure-review.json",
        }
        for output in cases:
            with (
                self.subTest(output=output),
                mock.patch.object(
                    review_cli_v2,
                    "review_native_linux_qualification_publication_v2",
                ) as forbidden,
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(
                    review_cli_v2.main(list(self._review_arguments(output=output))),
                    1,
                )
                forbidden.assert_not_called()
                self.assertEqual(
                    {item.name for item in self.publication.iterdir()},
                    expected_names,
                )

    def test_cli_pinned_parent_blocks_swaps_and_preserves_precommit_residue(
        self,
    ) -> None:
        self._run_success()
        expected_names = {
            "candidate.json",
            "manifest.json",
            "operational-corpus-input-v2.json",
            "qualification.tar",
            "request.json",
            "runtime-closure-review.json",
        }

        parent = self.root / "swapped-review-parent"
        parent.mkdir(mode=0o700)
        displaced = self.root / "displaced-review-parent"
        output = parent / "review.json"
        real_boundary_check = (
            review_cli_v2._require_review_output_boundary_stable_v2
        )

        def swap_after_cli_check(boundary) -> None:
            real_boundary_check(boundary)
            parent.rename(displaced)
            parent.symlink_to(self.publication, target_is_directory=True)

        with mock.patch.object(
            review_cli_v2,
            "_require_review_output_boundary_stable_v2",
            side_effect=swap_after_cli_check,
        ), redirect_stderr(io.StringIO()):
            self.assertEqual(
                review_cli_v2.main(list(self._review_arguments(output=output))),
                1,
            )
        self.assertFalse((self.publication / output.name).exists())
        self.assertFalse((displaced / output.name).exists())
        self.assertEqual(
            {item.name for item in self.publication.iterdir()},
            expected_names,
        )

        residue_parent = self.root / "residue-review-parent"
        residue_parent.mkdir(mode=0o700)
        residue_displaced = self.root / "residue-displaced-parent"
        residue_output = residue_parent / "incomplete-review.json"
        real_open = os.open
        swapped_after_create = False

        def open_then_swap(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal swapped_after_create
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if (
                path == residue_output.name
                and flags & os.O_CREAT
                and not swapped_after_create
            ):
                swapped_after_create = True
                residue_parent.rename(residue_displaced)
                residue_parent.symlink_to(
                    self.publication,
                    target_is_directory=True,
                )
            return descriptor

        with mock.patch.object(
            deployment_review_v2.os,
            "open",
            side_effect=open_then_swap,
        ), redirect_stderr(io.StringIO()):
            self.assertEqual(
                review_cli_v2.main(
                    list(self._review_arguments(output=residue_output))
                ),
                1,
            )
        self.assertTrue(swapped_after_create)
        self.assertFalse((self.publication / residue_output.name).exists())
        residue = residue_displaced / residue_output.name
        self.assertTrue(residue.is_file())
        self.assertEqual(stat.S_IMODE(residue.stat().st_mode), 0o600)
        with self.assertRaises(
            deployment_review_v2.VerificationDeploymentReviewV2Error
        ):
            read_reviewed_verifier_deployment_v3(residue)
        self.assertEqual(
            {item.name for item in self.publication.iterdir()},
            expected_names,
        )

    def test_output_boundary_parent_disappearance_and_close_failure_are_safe(
        self,
    ) -> None:
        self._run_success()
        parent = self.root / "disappearing-review-parent"
        parent.mkdir(mode=0o700)
        output = parent / "review.json"
        boundary = review_cli_v2._prepare_review_output_boundary_v2(
            self.publication,
            output,
        )
        displaced = self.root / "disappeared-review-parent"
        parent.rename(displaced)
        try:
            with self.assertRaisesRegex(ValueError, "parent became unavailable"):
                review_cli_v2._require_review_output_boundary_stable_v2(boundary)
        finally:
            os.close(boundary.output_parent_descriptor)

        close_parent = self.root / "close-failure-review-parent"
        close_parent.mkdir(mode=0o700)
        close_boundary = review_cli_v2._prepare_review_output_boundary_v2(
            self.publication,
            close_parent / "review.json",
        )
        real_close = os.close
        try:
            with mock.patch.object(
                review_cli_v2.os,
                "close",
                side_effect=OSError("interposed read-only parent close failure"),
            ):
                review_cli_v2._close_review_output_boundary_v2(close_boundary)
        finally:
            real_close(close_boundary.output_parent_descriptor)


if __name__ == "__main__":
    unittest.main()
