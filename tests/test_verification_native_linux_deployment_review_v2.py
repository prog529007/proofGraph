from __future__ import annotations

from contextlib import redirect_stderr
from dataclasses import replace
import inspect
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import unittest
from unittest import mock

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
import proofgraph.verification_deployment_review_v2 as deployment_review_v2
from proofgraph.verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    read_reviewed_verifier_deployment_v4,
)
import proofgraph.verification_native_linux_deployment_review_cli_v2 as review_cli_v2
import proofgraph.verification_native_linux_deployment_review_v2 as review_v2
from proofgraph.verification_native_linux_deployment_review_v2 import (
    MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES,
    NativeLinuxDeploymentReviewInputV2,
    NativeLinuxDeploymentReviewV2Error,
    acquire_native_linux_qualification_publication_v2,
    parse_native_linux_deployment_review_input_v2,
    review_native_linux_qualification_publication_from_input_v2,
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

    def _evidence_arguments(self) -> dict[str, str]:
        return {
            "host_environment_evidence_digest": sha256_digest(
                b"native-review-host-environment-evidence"
            ),
            "operator_installation_execution_evidence_digest": sha256_digest(
                b"native-review-operator-installation-execution-evidence"
            ),
            "evidence_storage_durability_custody_digest": sha256_digest(
                b"native-review-storage-durability-custody-evidence"
            ),
            "lifecycle_cleanup_recovery_evidence_digest": sha256_digest(
                b"native-review-lifecycle-cleanup-recovery-evidence"
            ),
            "operational_monitoring_plan_digest": sha256_digest(
                b"native-review-operational-monitoring-plan"
            ),
        }

    def _review_input(self, manifest, **changes) -> NativeLinuxDeploymentReviewInputV2:
        values = {
            "candidate_digest": self.candidate.candidate_digest,
            "qualification_output_manifest_digest": manifest.output_manifest_digest,
            "runtime_closure_review_digest": (
                self.closure.runtime_closure_review_digest
            ),
            "reviewer_conclusion": (
                DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            "reviewed_by": "independent-native-reviewer",
            "reviewed_at": "2026-08-28T00:00:00Z",
            "reviewer_statement": (
                "Reviewed the exact completed native qualification publication."
            ),
            **self._evidence_arguments(),
        }
        values.update(changes)
        return NativeLinuxDeploymentReviewInputV2(**values).with_digest()

    def _write_review_input(
        self,
        manifest,
        *,
        path: Path | None = None,
        review_input: NativeLinuxDeploymentReviewInputV2 | None = None,
        mode: int = 0o400,
    ) -> Path:
        selected = self.root / "native-review-input.json" if path is None else path
        selected.write_bytes(
            (self._review_input(manifest) if review_input is None else review_input).to_bytes()
        )
        selected.chmod(mode)
        return selected

    def _review_arguments(
        self,
        *,
        manifest=None,
        review_input: Path | None = None,
        output: Path | None = None,
    ) -> tuple[str, ...]:
        selected_input = (
            self.root / "native-review-input.json"
            if review_input is None
            else review_input
        )
        if review_input is None and not selected_input.exists():
            if manifest is None:
                manifest = review_v2.verify_native_linux_qualification_output_v2(
                    self.publication
                )
            self._write_review_input(manifest, path=selected_input)
        selected_output = (
            self.root / "reviewed-deployment.json" if output is None else output
        )
        return (
            "review-output",
            self.publication.as_posix(),
            "--review-input",
            selected_input.as_posix(),
            "--review-output",
            selected_output.as_posix(),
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

    def test_acquisition_and_required_evidence_review_exact_publication(self) -> None:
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
            acquired.qualification_archive.archive_bytes,
            self.qualification_archive.archive_bytes,
        )
        self.assertEqual(acquired.authority_effect, "none")
        self.assertFalse(acquired.deployment_review_created)
        with self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "authority-inert",
        ):
            replace(acquired, approval_created=True)

        signature = inspect.signature(
            review_native_linux_qualification_publication_v2
        )
        for field in self._evidence_arguments():
            self.assertIs(signature.parameters[field].default, inspect.Parameter.empty)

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
                reviewer_statement="Reviewed exact completed native evidence.",
                **self._evidence_arguments(),
            )
        self.assertEqual(replay.call_count, 3)
        self.assertEqual(review.candidate, self.candidate)
        self.assertEqual(
            review.runtime_closure_digest,
            manifest.runtime_closure_review_digest,
        )
        self.assertEqual(
            canonical_json_bytes(review.native_qualification_output_manifest),
            canonical_json_bytes(manifest.to_dict()),
        )
        for input_field, value in self._evidence_arguments().items():
            self.assertEqual(getattr(review, f"native_{input_field}"), value)
        self.assertEqual(
            review.retained_external_evidence_digests,
            tuple(
                sorted(
                    {
                        *self.closure.external_closure_evidence_digests,
                        *self._evidence_arguments().values(),
                    }
                )
            ),
        )
        self.assertEqual(review.authority_effect, "none")
        self.assertFalse(review.approval_created)

    def test_review_input_is_canonical_digested_distinct_and_inert(self) -> None:
        manifest = self._run_success()
        review_input = self._review_input(manifest)
        payload = review_input.to_bytes()
        self.assertEqual(
            parse_native_linux_deployment_review_input_v2(payload),
            review_input,
        )

        with self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "canonical JSON object",
        ):
            parse_native_linux_deployment_review_input_v2(payload + b"\n")
        duplicated = payload.replace(
            b"{",
            b'{"schema_version":1,',
            1,
        )
        with self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "strict bounded JSON",
        ):
            parse_native_linux_deployment_review_input_v2(duplicated)
        changed = review_input.to_dict()
        changed["reviewed_by"] = "another-reviewer"
        with self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "invalid or misbound",
        ):
            parse_native_linux_deployment_review_input_v2(
                canonical_json_bytes(changed)
            )
        with self.assertRaisesRegex(SchemaValidationError, "distinct"):
            self._review_input(
                manifest,
                operational_monitoring_plan_digest=(
                    self._evidence_arguments()[
                        "host_environment_evidence_digest"
                    ]
                ),
            )
        with self.assertRaisesRegex(SchemaValidationError, "authority-inert"):
            self._review_input(manifest, approval_created=True)
        with self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "absent or excessive",
        ):
            parse_native_linux_deployment_review_input_v2(
                b"x" * (MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES + 1)
            )

    def test_from_input_binds_publication_and_forbids_evidence_reuse(self) -> None:
        manifest = self._run_success()
        review_input = self._review_input(manifest)
        review = review_native_linux_qualification_publication_from_input_v2(
            self.publication,
            review_input,
        )
        self.assertEqual(review.candidate_digest, self.candidate.candidate_digest)

        changed_binding = self._review_input(
            manifest,
            runtime_closure_review_digest=sha256_digest(
                b"another-native-runtime-closure-review"
            ),
        )
        with self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "names another candidate, publication, or runtime-closure review",
        ):
            review_native_linux_qualification_publication_from_input_v2(
                self.publication,
                changed_binding,
            )

        reused_values = (
            self.closure.external_closure_evidence_digests[0],
            self.closure.closure_basis_evidence[0].closure_manifest_digest,
            manifest.artifacts[0].payload_digest,
        )
        for reused in reused_values:
            with self.subTest(reused=reused):
                reused_input = self._review_input(
                    manifest,
                    host_environment_evidence_digest=reused,
                )
                with self.assertRaisesRegex(
                    NativeLinuxDeploymentReviewV2Error,
                    "must not reuse publication or runtime-closure evidence",
                ):
                    review_native_linux_qualification_publication_from_input_v2(
                        self.publication,
                        reused_input,
                    )

    def test_review_revalidates_publication_after_record_construction(self) -> None:
        manifest = self._run_success()
        review_input = self._review_input(manifest)
        real_review = review_v2.review_verifier_deployment_v4

        def mutate_after_review(**arguments):
            review = real_review(**arguments)
            (self.publication / "manifest.json").chmod(0o600)
            return review

        with mock.patch.object(
            review_v2,
            "review_verifier_deployment_v4",
            side_effect=mutate_after_review,
        ), self.assertRaisesRegex(
            NativeLinuxDeploymentReviewV2Error,
            "could not enter deployment review",
        ):
            review_native_linux_qualification_publication_from_input_v2(
                self.publication,
                review_input,
            )

    def test_relocated_publication_remains_reviewable(self) -> None:
        manifest = self._run_success()
        relocated = self._copy_publication("relocated-publication")
        review = review_native_linux_qualification_publication_from_input_v2(
            relocated,
            self._review_input(manifest),
        )
        retained_manifest = review.native_qualification_output_manifest
        assert retained_manifest is not None
        self.assertNotEqual(
            retained_manifest["qualification_root"],
            relocated.as_posix(),
        )
        self.assertEqual(review.candidate_digest, self.candidate.candidate_digest)

    def test_cli_exclusively_writes_one_private_v4_review_record(self) -> None:
        manifest = self._run_success()
        input_path = self._write_review_input(manifest)
        output = self.root / "reviewed-deployment.json"
        result = self._cli(
            *self._review_arguments(
                manifest=manifest,
                review_input=input_path,
                output=output,
            )
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        retained = read_reviewed_verifier_deployment_v4(output)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["authority_effect"], "none")
        self.assertEqual(
            summary["deployment_review_digest"],
            retained.deployment_review_digest,
        )
        self.assertLess(len(result.stdout), 4096)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o400)
        self.assertEqual(
            canonical_json_bytes(retained.native_qualification_output_manifest),
            canonical_json_bytes(manifest.to_dict()),
        )
        self.assertEqual(retained.reviewed_by, "independent-native-reviewer")

        repeated = self._cli(
            *self._review_arguments(
                manifest=manifest,
                review_input=input_path,
                output=output,
            )
        )
        self.assertEqual(repeated.returncode, 1)
        self.assertEqual(repeated.stdout, b"")
        self.assertNotIn(b"Traceback", repeated.stderr)

    def test_cli_requires_safe_private_review_input_and_rejects_naked_fields(
        self,
    ) -> None:
        manifest = self._run_success()
        input_path = self._write_review_input(manifest, mode=0o600)
        output = self.root / "unsafe-input-review.json"
        with (
            mock.patch.object(
                review_cli_v2,
                "review_native_linux_qualification_publication_from_input_v2",
            ) as forbidden,
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(
                review_cli_v2.main(
                    list(
                        self._review_arguments(
                            manifest=manifest,
                            review_input=input_path,
                            output=output,
                        )
                    )
                ),
                1,
            )
            forbidden.assert_not_called()
        self.assertFalse(output.exists())

        old_fields = self._cli(
            "review-output",
            self.publication.as_posix(),
            "--reviewer-conclusion",
            DeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE.value,
            "--reviewed-by",
            "reviewer",
            "--reviewed-at",
            "2026-08-28T00:00:00Z",
            "--reviewer-statement",
            "No private input boundary.",
            "--review-output",
            output.as_posix(),
        )
        self.assertEqual(old_fields.returncode, 2)
        self.assertNotIn(b"Traceback", old_fields.stderr)

    def test_cli_rejects_overlap_and_nonprivate_parent_before_review(self) -> None:
        manifest = self._run_success()
        input_path = self._write_review_input(manifest)
        nonprivate = self.root / "nonprivate"
        nonprivate.mkdir(mode=0o700)
        nonprivate.chmod(0o755)
        cases = (
            self.publication,
            self.publication / "review.json",
            self.root,
            nonprivate / "review.json",
            input_path,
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
                    "review_native_linux_qualification_publication_from_input_v2",
                ) as forbidden,
                redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(
                    review_cli_v2.main(
                        list(
                            self._review_arguments(
                                manifest=manifest,
                                review_input=input_path,
                                output=output,
                            )
                        )
                    ),
                    1,
                )
                forbidden.assert_not_called()
                self.assertEqual(
                    {item.name for item in self.publication.iterdir()},
                    expected_names,
                )

    def test_cli_pinned_boundaries_block_swaps_and_preserve_precommit_residue(
        self,
    ) -> None:
        manifest = self._run_success()
        input_path = self._write_review_input(manifest)
        expected_names = {item.name for item in self.publication.iterdir()}

        parent = self.root / "swapped-review-parent"
        parent.mkdir(mode=0o700)
        displaced = self.root / "displaced-review-parent"
        output = parent / "review.json"
        real_boundary_check = review_cli_v2._require_review_boundary_stable_v2

        def swap_after_cli_check(boundary) -> None:
            real_boundary_check(boundary)
            parent.rename(displaced)
            parent.symlink_to(self.publication, target_is_directory=True)

        with mock.patch.object(
            review_cli_v2,
            "_require_review_boundary_stable_v2",
            side_effect=swap_after_cli_check,
        ), redirect_stderr(io.StringIO()):
            self.assertEqual(
                review_cli_v2.main(
                    list(
                        self._review_arguments(
                            manifest=manifest,
                            review_input=input_path,
                            output=output,
                        )
                    )
                ),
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
                    list(
                        self._review_arguments(
                            manifest=manifest,
                            review_input=input_path,
                            output=residue_output,
                        )
                    )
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
            read_reviewed_verifier_deployment_v4(residue)

    def test_review_boundary_detects_parent_disappearance_and_ignores_close_failure(
        self,
    ) -> None:
        manifest = self._run_success()
        input_path = self._write_review_input(manifest)
        parent = self.root / "disappearing-review-parent"
        parent.mkdir(mode=0o700)
        output = parent / "review.json"
        boundary = review_cli_v2._prepare_review_boundary_v2(
            self.publication,
            input_path,
            output,
        )
        displaced = self.root / "disappeared-review-parent"
        parent.rename(displaced)
        try:
            with self.assertRaisesRegex(
                ValueError,
                "parent boundary changed|boundary became unavailable",
            ):
                review_cli_v2._require_review_boundary_stable_v2(boundary)
        finally:
            review_cli_v2._close_review_boundary_v2(boundary)

        close_parent = self.root / "close-failure-review-parent"
        close_parent.mkdir(mode=0o700)
        close_boundary = review_cli_v2._prepare_review_boundary_v2(
            self.publication,
            input_path,
            close_parent / "review.json",
        )
        real_close = os.close
        descriptors = (
            close_boundary.review_input_descriptor,
            close_boundary.review_input_parent_descriptor,
            close_boundary.output_parent_descriptor,
        )
        try:
            with mock.patch.object(
                review_cli_v2.os,
                "close",
                side_effect=OSError("interposed read-only close failure"),
            ):
                review_cli_v2._close_review_boundary_v2(close_boundary)
        finally:
            for descriptor in descriptors:
                real_close(descriptor)


if __name__ == "__main__":
    unittest.main()
