from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
import proofgraph.verification_native_darwin_deployment_review_cli_v2 as review_cli_v2
from proofgraph.verification_native_darwin_deployment_v2 import (
    NativeDarwinDeploymentReviewConclusionV1,
    native_darwin_verifier_candidate_v2_bytes,
    read_reviewed_native_darwin_verifier_deployment_v1,
)
from proofgraph.verification_qualification_archive_v2 import (
    NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
)
from tests import test_verification_native_darwin_deployment_v2 as deployment_tests


class _CapturedStdout:
    def __init__(self) -> None:
        self.buffer = io.BytesIO()

    def write(self, value: str) -> int:
        return len(value)

    def flush(self) -> None:
        pass


class NativeDarwinDeploymentReviewCLIV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        deployment_tests.NativeDarwinDeploymentV2Tests.setUpClass()
        cls.candidate = deployment_tests.NativeDarwinDeploymentV2Tests.candidate
        cls.review = deployment_tests.NativeDarwinDeploymentV2Tests.review

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="pg-darwin-review-cli-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.root.chmod(0o700)
        self.payloads = {
            "environment": b"darwin-environment-evidence",
            "toolchain": b"darwin-toolchain-closure-evidence",
            "containment": b"darwin-containment-evidence",
            "signing": b"darwin-runner-signing-evidence",
            "seatbelt": b"darwin-seatbelt-review-evidence",
            "closure-a": b"darwin-runtime-closure-evidence-a",
            "closure-b": b"darwin-runtime-closure-evidence-b",
        }
        self.paths: dict[str, Path] = {}
        candidate_path = self.root / "candidate.json"
        self._write_private(
            candidate_path,
            native_darwin_verifier_candidate_v2_bytes(self.candidate),
        )
        self.paths["candidate"] = candidate_path
        archive_payload = b"darwin-qualification-archive"
        archive_path = self.root / "qualification.tar"
        self._write_private(archive_path, archive_payload)
        self.paths["archive"] = archive_path
        self.archive = QualificationBundleArchiveV2(
            archive_bytes=archive_payload,
            archive_digest=sha256_digest(archive_payload),
            manifest_digest=sha256_digest(
                b"darwin-qualification-archive-manifest"
            ),
            bundle_kind=NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=len(archive_payload),
        )
        for label, payload in self.payloads.items():
            path = self.root / f"{label}.evidence"
            self._write_private(path, payload)
            self.paths[label] = path
        self.output = self.root / "review.json"

    @staticmethod
    def _write_private(path: Path, payload: bytes, *, mode: int = 0o400) -> None:
        path.write_bytes(payload)
        path.chmod(mode)

    def _boundary_arguments(self) -> dict[str, object]:
        return {
            "candidate_path": self.paths["candidate"],
            "qualification_archive_path": self.paths["archive"],
            "environment_evidence_path": self.paths["environment"],
            "toolchain_closure_evidence_path": self.paths["toolchain"],
            "containment_evidence_path": self.paths["containment"],
            "runner_signing_evidence_path": self.paths["signing"],
            "seatbelt_policy_review_evidence_path": self.paths["seatbelt"],
            "runtime_closure_evidence_paths": (
                self.paths["closure-a"],
                self.paths["closure-b"],
            ),
            "review_output": self.output,
        }

    def _arguments(self, *, output: Path | None = None) -> list[str]:
        return [
            "review-output",
            self.paths["archive"].as_posix(),
            "--candidate",
            self.paths["candidate"].as_posix(),
            "--environment-evidence",
            self.paths["environment"].as_posix(),
            "--toolchain-closure-evidence",
            self.paths["toolchain"].as_posix(),
            "--containment-evidence",
            self.paths["containment"].as_posix(),
            "--runner-signing-evidence",
            self.paths["signing"].as_posix(),
            "--seatbelt-policy-review-evidence",
            self.paths["seatbelt"].as_posix(),
            "--runtime-closure-evidence",
            self.paths["closure-a"].as_posix(),
            "--runtime-closure-evidence",
            self.paths["closure-b"].as_posix(),
            "--reviewer-conclusion",
            NativeDarwinDeploymentReviewConclusionV1.COMPLETE_FOR_BASELINE.value,
            "--reviewed-by",
            "independent-native-darwin-reviewer",
            "--reviewed-at",
            "2026-08-29T12:00:00Z",
            "--reviewer-statement",
            "Reviewed the exact native Darwin baseline evidence closure.",
            "--review-output",
            (self.output if output is None else output).as_posix(),
        ]

    def test_cli_consumes_exact_evidence_and_exclusively_reopens_private_output(
        self,
    ) -> None:
        captured = _CapturedStdout()
        with (
            mock.patch.object(
                review_cli_v2,
                "read_qualification_bundle_archive_v2",
                return_value=self.archive,
            ) as read_archive,
            mock.patch.object(
                review_cli_v2,
                "review_native_darwin_verifier_deployment_v1",
                return_value=self.review,
            ) as review_factory,
            mock.patch.object(review_cli_v2.sys, "stdout", captured),
        ):
            code = review_cli_v2.main(self._arguments())

        self.assertEqual(code, 0)
        read_archive.assert_called_once_with(self.paths["archive"])
        call = review_factory.call_args.kwargs
        self.assertEqual(call["candidate"], self.candidate)
        self.assertEqual(call["qualification_archive"], self.archive)
        self.assertEqual(call["environment_evidence"], self.payloads["environment"])
        self.assertEqual(
            call["toolchain_closure_evidence"], self.payloads["toolchain"]
        )
        self.assertEqual(call["containment_evidence"], self.payloads["containment"])
        self.assertEqual(call["runner_signing_evidence"], self.payloads["signing"])
        self.assertEqual(
            call["seatbelt_policy_review_evidence"], self.payloads["seatbelt"]
        )
        self.assertEqual(
            call["runtime_closure_evidence"],
            (self.payloads["closure-a"], self.payloads["closure-b"]),
        )
        retained = read_reviewed_native_darwin_verifier_deployment_v1(self.output)
        self.assertEqual(retained, self.review)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o400)
        summary = json.loads(captured.buffer.getvalue())
        self.assertEqual(summary["authority_effect"], "none")
        self.assertFalse(summary["approval_created"])
        self.assertEqual(
            summary["deployment_review_digest"],
            self.review.deployment_review_digest,
        )
        self.assertNotIn("reviewed_by", summary)
        self.assertLess(len(captured.buffer.getvalue()), 4096)

        second_stdout = _CapturedStdout()
        second_stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "read_qualification_bundle_archive_v2",
                return_value=self.archive,
            ),
            mock.patch.object(
                review_cli_v2,
                "review_native_darwin_verifier_deployment_v1",
            ) as forbidden_review,
            mock.patch.object(review_cli_v2.sys, "stdout", second_stdout),
            mock.patch.object(review_cli_v2.sys, "stderr", second_stderr),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        forbidden_review.assert_not_called()
        self.assertEqual(second_stdout.buffer.getvalue(), b"")
        self.assertNotIn("Traceback", second_stderr.getvalue())
        self.assertEqual(
            read_reviewed_native_darwin_verifier_deployment_v1(self.output),
            self.review,
        )

    def test_cli_rejects_nonprivate_input_before_archive_replay_or_review(self) -> None:
        self.paths["candidate"].chmod(0o600)
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2, "read_qualification_bundle_archive_v2"
            ) as forbidden_archive,
            mock.patch.object(
                review_cli_v2, "review_native_darwin_verifier_deployment_v1"
            ) as forbidden_review,
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        forbidden_archive.assert_not_called()
        forbidden_review.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertIn("mode-0400", stderr.getvalue())

    def test_boundary_rejects_every_duplicate_input_or_output_path(self) -> None:
        cases = {
            "archive": "qualification_archive_path",
            "environment": "environment_evidence_path",
            "toolchain": "toolchain_closure_evidence_path",
            "containment": "containment_evidence_path",
            "signing": "runner_signing_evidence_path",
            "seatbelt": "seatbelt_policy_review_evidence_path",
            "output": "review_output",
        }
        for label, field in cases.items():
            with self.subTest(label=label):
                arguments = self._boundary_arguments()
                arguments[field] = self.paths["candidate"]
                with self.assertRaisesRegex(ValueError, "pairwise disjoint"):
                    review_cli_v2._prepare_review_boundary_v2(**arguments)
        arguments = self._boundary_arguments()
        arguments["runtime_closure_evidence_paths"] = (
            self.paths["closure-a"],
            self.paths["candidate"],
        )
        with self.assertRaisesRegex(ValueError, "pairwise disjoint"):
            review_cli_v2._prepare_review_boundary_v2(**arguments)

    def test_boundary_detects_evidence_mutation_before_publication(self) -> None:
        def mutate_evidence(**_arguments):
            path = self.paths["containment"]
            path.chmod(0o600)
            path.write_bytes(b"mutated containment evidence")
            path.chmod(0o400)
            return self.review

        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "read_qualification_bundle_archive_v2",
                return_value=self.archive,
            ),
            mock.patch.object(
                review_cli_v2,
                "review_native_darwin_verifier_deployment_v1",
                side_effect=mutate_evidence,
            ),
            mock.patch.object(
                review_cli_v2,
                "write_reviewed_native_darwin_verifier_deployment_v1",
            ) as forbidden_write,
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        forbidden_write.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertIn("changed during review", stderr.getvalue())

    def test_boundary_enforces_aggregate_evidence_limit_before_excess_read(
        self,
    ) -> None:
        with (
            mock.patch.object(
                review_cli_v2,
                "MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_ARTIFACT_V1_BYTES",
                64,
            ),
            mock.patch.object(
                review_cli_v2,
                "MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V1_BYTES",
                len(self.payloads["environment"]) + 1,
            ),
            mock.patch.object(
                review_cli_v2,
                "read_qualification_bundle_archive_v2",
                return_value=self.archive,
            ),
            self.assertRaisesRegex(ValueError, "aggregate byte boundary"),
        ):
            review_cli_v2._prepare_review_boundary_v2(
                **self._boundary_arguments()
            )

    def test_boundary_rejects_too_many_runtime_evidence_files_before_opening(
        self,
    ) -> None:
        arguments = self._boundary_arguments()
        arguments["runtime_closure_evidence_paths"] = (
            self.paths["closure-a"],
        ) * (
            review_cli_v2.MAX_NATIVE_DARWIN_RUNTIME_CLOSURE_EVIDENCE_ARTIFACTS_V1
            + 1
        )
        with (
            mock.patch.object(review_cli_v2, "_pin_input") as forbidden_pin,
            self.assertRaisesRegex(ValueError, "between 1 and"),
        ):
            review_cli_v2._prepare_review_boundary_v2(**arguments)
        forbidden_pin.assert_not_called()


if __name__ == "__main__":
    unittest.main()
