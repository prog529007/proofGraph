from __future__ import annotations

from dataclasses import replace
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
    NativeDarwinDeploymentReviewConclusionV2,
    read_reviewed_native_darwin_verifier_deployment_v2,
)
from proofgraph.verification_native_darwin_operator_v2 import (
    NativeDarwinQualificationOutputManifestV2,
    NativeDarwinQualificationPublicationV2,
    NativeDarwinQualificationOperatorV2Error,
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
        fixture = deployment_tests.NativeDarwinDeploymentV2Tests
        fixture.setUpClass()
        cls.candidate = fixture.candidate
        cls.review = fixture.review

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="pg-darwin-review-cli-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.root.chmod(0o700)
        self.publication = self.root / "qualification-publication"
        self.publication.mkdir(mode=0o700)
        self.payloads = {
            "environment": b"darwin-environment-evidence",
            "toolchain": b"darwin-toolchain-closure-evidence",
            "containment": b"darwin-containment-evidence",
            "signing": b"darwin-runner-signing-evidence",
            "seatbelt": b"darwin-seatbelt-review-evidence",
            "operator": b"darwin-operator-installation-execution-evidence",
            "storage": b"darwin-evidence-storage-durability-custody",
            "lifecycle": b"darwin-lifecycle-cleanup-recovery-evidence",
            "monitoring": b"darwin-operational-monitoring-plan",
        }
        self.paths: dict[str, Path] = {}
        for label, payload in self.payloads.items():
            path = self.root / f"{label}.evidence"
            self._write_private(path, payload)
            self.paths[label] = path
        self.output = self.root / "review.json"
        archive_payload = b"darwin-qualification-archive"
        self.archive = QualificationBundleArchiveV2(
            archive_bytes=archive_payload,
            archive_digest=sha256_digest(archive_payload),
            manifest_digest=sha256_digest(
                b"darwin-qualification-archive-manifest"
            ),
            bundle_kind=NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=len(archive_payload),
        )
        manifest = NativeDarwinQualificationOutputManifestV2.from_dict(
            self.review.qualification_output_manifest
        )
        self.publication_snapshot = NativeDarwinQualificationPublicationV2(
            manifest=manifest,
            request=object(),  # acquisition has already validated the exact record
            candidate=self.candidate,
            runtime_closure_review=self.review.runtime_closure_review,
            corpus_archive=object(),
            corpus_bundle=object(),
            qualification_archive=self.archive,
            qualification_report=self.review.qualification_report,
            member_digests=(("manifest.json", manifest.output_manifest_digest),),
        )

    @staticmethod
    def _write_private(path: Path, payload: bytes, *, mode: int = 0o400) -> None:
        path.write_bytes(payload)
        path.chmod(mode)

    def _boundary_arguments(self) -> dict[str, object]:
        return {
            "publication_directory": self.publication,
            "environment_evidence_path": self.paths["environment"],
            "toolchain_closure_evidence_path": self.paths["toolchain"],
            "containment_evidence_path": self.paths["containment"],
            "runner_signing_evidence_path": self.paths["signing"],
            "seatbelt_policy_review_evidence_path": self.paths["seatbelt"],
            "operator_installation_execution_evidence_path": self.paths[
                "operator"
            ],
            "evidence_storage_durability_custody_path": self.paths["storage"],
            "lifecycle_cleanup_recovery_evidence_path": self.paths["lifecycle"],
            "operational_monitoring_plan_path": self.paths["monitoring"],
            "review_output": self.output,
        }

    def _arguments(self, *, output: Path | None = None) -> list[str]:
        return [
            "review-output",
            self.publication.as_posix(),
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
            "--operator-installation-execution-evidence",
            self.paths["operator"].as_posix(),
            "--evidence-storage-durability-custody",
            self.paths["storage"].as_posix(),
            "--lifecycle-cleanup-recovery-evidence",
            self.paths["lifecycle"].as_posix(),
            "--operational-monitoring-plan",
            self.paths["monitoring"].as_posix(),
            "--reviewer-conclusion",
            NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE.value,
            "--reviewed-by",
            "independent-native-darwin-reviewer",
            "--reviewed-at",
            "2026-08-29T12:00:00Z",
            "--reviewer-statement",
            "Reviewed the exact native Darwin baseline evidence closure.",
            "--review-output",
            (self.output if output is None else output).as_posix(),
        ]

    def test_cli_reviews_one_replayed_publication_and_reopens_private_output(
        self,
    ) -> None:
        captured = _CapturedStdout()
        with (
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                return_value=self.publication_snapshot,
            ) as acquire,
            mock.patch.object(
                review_cli_v2,
                "review_native_darwin_verifier_deployment_v2",
                return_value=self.review,
            ) as review_factory,
            mock.patch.object(review_cli_v2.sys, "stdout", captured),
        ):
            code = review_cli_v2.main(self._arguments())

        self.assertEqual(code, 0)
        self.assertEqual(acquire.call_count, 2)
        call = review_factory.call_args.kwargs
        self.assertIs(call["candidate"], self.candidate)
        self.assertEqual(call["qualification_archive"], self.archive)
        self.assertEqual(
            call["qualification_output_manifest"],
            self.publication_snapshot.manifest,
        )
        self.assertEqual(call["environment_evidence"], self.payloads["environment"])
        self.assertEqual(
            call["runtime_closure_review"], self.review.runtime_closure_review
        )
        retained = read_reviewed_native_darwin_verifier_deployment_v2(self.output)
        self.assertEqual(retained, self.review)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o400)
        summary = json.loads(captured.buffer.getvalue())
        self.assertEqual(summary["authority_effect"], "none")
        self.assertFalse(summary["approval_created"])
        self.assertEqual(
            summary["qualification_output_manifest_digest"],
            self.publication_snapshot.manifest.output_manifest_digest,
        )
        self.assertNotIn("reviewed_by", summary)

        with (
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                return_value=self.publication_snapshot,
            ),
            mock.patch.object(
                review_cli_v2, "review_native_darwin_verifier_deployment_v2"
            ) as forbidden_review,
            mock.patch.object(review_cli_v2.sys, "stderr", io.StringIO()),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        forbidden_review.assert_not_called()

    def test_nonprivate_external_evidence_fails_before_review(self) -> None:
        self.paths["environment"].chmod(0o600)
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                return_value=self.publication_snapshot,
            ),
            mock.patch.object(
                review_cli_v2, "review_native_darwin_verifier_deployment_v2"
            ) as forbidden_review,
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        forbidden_review.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertIn("mode-0400", stderr.getvalue())

    def test_boundary_rejects_duplicate_or_publication_overlapping_paths(self) -> None:
        fields = tuple(
            name
            for name in self._boundary_arguments()
            if name not in {"publication_directory", "environment_evidence_path"}
        )
        for field in fields:
            with self.subTest(field=field):
                arguments = self._boundary_arguments()
                arguments[field] = self.paths["environment"]
                with self.assertRaisesRegex(ValueError, "pairwise disjoint"):
                    review_cli_v2._prepare_review_boundary_v2(**arguments)

        nested = self.publication / "external.evidence"
        self._write_private(nested, b"misplaced reviewer evidence")
        arguments = self._boundary_arguments()
        arguments["environment_evidence_path"] = nested
        with self.assertRaisesRegex(ValueError, "pairwise disjoint"):
            review_cli_v2._prepare_review_boundary_v2(**arguments)

    def test_boundary_detects_evidence_or_publication_mutation(self) -> None:
        def mutate_evidence(**_arguments):
            path = self.paths["containment"]
            path.chmod(0o600)
            path.write_bytes(b"mutated containment evidence")
            path.chmod(0o400)
            return self.review

        with (
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                return_value=self.publication_snapshot,
            ),
            mock.patch.object(
                review_cli_v2,
                "review_native_darwin_verifier_deployment_v2",
                side_effect=mutate_evidence,
            ),
            mock.patch.object(
                review_cli_v2,
                "write_reviewed_native_darwin_verifier_deployment_to_pinned_parent_v2",
            ) as forbidden_write,
            mock.patch.object(review_cli_v2.sys, "stderr", io.StringIO()),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        forbidden_write.assert_not_called()

        changed = replace(
            self.publication_snapshot,
            member_digests=(("manifest.json", sha256_digest(b"changed")),),
        )
        with (
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                side_effect=(self.publication_snapshot, changed),
            ),
            mock.patch.object(
                review_cli_v2,
                "review_native_darwin_verifier_deployment_v2",
                return_value=self.review,
            ),
            mock.patch.object(
                review_cli_v2,
                "write_reviewed_native_darwin_verifier_deployment_to_pinned_parent_v2",
            ) as forbidden_write,
            mock.patch.object(review_cli_v2.sys, "stderr", io.StringIO()),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        forbidden_write.assert_not_called()

    def test_output_parent_substitution_after_final_check_is_rejected(self) -> None:
        output_parent = self.root / "review-output"
        output_parent.mkdir(mode=0o700)
        output = output_parent / "review.json"
        displaced_parent = self.root / "displaced-review-output"
        original_stability_check = review_cli_v2._require_review_boundary_stable_v2

        def substitute_after_check(boundary):
            original_stability_check(boundary)
            output_parent.rename(displaced_parent)
            output_parent.mkdir(mode=0o700)

        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                return_value=self.publication_snapshot,
            ),
            mock.patch.object(
                review_cli_v2,
                "review_native_darwin_verifier_deployment_v2",
                return_value=self.review,
            ),
            mock.patch.object(
                review_cli_v2,
                "_require_review_boundary_stable_v2",
                side_effect=substitute_after_check,
            ),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments(output=output)), 1)

        self.assertFalse(output.exists())
        self.assertFalse((displaced_parent / output.name).exists())
        self.assertIn("could not be published safely", stderr.getvalue())

    def test_boundary_enforces_aggregate_evidence_limit(self) -> None:
        with (
            mock.patch.object(
                review_cli_v2,
                "MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_ARTIFACT_V2_BYTES",
                64,
            ),
            mock.patch.object(
                review_cli_v2,
                "MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V2_BYTES",
                len(self.payloads["environment"]) + 1,
            ),
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                return_value=self.publication_snapshot,
            ),
            self.assertRaisesRegex(ValueError, "aggregate byte boundary"),
        ):
            review_cli_v2._prepare_review_boundary_v2(
                **self._boundary_arguments()
            )

    def test_publication_acquisition_failure_is_closed_and_sanitized(self) -> None:
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "acquire_native_darwin_qualification_publication_v2",
                side_effect=NativeDarwinQualificationOperatorV2Error(
                    "publication replay failed"
                ),
            ),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            self.assertEqual(review_cli_v2.main(self._arguments()), 1)
        self.assertFalse(self.output.exists())
        self.assertIn("publication replay failed", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
