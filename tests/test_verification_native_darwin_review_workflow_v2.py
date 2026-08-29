from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
import proofgraph.verification_native_darwin_deployment_v2 as deployment_v2
from proofgraph.verification_native_darwin_deployment_v2 import (
    NativeDarwinDeploymentReviewConclusionV1,
    NativeDarwinDeploymentV2Error,
    NativeDarwinVerifierCandidateV2,
    parse_reviewed_native_darwin_verifier_deployment_v1,
    read_reviewed_native_darwin_verifier_deployment_v1,
    review_native_darwin_verifier_deployment_v1,
    reviewed_native_darwin_verifier_deployment_v1_bytes,
    write_reviewed_native_darwin_verifier_deployment_v1,
)
from proofgraph.verification_qualification_archive_v2 import (
    LINUX_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
    export_qualification_bundle_archive_v2,
)
from tests import test_verification_native_darwin_qualification_v2 as live_fixture


@unittest.skipUnless(sys.platform == "darwin", "native Darwin review workflow test")
class NativeDarwinReviewWorkflowV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixture = live_fixture.NativeDarwinQualificationV2Tests
        fixture.setUpClass()
        cls.fixture = fixture
        cls.candidate = fixture.candidate
        cls.archive = export_qualification_bundle_archive_v2(fixture.bundle)
        cls.evidence = {
            "environment_evidence": b"reviewed-native-darwin-environment-v1",
            "toolchain_closure_evidence": b"reviewed-toolchain-closure-v1",
            "containment_evidence": b"reviewed-seatbelt-containment-v1",
            "runner_signing_evidence": b"reviewed-runner-signing-v1",
            "seatbelt_policy_review_evidence": b"reviewed-sbpl-policy-v1",
            "runtime_closure_evidence": (
                b"reviewed-runtime-closure-a-v1",
                b"reviewed-runtime-closure-b-v1",
            ),
        }
        cls.review = cls._make_review()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.fixture.tearDownClass()

    @classmethod
    def _make_review(cls, **overrides):
        values = {
            "candidate": cls.candidate,
            "qualification_archive": cls.archive,
            **cls.evidence,
            "reviewer_conclusion": (
                NativeDarwinDeploymentReviewConclusionV1.COMPLETE_FOR_BASELINE
            ),
            "reviewed_by": "independent-native-darwin-reviewer",
            "reviewed_at": "2026-08-29T12:00:00Z",
            "reviewer_statement": (
                "Reviewed the exact retained native Darwin baseline evidence."
            ),
        }
        values.update(overrides)
        return review_native_darwin_verifier_deployment_v1(**values)

    def test_factory_derives_complete_inert_review_from_exact_bytes(self) -> None:
        review = self.review
        report = self.fixture.bundle.report
        self.assertEqual(review.candidate, self.candidate)
        self.assertEqual(review.qualification_report, report)
        self.assertEqual(review.qualification_archive_digest, self.archive.archive_digest)
        self.assertEqual(
            review.qualification_archive_manifest_digest,
            self.archive.manifest_digest,
        )
        expected = tuple(
            sorted(
                sha256_digest(payload)
                for payload in (
                    self.evidence["environment_evidence"],
                    self.evidence["toolchain_closure_evidence"],
                    self.evidence["containment_evidence"],
                    self.evidence["runner_signing_evidence"],
                    self.evidence["seatbelt_policy_review_evidence"],
                    *self.evidence["runtime_closure_evidence"],
                )
            )
        )
        self.assertEqual(review.retained_external_evidence_digests, expected)
        self.assertEqual(review.authority_effect, "none")
        self.assertFalse(review.approval_created)
        self.assertFalse(review.activation_created)

    def test_factory_rejects_mutated_candidate_and_archive(self) -> None:
        candidate = NativeDarwinVerifierCandidateV2.from_dict(
            self.candidate.to_dict()
        )
        object.__setattr__(
            candidate,
            "candidate_digest",
            sha256_digest(b"substituted-native-darwin-candidate"),
        )
        with self.assertRaises(NativeDarwinDeploymentV2Error):
            self._make_review(candidate=candidate)

        archive = QualificationBundleArchiveV2(
            archive_bytes=self.archive.archive_bytes,
            archive_digest=self.archive.archive_digest,
            manifest_digest=self.archive.manifest_digest,
            bundle_kind=self.archive.bundle_kind,
            size_bytes=self.archive.size_bytes,
        )
        object.__setattr__(
            archive,
            "archive_bytes",
            archive.archive_bytes[:-1] + b"X",
        )
        with self.assertRaises(NativeDarwinDeploymentV2Error):
            self._make_review(qualification_archive=archive)

    def test_factory_rejects_cross_kind_and_invalid_external_evidence(self) -> None:
        cross_kind = QualificationBundleArchiveV2(
            archive_bytes=self.archive.archive_bytes,
            archive_digest=self.archive.archive_digest,
            manifest_digest=self.archive.manifest_digest,
            bundle_kind=LINUX_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=self.archive.size_bytes,
        )
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error,
            "another qualification kind",
        ):
            self._make_review(qualification_archive=cross_kind)
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error,
            "distinct artifacts",
        ):
            self._make_review(
                toolchain_closure_evidence=self.evidence["environment_evidence"]
            )
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error,
            "nonempty bounded exact tuple",
        ):
            self._make_review(runtime_closure_evidence=())
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error,
            "nonempty exact bytes",
        ):
            self._make_review(environment_evidence=b"")

    def test_record_rejects_external_evidence_reused_as_internal_identity(self) -> None:
        for internal in (
            self.review.candidate_digest,
            self.review.qualification_archive_digest,
            self.review.qualification_evidence_digests[0],
            self.review.qualification_identity_blob_digests[0],
        ):
            retained = set(self.review.retained_external_evidence_digests)
            retained.remove(self.review.environment_evidence_digest)
            retained.add(internal)
            with self.subTest(internal=internal), self.assertRaisesRegex(
                SchemaValidationError,
                "cannot reuse",
            ):
                replace(
                    self.review,
                    deployment_review_digest="",
                    environment_evidence_digest=internal,
                    retained_external_evidence_digests=tuple(sorted(retained)),
                )

    def test_canonical_parser_rejects_tampered_review(self) -> None:
        decoded = json.loads(
            reviewed_native_darwin_verifier_deployment_v1_bytes(self.review)
        )
        decoded["reviewer_statement"] = "Substituted after review."
        with self.assertRaises(NativeDarwinDeploymentV2Error):
            parse_reviewed_native_darwin_verifier_deployment_v1(
                canonical_json_bytes(decoded)
            )

    def test_exclusive_mode_0400_write_and_stable_read_round_trip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-review-v1-") as temporary:
            parent = Path(temporary).resolve(strict=True)
            os.chmod(parent, 0o700)
            output = parent / "review.json"
            retained = write_reviewed_native_darwin_verifier_deployment_v1(
                output,
                self.review,
            )
            self.assertEqual(retained, output)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o400)
            self.assertEqual(
                read_reviewed_native_darwin_verifier_deployment_v1(output),
                self.review,
            )
            before = output.read_bytes()
            with self.assertRaisesRegex(
                NativeDarwinDeploymentV2Error,
                "already exists",
            ):
                write_reviewed_native_darwin_verifier_deployment_v1(
                    output,
                    self.review,
                )
            self.assertEqual(output.read_bytes(), before)

    def test_reader_rejects_mode_link_and_symlink_substitution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-review-v1-") as temporary:
            parent = Path(temporary).resolve(strict=True)
            os.chmod(parent, 0o700)
            output = parent / "review.json"
            write_reviewed_native_darwin_verifier_deployment_v1(output, self.review)

            os.chmod(output, 0o600)
            with self.assertRaises(NativeDarwinDeploymentV2Error):
                read_reviewed_native_darwin_verifier_deployment_v1(output)
            os.chmod(output, 0o400)

            hardlink = parent / "review-hardlink.json"
            os.link(output, hardlink)
            with self.assertRaises(NativeDarwinDeploymentV2Error):
                read_reviewed_native_darwin_verifier_deployment_v1(output)
            hardlink.unlink()

            symbolic = parent / "review-symlink.json"
            symbolic.symlink_to(output)
            with self.assertRaises(NativeDarwinDeploymentV2Error):
                read_reviewed_native_darwin_verifier_deployment_v1(symbolic)

    def test_parent_and_darwin_acl_safety_are_enforced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-review-v1-") as temporary:
            parent = Path(temporary).resolve(strict=True)
            os.chmod(parent, 0o777)
            output = parent / "review.json"
            try:
                with self.assertRaisesRegex(
                    NativeDarwinDeploymentV2Error,
                    "not shared-writable",
                ):
                    write_reviewed_native_darwin_verifier_deployment_v1(
                        output,
                        self.review,
                    )
                self.assertFalse(output.exists())
            finally:
                os.chmod(parent, 0o700)

            write_reviewed_native_darwin_verifier_deployment_v1(output, self.review)
            with mock.patch.object(
                deployment_v2,
                "require_no_extended_darwin_acl_v2",
                side_effect=OSError("extended ACL rejected"),
            ):
                with self.assertRaisesRegex(
                    NativeDarwinDeploymentV2Error,
                    "cannot be opened safely",
                ):
                    read_reviewed_native_darwin_verifier_deployment_v1(output)


if __name__ == "__main__":
    unittest.main()
