from __future__ import annotations

import copy
from dataclasses import replace
import importlib.util
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import (
    DigestValidationError,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
import proofgraph.verification_deployment_review_v2 as deployment_review_v2
import proofgraph._verification_mode_gated_publication_v2 as publication_v2
from proofgraph.verification_deployment_review_v2 import (
    MacRunnerSigningEvidenceV2,
    ReviewedVerifierDeploymentV4,
    read_reviewed_verifier_deployment_v4,
)
from proofgraph.verification_deployment_v2 import verifier_candidate_v2_bytes
import proofgraph.verification_macos_vm_deployment_review_cli_v2 as review_cli_v2
import proofgraph.verification_macos_vm_deployment_review_v2 as review_v2
from proofgraph.verification_macos_vm_deployment_review_v2 import (
    MacOSVMDeploymentReviewInputV3,
    MacOSVMDeploymentReviewV2Error,
    acquire_macos_vm_qualification_publication_for_review_v2,
    parse_macos_vm_deployment_review_input_v3,
    review_macos_vm_qualification_publication_from_input_v3,
)
import proofgraph.verification_macos_vm_operator_v2 as operator_v2
from proofgraph.verification_macos_vm_operator_v2 import (
    MacHostedLinuxVMQualificationOutputManifestV2,
    MacHostedLinuxVMQualificationPublicationV2,
    MacHostedLinuxVMQualificationRequestV2,
    MacOSVMQualificationOutputArtifactV2,
)
from proofgraph.verification_operational_qualification_v2 import (
    export_operational_qualification_corpus_input_archive_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
)
from tests.verification_deployment_review_v2_fixtures import fixture_digest


class _CapturedStdout:
    def __init__(self) -> None:
        self.buffer = io.BytesIO()

    def write(self, value: str) -> int:
        return len(value)

    def flush(self) -> None:
        pass


class MacOSVMDeploymentReviewV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from tests.test_verification_vm_runtime_v2 import (
            MacHostedLinuxVerifierRuntimeV2Tests,
        )

        fixture = MacHostedLinuxVerifierRuntimeV2Tests(methodName="runTest")
        fixture.setUp()
        cls.base_review = fixture.active.deployment_review
        cls.chain = fixture.reviewed_build_chain
        cls.operational_corpus_bundle = fixture.operational_corpus_bundle
        cls.corpus_archive = export_operational_qualification_corpus_input_archive_v2(
            fixture.operational_corpus_bundle
        )
        fixture.tearDown()

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.root.chmod(0o700)
        self.publication_directory = self.root / "publication"
        self.publication_directory.mkdir(mode=0o700)
        self.input_directory = self.root / "review-input"
        self.input_directory.mkdir(mode=0o700)
        self.output_directory = self.root / "review-output"
        self.output_directory.mkdir(mode=0o700)

        candidate = self.base_review.candidate
        build = self.base_review.mac_build_review_bundle
        if build is None:
            raise AssertionError("Mac review fixture lacks its build review")
        report = self.base_review.qualification_report
        if report.lifecycle_report_digest is None:
            raise AssertionError("Mac review fixture lacks its lifecycle marker")
        archive_payload = b"exact synthetic Mac reviewer qualification archive"
        qualification = QualificationBundleArchiveV2(
            archive_bytes=archive_payload,
            archive_digest=sha256_digest(archive_payload),
            manifest_digest=fixture_digest("Mac-reviewer-archive-manifest"),
            bundle_kind=MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=len(archive_payload),
        )
        request = MacHostedLinuxVMQualificationRequestV2(
            profile_id=candidate.profile.profile_id,
            profile_version=candidate.profile.profile_version,
            operator_implementation_digest=fixture_digest("Mac-reviewer-operator"),
            expected_candidate_digest=candidate.candidate_digest,
            candidate_path=(self.root / "candidate-source.json").as_posix(),
            operational_corpus_input_archive_path=(
                self.root / "corpus-source.json"
            ).as_posix(),
            operational_corpus_input_archive_digest=self.corpus_archive.archive_digest,
            operational_corpus_digest=self.corpus_archive.corpus_digest,
            build_review_bundle_path=(
                self.root / "build-review-source.json"
            ).as_posix(),
            build_review_bundle_digest=build.bundle_digest,
            image_manifest_digest=candidate.image_manifest.manifest_digest,
            host_configuration_digest=candidate.host_configuration_digest,
            host_artifacts=operator_v2._host_artifacts(candidate),
            temporary_parent=candidate.host_configuration["temporary_parent"]["path"],
            publication_directory=self.publication_directory.as_posix(),
        ).with_digest()
        payloads = {
            "build-review.json": ("build-review-bundle", build.to_bytes()),
            "candidate.json": ("candidate", verifier_candidate_v2_bytes(candidate)),
            "operational-corpus-input-v2.json": (
                "operational-corpus-input",
                self.corpus_archive.archive_bytes,
            ),
            "qualification.tar": (
                "qualification-archive",
                qualification.archive_bytes,
            ),
            "request.json": ("request", request.to_bytes()),
        }
        artifacts = tuple(
            MacOSVMQualificationOutputArtifactV2(
                relative_path=name,
                role=role,
                payload_digest=sha256_digest(payload),
                size_bytes=len(payload),
            )
            for name, (role, payload) in sorted(payloads.items())
        )
        manifest = MacHostedLinuxVMQualificationOutputManifestV2(
            request_digest=request.request_digest,
            candidate_digest=candidate.candidate_digest,
            operator_implementation_digest=request.operator_implementation_digest,
            operational_corpus_input_archive_digest=self.corpus_archive.archive_digest,
            operational_corpus_digest=self.corpus_archive.corpus_digest,
            build_review_bundle_digest=build.bundle_digest,
            image_manifest_digest=candidate.image_manifest.manifest_digest,
            host_configuration_digest=candidate.host_configuration_digest,
            qualification_archive_digest=qualification.archive_digest,
            qualification_archive_manifest_digest=qualification.manifest_digest,
            qualification_report_digest=report.report_digest,
            lifecycle_report_digest=report.lifecycle_report_digest,
            artifacts=artifacts,
        ).with_digest()
        all_payloads = {**payloads, "manifest.json": (None, manifest.to_bytes())}
        member_digests = tuple(
            (name, sha256_digest(payload))
            for name, (_role, payload) in sorted(all_payloads.items())
        )
        self.operator_publication = MacHostedLinuxVMQualificationPublicationV2(
            manifest=manifest,
            request=request,
            candidate=candidate,
            corpus_archive=self.corpus_archive,
            corpus_bundle=self.operational_corpus_bundle,
            build_review_bundle=build,
            qualification_archive=qualification,
            qualification_report=report,
            member_digests=member_digests,
        )
        with mock.patch.object(
            deployment_review_v2,
            "_reviewed_mac_build_chain",
            return_value=self.chain,
        ):
            self.returned_review = replace(
                self.base_review,
                deployment_review_digest="",
                qualification_archive_digest=qualification.archive_digest,
                qualification_archive_manifest_digest=qualification.manifest_digest,
                mac_qualification_output_manifest=manifest.to_dict(),
            ).with_digest()
        runner_signing_evidence = self.base_review.mac_runner_signing_evidence
        if runner_signing_evidence is None:
            raise AssertionError("Mac review fixture lacks runner signing evidence")
        self.review_input = MacOSVMDeploymentReviewInputV3(
            candidate_digest=candidate.candidate_digest,
            qualification_output_manifest_digest=manifest.output_manifest_digest,
            reviewer_conclusion=self.base_review.reviewer_conclusion,
            reviewed_by=self.base_review.reviewed_by,
            reviewed_at=self.base_review.reviewed_at,
            reviewer_statement=self.base_review.reviewer_statement,
            host_runtime_closure_basis_evidence=(
                self.base_review.mac_host_runtime_closure_basis_evidence
            ),
            host_runtime_closure_evidence_digests=(
                self.base_review.mac_host_runtime_closure_evidence_digests
            ),
            runner_signing_evidence=runner_signing_evidence,
            build_provenance_basis_evidence=(
                self.base_review.mac_build_provenance_basis_evidence
            ),
            host_containment_evidence=(
                self.base_review.mac_host_containment_evidence
            ),
            host_environment_evidence_digest=(
                self.base_review.mac_host_environment_evidence_digest
            ),
            operator_installation_execution_evidence_digest=(
                self.base_review.mac_operator_installation_execution_evidence_digest
            ),
            evidence_storage_durability_custody_digest=(
                self.base_review.mac_evidence_storage_durability_custody_digest
            ),
            lifecycle_cleanup_recovery_evidence_digest=(
                self.base_review.mac_lifecycle_cleanup_recovery_evidence_digest
            ),
            operational_monitoring_plan_digest=(
                self.base_review.mac_operational_monitoring_plan_digest
            ),
            independent_build_replay_evidence_digests=(
                self.base_review.mac_independent_build_replay_evidence_digests
            ),
            independent_boot_replay_evidence_digests=(
                self.base_review.mac_independent_boot_replay_evidence_digests
            ),
            host_attestation_digest=self.base_review.host_attestation_digest,
        ).with_digest()

    def _acquire(self):
        with (
            mock.patch.object(
                review_v2,
                "acquire_macos_vm_qualification_publication_v2",
                return_value=self.operator_publication,
            ),
            mock.patch.object(review_v2, "_require_acquired_candidate_inputs"),
        ):
            return acquire_macos_vm_qualification_publication_for_review_v2(
                self.publication_directory
            )

    def _write_review_input(self) -> Path:
        path = self.input_directory / "review-input.json"
        path.write_bytes(self.review_input.to_bytes())
        path.chmod(0o400)
        return path

    def _add_darwin_acl(self, path: Path, entry: str) -> None:
        subprocess.run(
            ["/bin/chmod", "+a", entry, path.as_posix()],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(
            subprocess.run,
            ["/bin/chmod", "-RN", path.as_posix()],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def test_private_review_input_is_canonical_and_authority_inert(self) -> None:
        reparsed = parse_macos_vm_deployment_review_input_v3(
            self.review_input.to_bytes()
        )
        self.assertEqual(reparsed, self.review_input)
        self.assertEqual(
            reparsed.runner_signing_evidence,
            self.base_review.mac_runner_signing_evidence,
        )
        self.assertEqual(reparsed.authority_effect, "none")
        self.assertFalse(reparsed.qualification_created)
        with self.assertRaisesRegex(DigestValidationError, "does not match"):
            replace(self.review_input, review_input_digest="").to_bytes()
        with self.assertRaisesRegex(
            MacOSVMDeploymentReviewV2Error,
            "canonical JSON",
        ):
            parse_macos_vm_deployment_review_input_v3(
                self.review_input.to_bytes() + b"\n"
            )
        inexact = self.review_input.to_dict()
        inexact["unexpected"] = True
        with self.assertRaisesRegex(
            MacOSVMDeploymentReviewV2Error,
            "invalid or misbound",
        ):
            parse_macos_vm_deployment_review_input_v3(
                canonical_json_bytes(inexact)
            )
        missing_signing = self.review_input.to_dict()
        del missing_signing["runner_signing_evidence"]
        with self.assertRaisesRegex(
            MacOSVMDeploymentReviewV2Error,
            "invalid or misbound",
        ):
            parse_macos_vm_deployment_review_input_v3(
                canonical_json_bytes(missing_signing)
            )

        missing_operational = self.review_input.to_dict()
        del missing_operational["operational_monitoring_plan_digest"]
        with self.assertRaisesRegex(
            MacOSVMDeploymentReviewV2Error,
            "invalid or misbound",
        ):
            parse_macos_vm_deployment_review_input_v3(
                canonical_json_bytes(missing_operational)
            )

        retired_v2 = self.review_input.to_dict()
        retired_v2["record_type"] = (
            "proofgraph.macos-vm-deployment-review-input/2"
        )
        del retired_v2["host_containment_evidence"]
        retired_v2["review_input_digest"] = sha256_digest(
            canonical_json_bytes(
                {
                    key: value
                    for key, value in retired_v2.items()
                    if key != "review_input_digest"
                }
            )
        )
        with self.assertRaisesRegex(
            MacOSVMDeploymentReviewV2Error,
            "invalid or misbound",
        ):
            parse_macos_vm_deployment_review_input_v3(
                canonical_json_bytes(retired_v2)
            )

    def test_runner_signing_input_requires_distinct_external_evidence(self) -> None:
        signing = self.review_input.runner_signing_evidence
        with self.assertRaisesRegex(SchemaValidationError, "distinct"):
            MacRunnerSigningEvidenceV2(
                vm_runner_executable_digest=signing.vm_runner_executable_digest,
                code_signature_assessment_evidence_digest=(
                    signing.code_signature_assessment_evidence_digest
                ),
                entitlement_manifest_digest=(
                    signing.code_signature_assessment_evidence_digest
                ),
            )

    def test_operational_input_categories_require_distinct_evidence(self) -> None:
        with self.assertRaisesRegex(SchemaValidationError, "distinct"):
            replace(
                self.review_input,
                review_input_digest="",
                operational_monitoring_plan_digest=(
                    self.review_input.host_environment_evidence_digest
                ),
            )

    def test_official_review_rejects_evidence_reusing_embedded_build_digest(
        self,
    ) -> None:
        final_spec = next(
            item.canonical_record
            for item in self.operator_publication.build_review_bundle.blobs
            if item.role == "final-build-spec"
        )
        nested_digest = final_spec["init_build_contract"]["toolchain"][  # type: ignore[index]
            "tree_digest"
        ]
        changed_input = replace(
            self.review_input,
            review_input_digest="",
            host_environment_evidence_digest=nested_digest,
        ).with_digest()
        # The private input cannot know every nested candidate identity, but
        # the official publication review has the candidate and must reject it.
        with (
            mock.patch.object(
                review_v2,
                "acquire_macos_vm_qualification_publication_v2",
                return_value=self.operator_publication,
            ),
            mock.patch.object(review_v2, "_require_acquired_candidate_inputs"),
            mock.patch.object(
                deployment_review_v2,
                "import_mac_vm_qualification_bundle_archive_v2",
                return_value=SimpleNamespace(
                    report=self.operator_publication.qualification_report,
                    blobs=(),
                ),
            ),
            mock.patch.object(
                deployment_review_v2,
                "_require_candidate_qualification_alias_binding",
            ),
            mock.patch.object(
                deployment_review_v2,
                "_require_mac_operational_timeout_binding",
            ),
            mock.patch.object(
                deployment_review_v2,
                "_reviewed_mac_build_chain",
                return_value=self.chain,
            ),
            self.assertRaisesRegex(
                MacOSVMDeploymentReviewV2Error,
                "could not enter deployment review",
            ),
        ):
            review_macos_vm_qualification_publication_from_input_v3(
                self.publication_directory,
                changed_input,
            )

    def test_containment_input_must_name_the_same_candidate(self) -> None:
        changed_containment = replace(
            self.review_input.host_containment_evidence,
            containment_evidence_digest="",
            candidate_digest=fixture_digest("other-contained-Mac-candidate"),
        ).with_digest()
        with self.assertRaisesRegex(SchemaValidationError, "reviewer input candidate"):
            replace(
                self.review_input,
                review_input_digest="",
                host_containment_evidence=changed_containment,
            )

    def test_acquisition_rederives_every_retained_member(self) -> None:
        acquired = self._acquire()
        self.assertEqual(acquired.output_manifest, self.operator_publication.manifest)
        self.assertEqual(acquired.member_digests, self.operator_publication.member_digests)
        self.assertEqual(acquired.authority_effect, "none")
        self.assertFalse(acquired.deployment_review_created)

        changed = copy.copy(self.operator_publication)
        object.__setattr__(
            changed,
            "member_digests",
            self.operator_publication.member_digests[:-1],
        )
        with mock.patch.object(
            review_v2,
            "acquire_macos_vm_qualification_publication_v2",
            return_value=changed,
        ), mock.patch.object(
            review_v2,
            "_require_acquired_candidate_inputs",
        ), self.assertRaisesRegex(
            MacOSVMDeploymentReviewV2Error,
            "member identities",
        ):
            acquire_macos_vm_qualification_publication_for_review_v2(
                self.publication_directory
            )

    def test_review_passes_exact_acquired_objects_and_retains_manifest(self) -> None:
        with (
            mock.patch.object(
                review_v2,
                "acquire_macos_vm_qualification_publication_v2",
                side_effect=(self.operator_publication, self.operator_publication),
            ) as acquire,
            mock.patch.object(
                review_v2,
                "review_verifier_deployment_v4",
                return_value=self.returned_review,
            ) as generic_review,
            mock.patch.object(review_v2, "_require_acquired_candidate_inputs"),
        ):
            reviewed = review_macos_vm_qualification_publication_from_input_v3(
                self.publication_directory,
                self.review_input,
            )
        self.assertEqual(acquire.call_count, 2)
        self.assertIs(reviewed, self.returned_review)
        supplied = generic_review.call_args.kwargs
        self.assertIs(supplied["candidate"], self.operator_publication.candidate)
        self.assertIs(
            supplied["qualification_archive"],
            self.operator_publication.qualification_archive,
        )
        self.assertIs(
            supplied["mac_build_review_bundle"],
            self.operator_publication.build_review_bundle,
        )
        self.assertEqual(
            canonical_json_bytes(supplied["mac_qualification_output_manifest"]),
            self.operator_publication.manifest.to_bytes(),
        )
        self.assertIs(
            supplied["mac_runner_signing_evidence"],
            self.review_input.runner_signing_evidence,
        )
        self.assertEqual(
            supplied["mac_host_environment_evidence_digest"],
            self.review_input.host_environment_evidence_digest,
        )
        self.assertEqual(
            supplied["mac_operator_installation_execution_evidence_digest"],
            self.review_input.operator_installation_execution_evidence_digest,
        )
        self.assertEqual(
            supplied["mac_evidence_storage_durability_custody_digest"],
            self.review_input.evidence_storage_durability_custody_digest,
        )
        self.assertEqual(
            supplied["mac_lifecycle_cleanup_recovery_evidence_digest"],
            self.review_input.lifecycle_cleanup_recovery_evidence_digest,
        )
        self.assertEqual(
            supplied["mac_operational_monitoring_plan_digest"],
            self.review_input.operational_monitoring_plan_digest,
        )
        self.assertEqual(reviewed.authority_effect, "none")

    def test_review_rejects_input_substitution_and_final_publication_mutation(
        self,
    ) -> None:
        other_input = replace(
            self.review_input,
            review_input_digest="",
            qualification_output_manifest_digest=fixture_digest(
                "other-Mac-output-manifest"
            ),
        ).with_digest()
        with mock.patch.object(
            review_v2,
            "acquire_macos_vm_qualification_publication_v2",
            return_value=self.operator_publication,
        ), mock.patch.object(
            review_v2,
            "_require_acquired_candidate_inputs",
        ), self.assertRaisesRegex(
            MacOSVMDeploymentReviewV2Error,
            "another candidate, host configuration, or publication",
        ):
            review_macos_vm_qualification_publication_from_input_v3(
                self.publication_directory,
                other_input,
            )

        signing = self.review_input.runner_signing_evidence
        changed_signing_input = replace(
            self.review_input,
            review_input_digest="",
            runner_signing_evidence=replace(
                signing,
                code_signature_assessment_evidence_digest=fixture_digest(
                    "other-Mac-runner-signature-assessment"
                ),
            ),
        ).with_digest()
        with (
            mock.patch.object(
                review_v2,
                "acquire_macos_vm_qualification_publication_v2",
                return_value=self.operator_publication,
            ),
            mock.patch.object(
                review_v2,
                "review_verifier_deployment_v4",
                return_value=self.returned_review,
            ),
            mock.patch.object(review_v2, "_require_acquired_candidate_inputs"),
            self.assertRaisesRegex(
                MacOSVMDeploymentReviewV2Error,
                "discarded the runner signing evidence",
            ),
        ):
            review_macos_vm_qualification_publication_from_input_v3(
                self.publication_directory,
                changed_signing_input,
            )

        acquired = self._acquire()
        changed = copy.copy(acquired)
        object.__setattr__(changed, "member_digests", acquired.member_digests[:-1])
        with (
            mock.patch.object(
                review_v2,
                "acquire_macos_vm_qualification_publication_for_review_v2",
                side_effect=(acquired, changed),
            ),
            mock.patch.object(
                review_v2,
                "review_verifier_deployment_v4",
                return_value=self.returned_review,
            ),
            self.assertRaisesRegex(
                MacOSVMDeploymentReviewV2Error,
                "changed while review was recorded",
            ),
        ):
            review_macos_vm_qualification_publication_from_input_v3(
                self.publication_directory,
                self.review_input,
            )

    def test_cli_exclusively_writes_private_authority_inert_review(self) -> None:
        review_input_path = self._write_review_input()
        output = self.output_directory / "reviewed-deployment.json"
        stdout = _CapturedStdout()
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "review_macos_vm_qualification_publication_from_input_v3",
                return_value=self.returned_review,
            ),
            mock.patch.object(review_cli_v2.sys, "stdout", stdout),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            code = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(output.stat().st_mode & 0o777, 0o400)
        self.assertEqual(output.stat().st_nlink, 1)
        summary = __import__("json").loads(stdout.buffer.getvalue())
        self.assertEqual(summary["authority_effect"], "none")
        self.assertFalse(summary["approval_created"])
        self.assertLess(len(stdout.buffer.getvalue()), 4096)
        with mock.patch.object(
            deployment_review_v2,
            "_reviewed_mac_build_chain",
            return_value=self.chain,
        ):
            retained = read_reviewed_verifier_deployment_v4(output)
        self.assertEqual(retained, self.returned_review)
        self.assertEqual(
            canonical_json_bytes(retained.mac_qualification_output_manifest),
            self.operator_publication.manifest.to_bytes(),
        )

        original = output.read_bytes()
        stdout = _CapturedStdout()
        stderr = io.StringIO()
        with (
            mock.patch.object(review_cli_v2.sys, "stdout", stdout),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            second = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )
        self.assertEqual(second, 1)
        self.assertEqual(output.read_bytes(), original)

    def test_cli_precommit_failure_preserves_rejected_mode_0600_output(
        self,
    ) -> None:
        review_input_path = self._write_review_input()
        output = self.output_directory / "precommit-review.json"
        expected_payload = deployment_review_v2.reviewed_verifier_deployment_v4_bytes(
            self.returned_review
        )
        real_publish = publication_v2.publish_mode_gated_file_v2
        observed_precommit = False

        def publish_then_reject_precommit(**kwargs):
            def reject_precommit() -> None:
                nonlocal observed_precommit
                observed_precommit = True
                self.assertEqual(output.read_bytes(), expected_payload)
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
                with self.assertRaisesRegex(
                    deployment_review_v2.VerificationDeploymentReviewV2Error,
                    "not a committed private file",
                ):
                    read_reviewed_verifier_deployment_v4(output)
                raise RuntimeError("injected reviewer precommit rejection")

            self.assertNotIn("precommit_check", kwargs)
            return real_publish(**kwargs, precommit_check=reject_precommit)

        stdout = _CapturedStdout()
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "review_macos_vm_qualification_publication_from_input_v3",
                return_value=self.returned_review,
            ),
            mock.patch.object(
                deployment_review_v2,
                "publish_mode_gated_file_v2",
                side_effect=publish_then_reject_precommit,
            ),
            mock.patch.object(review_cli_v2.sys, "stdout", stdout),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            code = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )

        self.assertEqual(code, 1)
        self.assertTrue(observed_precommit)
        self.assertIn("mode-0600 incomplete target was preserved", stderr.getvalue())
        self.assertEqual(output.read_bytes(), expected_payload)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        before = output.stat()

        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "review_macos_vm_qualification_publication_from_input_v3",
                return_value=self.returned_review,
            ),
            mock.patch.object(review_cli_v2.sys, "stdout", _CapturedStdout()),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            second = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )
        after = output.stat()
        self.assertEqual(second, 1)
        self.assertIn("already exists", stderr.getvalue())
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
        self.assertEqual(output.read_bytes(), expected_payload)
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o600)

    def test_cli_postcommit_failure_preserves_replayable_mode_0400_output(
        self,
    ) -> None:
        review_input_path = self._write_review_input()
        output = self.output_directory / "ambiguous-review.json"
        expected_size = len(
            deployment_review_v2.reviewed_verifier_deployment_v4_bytes(
                self.returned_review
            )
        )
        real_sync = publication_v2.durable_sync_v2
        injected = False

        def fail_after_commit(descriptor: int) -> None:
            nonlocal injected
            metadata = os.fstat(descriptor)
            if (
                not injected
                and stat.S_ISREG(metadata.st_mode)
                and stat.S_IMODE(metadata.st_mode) == 0o400
                and metadata.st_size == expected_size
            ):
                injected = True
                raise OSError("injected reviewed-deployment postcommit sync failure")
            real_sync(descriptor)

        stdout = _CapturedStdout()
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "review_macos_vm_qualification_publication_from_input_v3",
                return_value=self.returned_review,
            ),
            mock.patch.object(
                publication_v2,
                "durable_sync_v2",
                side_effect=fail_after_commit,
            ),
            mock.patch.object(review_cli_v2.sys, "stdout", stdout),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            code = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )

        self.assertTrue(injected)
        self.assertEqual(code, 1)
        self.assertIn("commit outcome is ambiguous", stderr.getvalue())
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o400)
        self.assertEqual(output.stat().st_nlink, 1)
        with mock.patch.object(
            deployment_review_v2,
            "_reviewed_mac_build_chain",
            return_value=self.chain,
        ):
            retained = read_reviewed_verifier_deployment_v4(output)
        self.assertEqual(retained, self.returned_review)

    def test_reviewed_deployment_uses_new_v4_serialized_identity(self) -> None:
        self.assertEqual(
            self.returned_review.record_type,
            deployment_review_v2.REVIEWED_VERIFIER_DEPLOYMENT_V4_RECORD_TYPE,
        )
        historical = self.returned_review.to_dict()
        historical["record_type"] = "proofgraph.reviewed-verifier-deployment/3"
        with self.assertRaisesRegex(
            deployment_review_v2.VerificationDeploymentReviewV2Error,
            "malformed or misbound",
        ):
            deployment_review_v2.parse_reviewed_verifier_deployment_v4(
                canonical_json_bytes(historical)
            )

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin ACLs")
    def test_cli_rejects_named_acl_on_review_input(self) -> None:
        review_input_path = self._write_review_input()
        self._add_darwin_acl(review_input_path, "everyone allow read")
        output = self.output_directory / "named-acl-review.json"
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "review_macos_vm_qualification_publication_from_input_v3",
            ) as review,
            mock.patch.object(review_cli_v2.sys, "stdout", _CapturedStdout()),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            code = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("extended ACL", stderr.getvalue())
        review.assert_not_called()
        self.assertFalse(output.exists())

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin ACLs")
    def test_cli_rejects_inheritable_acl_on_output_parent(self) -> None:
        review_input_path = self._write_review_input()
        self._add_darwin_acl(
            self.output_directory,
            "everyone allow read,search,file_inherit,directory_inherit",
        )
        output = self.output_directory / "inherited-acl-review.json"
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "review_macos_vm_qualification_publication_from_input_v3",
            ) as review,
            mock.patch.object(review_cli_v2.sys, "stdout", _CapturedStdout()),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            code = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("extended ACL", stderr.getvalue())
        review.assert_not_called()
        self.assertFalse(output.exists())

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin ACLs")
    def test_reader_rejects_named_acl_on_committed_review(self) -> None:
        output = self.output_directory / "committed-review-with-acl.json"
        deployment_review_v2.write_reviewed_verifier_deployment_v4(
            output,
            self.returned_review,
        )
        self._add_darwin_acl(output, "everyone allow read")

        with self.assertRaisesRegex(
            deployment_review_v2.VerificationDeploymentReviewV2Error,
            "cannot be read safely",
        ):
            read_reviewed_verifier_deployment_v4(output)

    def test_inspector_reports_only_the_mac_completion_manifest(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        inspector_path = repository / "tools/inspect_proofgraph_verifier_v2.py"
        specification = importlib.util.spec_from_file_location(
            "proofgraph_test_mac_verifier_v2_inspector",
            inspector_path,
        )
        if specification is None or specification.loader is None:
            raise AssertionError("cannot load the V2 inspector")
        inspector = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(inspector)
        with mock.patch.object(
            inspector,
            "read_reviewed_verifier_deployment_v4",
            return_value=self.returned_review,
        ):
            summary = inspector._reviewed_deployment_summary(
                Path("/reviewed-mac-deployment.json")
            )
        self.assertIsNone(
            summary["native_qualification_output_manifest_digest"]
        )
        self.assertEqual(
            summary["mac_qualification_output_manifest_digest"],
            self.operator_publication.manifest.output_manifest_digest,
        )
        self.assertEqual(
            summary["artifact"],
            "proofgraph.reviewed-verifier-deployment-inspection/4",
        )
        self.assertEqual(
            summary["source_record_type"], self.returned_review.record_type
        )
        containment = summary["mac_host_containment_evidence"]
        self.assertEqual(
            containment["containment_evidence_digest"],
            self.returned_review.mac_host_containment_evidence_digest,
        )
        self.assertEqual(
            summary["mac_host_environment_evidence_digest"],
            self.returned_review.mac_host_environment_evidence_digest,
        )
        self.assertEqual(
            summary["mac_operational_monitoring_plan_digest"],
            self.returned_review.mac_operational_monitoring_plan_digest,
        )
        self.assertEqual(summary["authority_effect"], "none")

    def test_cli_rejects_output_parent_path_swap(self) -> None:
        review_input_path = self._write_review_input()
        output = self.output_directory / "reviewed-deployment.json"
        moved = self.root / "original-review-output"

        def swap_output_parent(*_args, **_kwargs):
            self.output_directory.rename(moved)
            self.output_directory.mkdir(mode=0o700)
            return self.returned_review

        stdout = _CapturedStdout()
        stderr = io.StringIO()
        with (
            mock.patch.object(
                review_cli_v2,
                "review_macos_vm_qualification_publication_from_input_v3",
                side_effect=swap_output_parent,
            ),
            mock.patch.object(review_cli_v2.sys, "stdout", stdout),
            mock.patch.object(review_cli_v2.sys, "stderr", stderr),
        ):
            code = review_cli_v2.main(
                [
                    "review-output",
                    self.publication_directory.as_posix(),
                    "--review-input",
                    review_input_path.as_posix(),
                    "--review-output",
                    output.as_posix(),
                ]
            )
        self.assertEqual(code, 1)
        self.assertFalse(output.exists())
        self.assertFalse((moved / output.name).exists())
        self.assertIn("boundary changed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
