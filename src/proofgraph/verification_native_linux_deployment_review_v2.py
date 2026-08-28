"""Authority-inert review handoff for native Linux qualification output.

The live qualification operator deliberately stops at a manifest-complete
evidence publication.  This module is the separate reviewer-side boundary: it
acquires every retained member through the existing safe readers, replays the
complete publication before and after acquisition, and supplies the exact
content-bound objects to the external deployment-review constructor.

Reviewer conclusion, identity, time, and statement are always explicit caller
inputs.  This module cannot issue a qualification, approval, activation,
authority-state update, journal entry, or claim-status change.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from .canonical import canonical_json_bytes, sha256_digest
from .errors import IntegrityError
from .verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    NativePreControlRuntimeClosureReviewV2,
    ReviewedVerifierDeploymentV3,
    review_verifier_deployment_v3,
)
from .verification_deployment_v2 import (
    NativeLinuxVerifierCandidateV2,
    read_verifier_candidate_v2,
    verifier_candidate_v2_bytes,
)
from .verification_native_linux_operator_v2 import (
    NativeLinuxQualificationOutputManifestV2,
    NativeLinuxQualificationRequestV2,
    native_linux_qualification_request_v2_bytes,
    native_runtime_closure_review_v2_bytes,
    read_native_linux_qualification_request_v2,
    read_native_runtime_closure_review_v2,
    verify_native_linux_qualification_output_v2,
)
from .verification_operational_qualification_v2 import (
    OperationalQualificationCorpusInputArchiveV2,
    read_operational_qualification_corpus_input_archive_v2,
)
from .verification_qualification_archive_v2 import (
    LINUX_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
    import_linux_qualification_bundle_archive_v2,
    read_qualification_bundle_archive_v2,
)
from .verification_qualification_v2 import (
    VerificationQualificationReportV2,
    review_qualification_bundle_v2,
)


_REQUEST_FILE: Final = "request.json"
_CLOSURE_REVIEW_FILE: Final = "runtime-closure-review.json"
_CORPUS_ARCHIVE_FILE: Final = "operational-corpus-input-v2.json"
_CANDIDATE_FILE: Final = "candidate.json"
_QUALIFICATION_ARCHIVE_FILE: Final = "qualification.tar"


class NativeLinuxDeploymentReviewV2Error(IntegrityError):
    """A completed native qualification publication could not enter review."""


@dataclass(frozen=True, slots=True)
class NativeLinuxQualificationPublicationReviewInputV2:
    """One fully replayed, still authority-inert publication snapshot.

    This is reviewer input, not an authority capability.  It is constructed by
    the acquisition API and cannot be supplied to the deployment-review API.
    """

    publication_directory: Path
    output_manifest: NativeLinuxQualificationOutputManifestV2
    request: NativeLinuxQualificationRequestV2
    runtime_closure_review: NativePreControlRuntimeClosureReviewV2
    operational_corpus_input_archive: OperationalQualificationCorpusInputArchiveV2
    candidate: NativeLinuxVerifierCandidateV2
    qualification_archive: QualificationBundleArchiveV2
    qualification_report: VerificationQualificationReportV2
    authority_effect: str = "none"
    qualification_created: bool = False
    deployment_review_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.publication_directory) is not type(Path())
            or not self.publication_directory.is_absolute()
            or type(self.output_manifest)
            is not NativeLinuxQualificationOutputManifestV2
            or type(self.request) is not NativeLinuxQualificationRequestV2
            or type(self.runtime_closure_review)
            is not NativePreControlRuntimeClosureReviewV2
            or type(self.operational_corpus_input_archive)
            is not OperationalQualificationCorpusInputArchiveV2
            or type(self.candidate) is not NativeLinuxVerifierCandidateV2
            or type(self.qualification_archive)
            is not QualificationBundleArchiveV2
            or type(self.qualification_report)
            is not VerificationQualificationReportV2
        ):
            raise NativeLinuxDeploymentReviewV2Error(
                "qualification publication review input has an inexact type"
            )
        if (
            self.authority_effect != "none"
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
            or self.claim_status_modified
            or self.research_journal_modified
        ):
            raise NativeLinuxDeploymentReviewV2Error(
                "qualification publication review input must remain authority-inert"
            )
        _require_acquired_bindings(
            manifest=self.output_manifest,
            request=self.request,
            closure=self.runtime_closure_review,
            corpus=self.operational_corpus_input_archive,
            candidate=self.candidate,
            qualification=self.qualification_archive,
            report=self.qualification_report,
        )


def _artifact_payloads(
    *,
    request: NativeLinuxQualificationRequestV2,
    closure: NativePreControlRuntimeClosureReviewV2,
    corpus: OperationalQualificationCorpusInputArchiveV2,
    candidate: NativeLinuxVerifierCandidateV2,
    qualification: QualificationBundleArchiveV2,
) -> dict[str, tuple[str, bytes]]:
    return {
        _REQUEST_FILE: (
            "request",
            native_linux_qualification_request_v2_bytes(request),
        ),
        _CLOSURE_REVIEW_FILE: (
            "runtime-closure-review",
            native_runtime_closure_review_v2_bytes(closure),
        ),
        _CORPUS_ARCHIVE_FILE: (
            "operational-corpus-input",
            corpus.archive_bytes,
        ),
        _CANDIDATE_FILE: ("candidate", verifier_candidate_v2_bytes(candidate)),
        _QUALIFICATION_ARCHIVE_FILE: (
            "qualification-archive",
            qualification.archive_bytes,
        ),
    }


def _require_acquired_bindings(
    *,
    manifest: NativeLinuxQualificationOutputManifestV2,
    request: NativeLinuxQualificationRequestV2,
    closure: NativePreControlRuntimeClosureReviewV2,
    corpus: OperationalQualificationCorpusInputArchiveV2,
    candidate: NativeLinuxVerifierCandidateV2,
    qualification: QualificationBundleArchiveV2,
    report: VerificationQualificationReportV2,
) -> None:
    if candidate != closure.candidate:
        raise NativeLinuxDeploymentReviewV2Error(
            "retained candidate differs from the reviewed runtime closure"
        )
    expected = {
        "request_digest": request.request_digest,
        "candidate_digest": candidate.candidate_digest,
        "operator_implementation_digest": request.operator_implementation_digest,
        "runtime_closure_review_digest": closure.runtime_closure_review_digest,
        "operational_corpus_input_archive_digest": corpus.archive_digest,
        "operational_corpus_digest": corpus.corpus_digest,
        "qualification_archive_digest": qualification.archive_digest,
        "qualification_archive_manifest_digest": qualification.manifest_digest,
        "qualification_report_digest": report.report_digest,
        "execution_roots": request.execution_roots,
        "qualification_root": request.qualification_root,
    }
    for field, wanted in expected.items():
        if getattr(manifest, field) != wanted:
            raise NativeLinuxDeploymentReviewV2Error(
                f"qualification output manifest {field} differs from acquired evidence"
            )
    request_expected = {
        "expected_candidate_digest": candidate.candidate_digest,
        "runtime_closure_review_digest": closure.runtime_closure_review_digest,
        "operational_corpus_input_archive_digest": corpus.archive_digest,
        "operational_corpus_digest": corpus.corpus_digest,
    }
    for field, wanted in request_expected.items():
        if getattr(request, field) != wanted:
            raise NativeLinuxDeploymentReviewV2Error(
                f"qualification request {field} differs from acquired evidence"
            )
    candidate_roots = tuple(
        sorted(
            item["path"]
            for item in candidate.deployment_configuration.configuration[
                "execution_roots"
            ]
        )
    )
    qualification_root = PurePosixPath(request.qualification_root)
    if request.execution_roots != candidate_roots or not any(
        PurePosixPath(root) in qualification_root.parents
        for root in candidate_roots
    ):
        raise NativeLinuxDeploymentReviewV2Error(
            "qualification request roots differ from the exact candidate"
        )
    report_expected = {
        "profile_digest": candidate.profile.profile_digest,
        "deployment_configuration_digest": (
            candidate.deployment_configuration_digest
        ),
        "environment_manifest_digest": (
            candidate.environment_manifest.environment_manifest_digest
        ),
        "toolchain_manifest_digest": (
            candidate.environment_manifest.toolchain_manifest_digest
        ),
        "operational_corpus_digest": candidate.operational_corpus_digest,
    }
    for field, wanted in report_expected.items():
        if getattr(report, field) != wanted:
            raise NativeLinuxDeploymentReviewV2Error(
                f"qualification report {field} differs from the candidate"
            )
    if (
        corpus.corpus_digest != candidate.operational_corpus_digest
        or qualification.bundle_kind != LINUX_QUALIFICATION_BUNDLE_KIND_V2
    ):
        raise NativeLinuxDeploymentReviewV2Error(
            "qualification corpus or archive kind differs from the native candidate"
        )
    payloads = _artifact_payloads(
        request=request,
        closure=closure,
        corpus=corpus,
        candidate=candidate,
        qualification=qualification,
    )
    artifacts = {item.relative_path: item for item in manifest.artifacts}
    if set(artifacts) != set(payloads):
        raise NativeLinuxDeploymentReviewV2Error(
            "qualification output artifact inventory differs from acquired evidence"
        )
    for path, (role, payload) in payloads.items():
        artifact = artifacts[path]
        if (
            artifact.role != role
            or artifact.payload_digest != sha256_digest(payload)
            or artifact.size_bytes != len(payload)
            or artifact.mode != 0o400
        ):
            raise NativeLinuxDeploymentReviewV2Error(
                f"qualification output artifact {path!r} differs from acquired evidence"
            )


def acquire_native_linux_qualification_publication_v2(
    publication_directory: Path,
) -> NativeLinuxQualificationPublicationReviewInputV2:
    """Acquire all exact publication members between two complete replays."""

    try:
        before = verify_native_linux_qualification_output_v2(publication_directory)
        request = read_native_linux_qualification_request_v2(
            publication_directory / _REQUEST_FILE
        )
        closure = read_native_runtime_closure_review_v2(
            publication_directory / _CLOSURE_REVIEW_FILE
        )
        corpus = read_operational_qualification_corpus_input_archive_v2(
            publication_directory / _CORPUS_ARCHIVE_FILE
        )
        candidate = read_verifier_candidate_v2(
            publication_directory / _CANDIDATE_FILE
        )
        if type(candidate) is not NativeLinuxVerifierCandidateV2:
            raise NativeLinuxDeploymentReviewV2Error(
                "qualification publication candidate is not exact native Linux V2"
            )
        qualification = read_qualification_bundle_archive_v2(
            publication_directory / _QUALIFICATION_ARCHIVE_FILE
        )
        bundle = import_linux_qualification_bundle_archive_v2(qualification)
        report = review_qualification_bundle_v2(bundle)
        _require_acquired_bindings(
            manifest=before,
            request=request,
            closure=closure,
            corpus=corpus,
            candidate=candidate,
            qualification=qualification,
            report=report,
        )
        after = verify_native_linux_qualification_output_v2(publication_directory)
        if after != before:
            raise NativeLinuxDeploymentReviewV2Error(
                "qualification publication changed across reviewer acquisition"
            )
        return NativeLinuxQualificationPublicationReviewInputV2(
            publication_directory=publication_directory,
            output_manifest=before,
            request=request,
            runtime_closure_review=closure,
            operational_corpus_input_archive=corpus,
            candidate=candidate,
            qualification_archive=qualification,
            qualification_report=report,
        )
    except NativeLinuxDeploymentReviewV2Error:
        raise
    except Exception as exc:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux qualification publication acquisition failed closed"
        ) from exc


def review_native_linux_qualification_publication_v2(
    publication_directory: Path,
    *,
    reviewer_conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
) -> ReviewedVerifierDeploymentV3:
    """Record an explicit external review of one exact completed publication."""

    acquired = acquire_native_linux_qualification_publication_v2(
        publication_directory
    )
    try:
        review = review_verifier_deployment_v3(
            candidate=acquired.candidate,
            qualification_archive=acquired.qualification_archive,
            reviewer_conclusion=reviewer_conclusion,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement=reviewer_statement,
            native_qualification_output_manifest=(
                acquired.output_manifest.to_dict()
            ),
            native_runtime_closure_review=acquired.runtime_closure_review,
        )
        expected = {
            "candidate_digest": acquired.output_manifest.candidate_digest,
            "qualification_archive_digest": (
                acquired.output_manifest.qualification_archive_digest
            ),
            "qualification_archive_manifest_digest": (
                acquired.output_manifest.qualification_archive_manifest_digest
            ),
            "qualification_report_digest": (
                acquired.output_manifest.qualification_report_digest
            ),
            "operational_corpus_digest": (
                acquired.output_manifest.operational_corpus_digest
            ),
            "runtime_closure_digest": (
                acquired.output_manifest.runtime_closure_review_digest
            ),
        }
        for field, wanted in expected.items():
            if getattr(review, field) != wanted:
                raise NativeLinuxDeploymentReviewV2Error(
                    f"reviewed deployment {field} discarded publication evidence"
                )
        if canonical_json_bytes(
            review.native_qualification_output_manifest
        ) != canonical_json_bytes(acquired.output_manifest.to_dict()):
            raise NativeLinuxDeploymentReviewV2Error(
                "reviewed deployment discarded the completion manifest"
            )
        final = verify_native_linux_qualification_output_v2(publication_directory)
        if final != acquired.output_manifest:
            raise NativeLinuxDeploymentReviewV2Error(
                "qualification publication changed while its review was recorded"
            )
        return review
    except NativeLinuxDeploymentReviewV2Error:
        raise
    except Exception as exc:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux qualification publication could not enter deployment review"
        ) from exc


__all__ = [
    "NativeLinuxDeploymentReviewV2Error",
    "NativeLinuxQualificationPublicationReviewInputV2",
    "acquire_native_linux_qualification_publication_v2",
    "review_native_linux_qualification_publication_v2",
]
