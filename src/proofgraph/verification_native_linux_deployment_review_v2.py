"""Authority-inert review handoff for native Linux qualification output.

The live qualification operator deliberately stops at a manifest-complete
evidence publication.  This module is the separate reviewer-side boundary: it
acquires every retained member through the existing safe readers, replays the
complete publication before and after acquisition, and supplies the exact
content-bound objects to the external deployment-review constructor.

Reviewer conclusion, identity, time, and statement are always explicit caller
inputs.  This module cannot issue an approval, enable it in authority state, or
create a journal entry or claim-status change.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, ClassVar, Final

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import StrictModel
from .verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    NativePreControlRuntimeClosureReviewV2,
    ReviewedVerifierDeploymentV4,
    review_verifier_deployment_v4,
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
    import_operational_qualification_corpus_input_archive_v2,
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

NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_RECORD_TYPE: Final = (
    "proofgraph.native-linux-deployment-review-input/2"
)
MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES: Final = 4 * 1024 * 1024

_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_MAX_TEXT_BYTES: Final = 4096


class NativeLinuxDeploymentReviewV2Error(IntegrityError):
    """A completed native qualification publication could not enter review."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_text(value: object, *, field: str) -> None:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value.encode("utf-8")) > _MAX_TEXT_BYTES
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise _schema_error(field, "must be bounded, nonempty, and trimmed")


def _require_timestamp(value: object, *, field: str) -> None:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise _schema_error(field, "is invalid") from exc
    if parsed.tzinfo != timezone.utc:
        raise _schema_error(field, "must use UTC")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxDeploymentReviewInputV2(StrictModel):
    """Canonical private input carrying categorized external Linux evidence."""

    IDENTITY_FIELD: ClassVar[str] = "review_input_digest"

    schema_version: int = SCHEMA_VERSION
    review_input_digest: str = ""
    record_type: str = NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_RECORD_TYPE
    candidate_digest: str
    qualification_output_manifest_digest: str
    runtime_closure_review_digest: str
    reviewer_conclusion: DeploymentReviewConclusionV2
    reviewed_by: str
    reviewed_at: str
    reviewer_statement: str
    host_environment_evidence_digest: str
    operator_installation_execution_evidence_digest: str
    evidence_storage_durability_custody_digest: str
    lifecycle_cleanup_recovery_evidence_digest: str
    operational_monitoring_plan_digest: str
    host_attestation_digest: str | None = None
    completeness_is_external_reviewer_judgment: bool = True
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        reference_fields = (
            "candidate_digest",
            "qualification_output_manifest_digest",
            "runtime_closure_review_digest",
        )
        evidence_fields = (
            "host_environment_evidence_digest",
            "operator_installation_execution_evidence_digest",
            "evidence_storage_durability_custody_digest",
            "lifecycle_cleanup_recovery_evidence_digest",
            "operational_monitoring_plan_digest",
        )
        _require_digest(
            self.review_input_digest,
            field=f"{name}.review_input_digest",
            draft=True,
        )
        for field in (*reference_fields, *evidence_fields):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        if self.host_attestation_digest is not None:
            _require_digest(
                self.host_attestation_digest,
                field=f"{name}.host_attestation_digest",
            )
        _require_text(self.reviewed_by, field=f"{name}.reviewed_by")
        _require_timestamp(self.reviewed_at, field=f"{name}.reviewed_at")
        _require_text(self.reviewer_statement, field=f"{name}.reviewer_statement")
        references = tuple(getattr(self, field) for field in reference_fields)
        evidence = tuple(getattr(self, field) for field in evidence_fields)
        all_bound = (
            *references,
            *evidence,
            *((self.host_attestation_digest,) if self.host_attestation_digest else ()),
        )
        if len(set(all_bound)) != len(all_bound):
            raise _schema_error(
                name,
                "must bind distinct publication, categorized evidence, and "
                "optional host-attestation artifacts",
            )
        if (
            self.completeness_is_external_reviewer_judgment is not True
            or self.authority_effect != "none"
            or self.qualification_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
            or self.claim_status_modified
            or self.research_journal_modified
        ):
            raise _schema_error(name, "must remain an authority-inert reviewer input")

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES:
            raise SchemaValidationError(
                "native Linux deployment-review input exceeds its cap"
            )
        return payload


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native Linux deployment-review input key")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value) > 32:
        raise ValueError("native Linux deployment-review input integer is excessive")
    return int(value)


def _reject_json_value(value: str) -> float:
    raise ValueError(
        f"unsupported native Linux deployment-review JSON value {value!r}"
    )


def _require_json_bounds(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 1)]
    items = 0
    while stack:
        current, depth = stack.pop()
        if depth > 64:
            raise ValueError("native Linux deployment-review input nesting is excessive")
        if isinstance(current, dict):
            items += len(current)
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            items += len(current)
            stack.extend((item, depth + 1) for item in current)
        if items > 100_000:
            raise ValueError(
                "native Linux deployment-review input item count is excessive"
            )


def parse_native_linux_deployment_review_input_v2(
    payload: bytes,
) -> NativeLinuxDeploymentReviewInputV2:
    """Strictly parse one bounded canonical private reviewer-input record."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES
    ):
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment-review input is absent or excessive"
        )
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_json_object,
            parse_int=_bounded_int,
            parse_float=_reject_json_value,
            parse_constant=_reject_json_value,
        )
        _require_json_bounds(decoded)
    except (UnicodeError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment-review input is not strict bounded JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment-review input is not one canonical JSON object"
        )
    try:
        review_input = NativeLinuxDeploymentReviewInputV2.from_dict(decoded)
        review_input.require_valid_digest()
    except Exception as exc:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment-review input is invalid or misbound"
        ) from exc
    return review_input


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
    try:
        retained_corpus = import_operational_qualification_corpus_input_archive_v2(
            corpus
        ).corpus
    except Exception as exc:
        raise NativeLinuxDeploymentReviewV2Error(
            "retained operational corpus input is invalid"
        ) from exc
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
        or retained_corpus.validator_registry != candidate.validator_registry
        or retained_corpus.acceptance_policy != candidate.acceptance_policy
        or retained_corpus.reproducer_executable_bindings
        != candidate.reproducer_executable_bindings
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


def _categorized_evidence_digests(
    review_input: NativeLinuxDeploymentReviewInputV2,
) -> tuple[str, ...]:
    return (
        review_input.host_environment_evidence_digest,
        review_input.operator_installation_execution_evidence_digest,
        review_input.evidence_storage_durability_custody_digest,
        review_input.lifecycle_cleanup_recovery_evidence_digest,
        review_input.operational_monitoring_plan_digest,
    )


def _collect_digest_values(value: object, result: set[str]) -> None:
    if type(value) is str:
        try:
            validate_digest(value)
        except (TypeError, ValueError):
            return
        result.add(value)
    elif isinstance(value, dict):
        for item in value.values():
            _collect_digest_values(item, result)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_digest_values(item, result)


def _publication_bound_digests(
    acquired: NativeLinuxQualificationPublicationReviewInputV2,
) -> set[str]:
    """Return identities already consumed by publication or closure review."""

    result: set[str] = {
        acquired.operational_corpus_input_archive.archive_digest,
        acquired.operational_corpus_input_archive.corpus_digest,
        acquired.qualification_archive.archive_digest,
        acquired.qualification_archive.manifest_digest,
    }
    for record in (
        acquired.output_manifest,
        acquired.request,
        acquired.runtime_closure_review,
        acquired.candidate,
        acquired.qualification_report,
    ):
        _collect_digest_values(record.to_dict(), result)
    return result


def _require_review_input_publication_binding(
    acquired: NativeLinuxQualificationPublicationReviewInputV2,
    review_input: NativeLinuxDeploymentReviewInputV2,
) -> None:
    if (
        review_input.candidate_digest != acquired.candidate.candidate_digest
        or review_input.qualification_output_manifest_digest
        != acquired.output_manifest.output_manifest_digest
        or review_input.runtime_closure_review_digest
        != acquired.runtime_closure_review.runtime_closure_review_digest
    ):
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment reviewer input names another candidate, "
            "publication, or runtime-closure review"
        )
    external = set(_categorized_evidence_digests(review_input))
    if review_input.host_attestation_digest is not None:
        external.add(review_input.host_attestation_digest)
    if external.intersection(_publication_bound_digests(acquired)):
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux categorized evidence must not reuse publication or "
            "runtime-closure evidence artifacts"
        )


def _review_acquired_publication(
    acquired: NativeLinuxQualificationPublicationReviewInputV2,
    review_input: NativeLinuxDeploymentReviewInputV2,
) -> ReviewedVerifierDeploymentV4:
    _require_review_input_publication_binding(acquired, review_input)
    try:
        review = review_verifier_deployment_v4(
            candidate=acquired.candidate,
            qualification_archive=acquired.qualification_archive,
            reviewer_conclusion=review_input.reviewer_conclusion,
            reviewed_by=review_input.reviewed_by,
            reviewed_at=review_input.reviewed_at,
            reviewer_statement=review_input.reviewer_statement,
            native_qualification_output_manifest=(
                acquired.output_manifest.to_dict()
            ),
            native_runtime_closure_review=acquired.runtime_closure_review,
            native_host_environment_evidence_digest=(
                review_input.host_environment_evidence_digest
            ),
            native_operator_installation_execution_evidence_digest=(
                review_input.operator_installation_execution_evidence_digest
            ),
            native_evidence_storage_durability_custody_digest=(
                review_input.evidence_storage_durability_custody_digest
            ),
            native_lifecycle_cleanup_recovery_evidence_digest=(
                review_input.lifecycle_cleanup_recovery_evidence_digest
            ),
            native_operational_monitoring_plan_digest=(
                review_input.operational_monitoring_plan_digest
            ),
            host_attestation_digest=review_input.host_attestation_digest,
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
            "native_host_environment_evidence_digest": (
                review_input.host_environment_evidence_digest
            ),
            "native_operator_installation_execution_evidence_digest": (
                review_input.operator_installation_execution_evidence_digest
            ),
            "native_evidence_storage_durability_custody_digest": (
                review_input.evidence_storage_durability_custody_digest
            ),
            "native_lifecycle_cleanup_recovery_evidence_digest": (
                review_input.lifecycle_cleanup_recovery_evidence_digest
            ),
            "native_operational_monitoring_plan_digest": (
                review_input.operational_monitoring_plan_digest
            ),
            "host_attestation_digest": review_input.host_attestation_digest,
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
        retained_expected = tuple(
            sorted(
                {
                    *acquired.runtime_closure_review.external_closure_evidence_digests,
                    *_categorized_evidence_digests(review_input),
                    *(
                        (review_input.host_attestation_digest,)
                        if review_input.host_attestation_digest is not None
                        else ()
                    ),
                }
            )
        )
        if review.retained_external_evidence_digests != retained_expected:
            raise NativeLinuxDeploymentReviewV2Error(
                "reviewed deployment discarded or double-counted external evidence"
            )
        final = verify_native_linux_qualification_output_v2(
            acquired.publication_directory
        )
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


def _require_exact_review_input(
    review_input: NativeLinuxDeploymentReviewInputV2,
) -> NativeLinuxDeploymentReviewInputV2:
    if type(review_input) is not NativeLinuxDeploymentReviewInputV2:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment review requires an exact reviewer-input record"
        )
    try:
        review_input.require_valid_digest()
        reparsed = parse_native_linux_deployment_review_input_v2(
            review_input.to_bytes()
        )
    except Exception as exc:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment reviewer-input record is invalid or mutated"
        ) from exc
    if reparsed != review_input:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment reviewer-input record is not canonical"
        )
    return reparsed


def review_native_linux_qualification_publication_from_input_v2(
    publication_directory: Path,
    review_input: NativeLinuxDeploymentReviewInputV2,
) -> ReviewedVerifierDeploymentV4:
    """Apply one exact canonical external-review input to one publication."""

    exact_input = _require_exact_review_input(review_input)
    acquired = acquire_native_linux_qualification_publication_v2(
        publication_directory
    )
    return _review_acquired_publication(acquired, exact_input)


def review_native_linux_qualification_publication_v2(
    publication_directory: Path,
    *,
    reviewer_conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
    host_environment_evidence_digest: str,
    operator_installation_execution_evidence_digest: str,
    evidence_storage_durability_custody_digest: str,
    lifecycle_cleanup_recovery_evidence_digest: str,
    operational_monitoring_plan_digest: str,
    host_attestation_digest: str | None = None,
) -> ReviewedVerifierDeploymentV4:
    """Compatibility API requiring every baseline evidence category."""

    acquired = acquire_native_linux_qualification_publication_v2(
        publication_directory
    )
    try:
        review_input = NativeLinuxDeploymentReviewInputV2(
            candidate_digest=acquired.candidate.candidate_digest,
            qualification_output_manifest_digest=(
                acquired.output_manifest.output_manifest_digest
            ),
            runtime_closure_review_digest=(
                acquired.runtime_closure_review.runtime_closure_review_digest
            ),
            reviewer_conclusion=reviewer_conclusion,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement=reviewer_statement,
            host_environment_evidence_digest=host_environment_evidence_digest,
            operator_installation_execution_evidence_digest=(
                operator_installation_execution_evidence_digest
            ),
            evidence_storage_durability_custody_digest=(
                evidence_storage_durability_custody_digest
            ),
            lifecycle_cleanup_recovery_evidence_digest=(
                lifecycle_cleanup_recovery_evidence_digest
            ),
            operational_monitoring_plan_digest=operational_monitoring_plan_digest,
            host_attestation_digest=host_attestation_digest,
        ).with_digest()
        exact_input = _require_exact_review_input(review_input)
    except NativeLinuxDeploymentReviewV2Error:
        raise
    except Exception as exc:
        raise NativeLinuxDeploymentReviewV2Error(
            "native Linux deployment reviewer input is invalid or incomplete"
        ) from exc
    return _review_acquired_publication(acquired, exact_input)


__all__ = [
    "MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES",
    "NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_RECORD_TYPE",
    "NativeLinuxDeploymentReviewInputV2",
    "NativeLinuxDeploymentReviewV2Error",
    "NativeLinuxQualificationPublicationReviewInputV2",
    "acquire_native_linux_qualification_publication_v2",
    "parse_native_linux_deployment_review_input_v2",
    "review_native_linux_qualification_publication_from_input_v2",
    "review_native_linux_qualification_publication_v2",
]
