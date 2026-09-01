"""Authority-inert review handoff for completed Mac VM qualification output.

The live operator publishes evidence but does not review or authorize it.  This
module is the reviewer-side boundary: it acquires one exact completed
publication, independently re-derives its retained member bindings, supplies
the acquired completion manifest to the generic deployment-review record, and
reacquires the publication after record construction.  External host closure,
runner signing/entitlements, build provenance/replay, boot replay, attestation,
and reviewer judgment remain explicit inputs.  No function here approves,
activates, or changes authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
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
    MacBuildProvenanceBasisEvidenceV2,
    MacHostContainmentEvidenceV2,
    MacHostRuntimeClosureBasisEvidenceV2,
    MacRunnerSigningEvidenceV2,
    ReviewedVerifierDeploymentV4,
    review_verifier_deployment_v4,
)
from .verification_deployment_v2 import (
    MacHostedLinuxVMVerifierCandidateV2,
    verifier_candidate_v2_bytes,
)
from .verification_macos_vm_operator_v2 import (
    MacHostedLinuxVMQualificationOutputManifestV2,
    MacHostedLinuxVMQualificationPublicationV2,
    MacHostedLinuxVMQualificationRequestV2,
    acquire_macos_vm_qualification_publication_v2,
)
from .verification_operational_qualification_v2 import (
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusInputArchiveV2,
)
from .verification_qualification_archive_v2 import QualificationBundleArchiveV2
from .verification_vm_qualification_v2 import (
    MacHostedLinuxVMQualificationReportV2,
)
from .verifier_vm_image_build_v2 import LinuxVerifierVMBuildReviewBundleV2


MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_RECORD_TYPE: Final = (
    "proofgraph.macos-vm-deployment-review-input/3"
)
MAX_MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_BYTES: Final = 4 * 1024 * 1024

_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_MAX_TEXT_BYTES: Final = 4096


class MacOSVMDeploymentReviewV2Error(IntegrityError):
    """A completed Mac VM publication could not safely enter review."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_digest_tuple(
    values: object,
    *,
    field: str,
    nonempty: bool,
) -> None:
    if (
        type(values) is not tuple
        or (nonempty and not values)
        or tuple(sorted(set(values))) != values
    ):
        raise _schema_error(field, "must be a sorted unique digest array")
    for value in values:
        _require_digest(value, field=field)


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
class MacOSVMDeploymentReviewInputV3(StrictModel):
    """Canonical private input carrying explicit external review evidence."""

    IDENTITY_FIELD: ClassVar[str] = "review_input_digest"

    schema_version: int = SCHEMA_VERSION
    review_input_digest: str = ""
    record_type: str = MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_RECORD_TYPE
    candidate_digest: str
    qualification_output_manifest_digest: str
    reviewer_conclusion: DeploymentReviewConclusionV2
    reviewed_by: str
    reviewed_at: str
    reviewer_statement: str
    host_runtime_closure_basis_evidence: tuple[
        MacHostRuntimeClosureBasisEvidenceV2, ...
    ]
    host_runtime_closure_evidence_digests: tuple[str, ...]
    runner_signing_evidence: MacRunnerSigningEvidenceV2
    build_provenance_basis_evidence: tuple[
        MacBuildProvenanceBasisEvidenceV2, ...
    ]
    host_containment_evidence: MacHostContainmentEvidenceV2
    host_environment_evidence_digest: str
    operator_installation_execution_evidence_digest: str
    evidence_storage_durability_custody_digest: str
    lifecycle_cleanup_recovery_evidence_digest: str
    operational_monitoring_plan_digest: str
    independent_build_replay_evidence_digests: tuple[str, ...] = ()
    independent_boot_replay_evidence_digests: tuple[str, ...] = ()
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
        if self.record_type != MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V3 type")
        for field in (
            "review_input_digest",
            "candidate_digest",
            "qualification_output_manifest_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "review_input_digest",
            )
        _require_text(self.reviewed_by, field=f"{name}.reviewed_by")
        _require_timestamp(self.reviewed_at, field=f"{name}.reviewed_at")
        _require_text(self.reviewer_statement, field=f"{name}.reviewer_statement")
        if (
            type(self.host_runtime_closure_basis_evidence) is not tuple
            or not self.host_runtime_closure_basis_evidence
            or any(
                type(item) is not MacHostRuntimeClosureBasisEvidenceV2
                for item in self.host_runtime_closure_basis_evidence
            )
        ):
            raise _schema_error(
                f"{name}.host_runtime_closure_basis_evidence",
                "must retain exact external closure basis records",
            )
        if tuple(
            item.basis.value for item in self.host_runtime_closure_basis_evidence
        ) != tuple(
            sorted(
                {
                    item.basis.value
                    for item in self.host_runtime_closure_basis_evidence
                }
            )
        ):
            raise _schema_error(
                f"{name}.host_runtime_closure_basis_evidence",
                "must be basis-sorted without duplicates",
            )
        if type(self.host_containment_evidence) is not MacHostContainmentEvidenceV2:
            raise _schema_error(
                f"{name}.host_containment_evidence",
                "must retain exact credential and filesystem custody evidence",
            )
        self.host_containment_evidence.require_valid_digest()
        if self.host_containment_evidence.candidate_digest != self.candidate_digest:
            raise _schema_error(
                f"{name}.host_containment_evidence.candidate_digest",
                "differs from the reviewer input candidate",
            )
        operational_fields = (
            "host_environment_evidence_digest",
            "operator_installation_execution_evidence_digest",
            "evidence_storage_durability_custody_digest",
            "lifecycle_cleanup_recovery_evidence_digest",
            "operational_monitoring_plan_digest",
        )
        operational_evidence = tuple(
            getattr(self, field) for field in operational_fields
        )
        for field, value in zip(
            operational_fields,
            operational_evidence,
            strict=True,
        ):
            _require_digest(value, field=f"{name}.{field}")
        if len(set(operational_evidence)) != len(operational_evidence):
            raise _schema_error(
                name,
                "operational evidence categories must use distinct artifacts",
            )
        if type(self.runner_signing_evidence) is not MacRunnerSigningEvidenceV2:
            raise _schema_error(
                f"{name}.runner_signing_evidence",
                "must retain exact external signing and entitlement evidence",
            )
        if (
            type(self.build_provenance_basis_evidence) is not tuple
            or not self.build_provenance_basis_evidence
            or any(
                type(item) is not MacBuildProvenanceBasisEvidenceV2
                for item in self.build_provenance_basis_evidence
            )
        ):
            raise _schema_error(
                f"{name}.build_provenance_basis_evidence",
                "must retain exact external build-provenance records",
            )
        if tuple(
            item.basis.value for item in self.build_provenance_basis_evidence
        ) != tuple(
            sorted(
                {
                    item.basis.value
                    for item in self.build_provenance_basis_evidence
                }
            )
        ):
            raise _schema_error(
                f"{name}.build_provenance_basis_evidence",
                "must be basis-sorted without duplicates",
            )
        for field, nonempty in (
            ("host_runtime_closure_evidence_digests", True),
            ("independent_build_replay_evidence_digests", False),
            ("independent_boot_replay_evidence_digests", False),
        ):
            _require_digest_tuple(
                getattr(self, field),
                field=f"{name}.{field}",
                nonempty=nonempty,
            )
        if self.host_attestation_digest is not None:
            _require_digest(
                self.host_attestation_digest,
                field=f"{name}.host_attestation_digest",
            )
        containment_evidence = {
            self.host_containment_evidence.containment_evidence_digest,
            self.host_containment_evidence.service_credential_custody_evidence_digest,
            self.host_containment_evidence.same_uid_process_isolation_evidence_digest,
            self.host_containment_evidence.private_apfs_storage_custody_evidence_digest,
            self.host_containment_evidence.artifact_parent_chain_custody_evidence_digest,
        }
        host_basis_evidence = {
            item.closure_manifest_digest
            for item in self.host_runtime_closure_basis_evidence
        }
        signing_evidence = {
            self.runner_signing_evidence.code_signature_assessment_evidence_digest,
            self.runner_signing_evidence.entitlement_manifest_digest,
        }
        provenance_evidence = {
            digest
            for item in self.build_provenance_basis_evidence
            for digest in (
                item.provenance_manifest_digest,
                item.direct_binary_recipe_review_digest,
            )
        }
        evidence_groups = (
            set(self.host_runtime_closure_evidence_digests),
            host_basis_evidence,
            containment_evidence,
            set(operational_evidence),
            (
                {self.host_attestation_digest}
                if self.host_attestation_digest is not None
                else set()
            ),
            signing_evidence,
            provenance_evidence,
            set(self.independent_build_replay_evidence_digests),
            set(self.independent_boot_replay_evidence_digests),
        )
        if (
            len(containment_evidence) != 5
            or len(provenance_evidence)
            != 2 * len(self.build_provenance_basis_evidence)
            or any(
                left.intersection(right)
                for index, left in enumerate(evidence_groups)
                for right in evidence_groups[index + 1 :]
            )
        ):
            raise _schema_error(
                name,
                "closure, containment, operational, attestation, signing, "
                "provenance, and replay evidence must use distinct artifacts",
            )
        reference_digests = {
            self.candidate_digest,
            self.qualification_output_manifest_digest,
            self.host_containment_evidence.candidate_digest,
            self.host_containment_evidence.host_configuration_digest,
            self.runner_signing_evidence.vm_runner_executable_digest,
        }
        if any(group.intersection(reference_digests) for group in evidence_groups):
            raise _schema_error(
                name,
                "external reviewer evidence cannot reuse a candidate, host, "
                "publication, or runner identity",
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
        if len(payload) > MAX_MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_BYTES:
            raise SchemaValidationError("Mac VM deployment-review input exceeds its cap")
        return payload


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate Mac deployment-review input key")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value) > 32:
        raise ValueError("Mac deployment-review input integer is excessive")
    return int(value)


def _reject_json_value(value: str) -> float:
    raise ValueError(f"unsupported Mac deployment-review JSON value {value!r}")


def _require_json_bounds(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 1)]
    items = 0
    while stack:
        current, depth = stack.pop()
        if depth > 64:
            raise ValueError("Mac deployment-review input nesting is excessive")
        if isinstance(current, dict):
            items += len(current)
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            items += len(current)
            stack.extend((item, depth + 1) for item in current)
        if items > 100_000:
            raise ValueError("Mac deployment-review input item count is excessive")


def parse_macos_vm_deployment_review_input_v3(
    payload: bytes,
) -> MacOSVMDeploymentReviewInputV3:
    """Strictly parse one bounded canonical private reviewer-input record."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_BYTES
    ):
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment-review input is absent or excessive"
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
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment-review input is not strict bounded JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment-review input is not one canonical JSON object"
        )
    try:
        review_input = MacOSVMDeploymentReviewInputV3.from_dict(decoded)
        review_input.require_valid_digest()
    except Exception as exc:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment-review input is invalid or misbound"
        ) from exc
    return review_input


@dataclass(frozen=True, slots=True)
class MacOSVMQualificationPublicationReviewInputV2:
    """One exact replayed publication snapshot with no authority capability."""

    publication_directory: Path
    output_manifest: MacHostedLinuxVMQualificationOutputManifestV2
    request: MacHostedLinuxVMQualificationRequestV2
    candidate: MacHostedLinuxVMVerifierCandidateV2
    operational_corpus_input_archive: OperationalQualificationCorpusInputArchiveV2
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2
    build_review_bundle: LinuxVerifierVMBuildReviewBundleV2
    qualification_archive: QualificationBundleArchiveV2
    qualification_report: MacHostedLinuxVMQualificationReportV2
    member_digests: tuple[tuple[str, str], ...]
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
            or self.publication_directory.as_posix().startswith("//")
            or type(self.output_manifest)
            is not MacHostedLinuxVMQualificationOutputManifestV2
            or type(self.request) is not MacHostedLinuxVMQualificationRequestV2
            or type(self.candidate) is not MacHostedLinuxVMVerifierCandidateV2
            or type(self.operational_corpus_input_archive)
            is not OperationalQualificationCorpusInputArchiveV2
            or type(self.operational_corpus_bundle)
            is not OperationalQualificationCorpusBundleV2
            or type(self.build_review_bundle)
            is not LinuxVerifierVMBuildReviewBundleV2
            or type(self.qualification_archive) is not QualificationBundleArchiveV2
            or type(self.qualification_report)
            is not MacHostedLinuxVMQualificationReportV2
            or type(self.member_digests) is not tuple
        ):
            raise MacOSVMDeploymentReviewV2Error(
                "Mac qualification publication review input has an inexact type"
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
            raise MacOSVMDeploymentReviewV2Error(
                "Mac qualification publication review input must remain authority-inert"
            )
        _require_acquired_bindings(self)


def _publication_payloads(
    acquired: MacOSVMQualificationPublicationReviewInputV2,
) -> dict[str, tuple[str | None, bytes]]:
    return {
        "build-review.json": (
            "build-review-bundle",
            acquired.build_review_bundle.to_bytes(),
        ),
        "candidate.json": (
            "candidate",
            verifier_candidate_v2_bytes(acquired.candidate),
        ),
        "manifest.json": (None, acquired.output_manifest.to_bytes()),
        "operational-corpus-input-v2.json": (
            "operational-corpus-input",
            acquired.operational_corpus_input_archive.archive_bytes,
        ),
        "qualification.tar": (
            "qualification-archive",
            acquired.qualification_archive.archive_bytes,
        ),
        "request.json": ("request", acquired.request.to_bytes()),
    }


def _require_acquired_bindings(
    acquired: MacOSVMQualificationPublicationReviewInputV2,
) -> None:
    manifest = acquired.output_manifest
    report = acquired.qualification_report
    corpus = acquired.operational_corpus_input_archive
    candidate = acquired.candidate
    build = acquired.build_review_bundle
    qualification = acquired.qualification_archive
    if report.lifecycle_report_digest is None:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification publication lacks retained live lifecycle evidence"
        )
    expected = {
        "request_digest": acquired.request.request_digest,
        "candidate_digest": candidate.candidate_digest,
        "operator_implementation_digest": (
            acquired.request.operator_implementation_digest
        ),
        "operational_corpus_input_archive_digest": corpus.archive_digest,
        "operational_corpus_digest": corpus.corpus_digest,
        "build_review_bundle_digest": build.bundle_digest,
        "image_manifest_digest": candidate.image_manifest.manifest_digest,
        "host_configuration_digest": candidate.host_configuration_digest,
        "qualification_archive_digest": qualification.archive_digest,
        "qualification_archive_manifest_digest": qualification.manifest_digest,
        "qualification_report_digest": report.report_digest,
        "lifecycle_report_digest": report.lifecycle_report_digest,
    }
    for field, wanted in expected.items():
        if getattr(manifest, field) != wanted:
            raise MacOSVMDeploymentReviewV2Error(
                f"Mac qualification output manifest {field} differs from acquired evidence"
            )
    request_expected = {
        "profile_id": candidate.profile.profile_id,
        "profile_version": candidate.profile.profile_version,
        "expected_candidate_digest": candidate.candidate_digest,
        "operational_corpus_input_archive_digest": corpus.archive_digest,
        "operational_corpus_digest": corpus.corpus_digest,
        "build_review_bundle_digest": build.bundle_digest,
        "image_manifest_digest": candidate.image_manifest.manifest_digest,
        "host_configuration_digest": candidate.host_configuration_digest,
    }
    for field, wanted in request_expected.items():
        if getattr(acquired.request, field) != wanted:
            raise MacOSVMDeploymentReviewV2Error(
                f"Mac qualification request {field} differs from acquired evidence"
            )
    _require_acquired_candidate_inputs(acquired)
    payloads = _publication_payloads(acquired)
    expected_member_digests = tuple(
        (name, sha256_digest(payload))
        for name, (_role, payload) in sorted(payloads.items())
    )
    if acquired.member_digests != expected_member_digests:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification publication member identities are inexact"
        )
    artifacts = {item.relative_path: item for item in manifest.artifacts}
    expected_artifact_names = {
        name for name, (role, _payload) in payloads.items() if role is not None
    }
    if set(artifacts) != expected_artifact_names:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification publication artifact inventory is inexact"
        )
    for name, (role, payload) in payloads.items():
        if role is None:
            continue
        artifact = artifacts[name]
        if (
            artifact.role != role
            or artifact.payload_digest != sha256_digest(payload)
            or artifact.size_bytes != len(payload)
            or artifact.mode != 0o400
        ):
            raise MacOSVMDeploymentReviewV2Error(
                f"Mac qualification publication artifact {name!r} is misbound"
            )


def _require_acquired_candidate_inputs(
    acquired: MacOSVMQualificationPublicationReviewInputV2,
) -> None:
    """Recheck the producer's exact candidate/corpus/build cross-bindings."""

    candidate = acquired.candidate
    build = acquired.build_review_bundle
    if (
        acquired.operational_corpus_bundle.corpus.corpus_digest
        != candidate.operational_corpus_digest
        or acquired.operational_corpus_bundle.corpus.validator_registry
        != candidate.validator_registry
        or acquired.operational_corpus_bundle.corpus.acceptance_policy
        != candidate.acceptance_policy
        or candidate.reproducer_executable_bindings
        != acquired.operational_corpus_bundle.corpus.reproducer_executable_bindings
        or build.image_manifest_digest != candidate.image_manifest.manifest_digest
        or candidate.build_review_bundle_digest != build.bundle_digest
    ):
        raise MacOSVMDeploymentReviewV2Error(
            "Mac candidate, corpus, or build review is cross-paired"
        )


def _from_operator_publication(
    publication_directory: Path,
    publication: MacHostedLinuxVMQualificationPublicationV2,
) -> MacOSVMQualificationPublicationReviewInputV2:
    if type(publication) is not MacHostedLinuxVMQualificationPublicationV2:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification acquisition returned an inexact publication"
        )
    return MacOSVMQualificationPublicationReviewInputV2(
        publication_directory=publication_directory,
        output_manifest=publication.manifest,
        request=publication.request,
        candidate=publication.candidate,
        operational_corpus_input_archive=publication.corpus_archive,
        operational_corpus_bundle=publication.corpus_bundle,
        build_review_bundle=publication.build_review_bundle,
        qualification_archive=publication.qualification_archive,
        qualification_report=publication.qualification_report,
        member_digests=publication.member_digests,
    )


def acquire_macos_vm_qualification_publication_for_review_v2(
    publication_directory: Path,
) -> MacOSVMQualificationPublicationReviewInputV2:
    """Acquire and independently bind every member of one completed package."""

    if (
        type(publication_directory) is not type(Path())
        or not publication_directory.is_absolute()
        or publication_directory.as_posix().startswith("//")
    ):
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification publication path must be one exact absolute Path"
        )
    try:
        publication = acquire_macos_vm_qualification_publication_v2(
            publication_directory
        )
        return _from_operator_publication(publication_directory, publication)
    except MacOSVMDeploymentReviewV2Error:
        raise
    except Exception as exc:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification publication acquisition failed closed"
        ) from exc


def _require_same_publication(
    before: MacOSVMQualificationPublicationReviewInputV2,
    after: MacOSVMQualificationPublicationReviewInputV2,
) -> None:
    scalar_pairs = (
        (before.output_manifest, after.output_manifest),
        (before.request, after.request),
        (before.candidate, after.candidate),
        (before.build_review_bundle, after.build_review_bundle),
        (before.qualification_report, after.qualification_report),
        (before.member_digests, after.member_digests),
        (
            before.operational_corpus_input_archive.archive_bytes,
            after.operational_corpus_input_archive.archive_bytes,
        ),
        (
            before.qualification_archive.archive_bytes,
            after.qualification_archive.archive_bytes,
        ),
    )
    if any(left != right for left, right in scalar_pairs):
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification publication changed while review was recorded"
        )


def _review_acquired_publication(
    acquired: MacOSVMQualificationPublicationReviewInputV2,
    *,
    reviewer_conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
    mac_host_runtime_closure_basis_evidence: tuple[
        MacHostRuntimeClosureBasisEvidenceV2, ...
    ],
    mac_host_runtime_closure_evidence_digests: tuple[str, ...],
    mac_runner_signing_evidence: MacRunnerSigningEvidenceV2,
    mac_build_provenance_basis_evidence: tuple[
        MacBuildProvenanceBasisEvidenceV2, ...
    ],
    mac_independent_build_replay_evidence_digests: tuple[str, ...],
    mac_independent_boot_replay_evidence_digests: tuple[str, ...],
    mac_host_containment_evidence: MacHostContainmentEvidenceV2,
    mac_host_environment_evidence_digest: str,
    mac_operator_installation_execution_evidence_digest: str,
    mac_evidence_storage_durability_custody_digest: str,
    mac_lifecycle_cleanup_recovery_evidence_digest: str,
    mac_operational_monitoring_plan_digest: str,
    host_attestation_digest: str | None,
) -> ReviewedVerifierDeploymentV4:
    try:
        review = review_verifier_deployment_v4(
            candidate=acquired.candidate,
            qualification_archive=acquired.qualification_archive,
            reviewer_conclusion=reviewer_conclusion,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement=reviewer_statement,
            mac_qualification_output_manifest=acquired.output_manifest.to_dict(),
            mac_build_review_bundle=acquired.build_review_bundle,
            mac_host_runtime_closure_basis_evidence=(
                mac_host_runtime_closure_basis_evidence
            ),
            mac_host_runtime_closure_evidence_digests=(
                mac_host_runtime_closure_evidence_digests
            ),
            mac_runner_signing_evidence=mac_runner_signing_evidence,
            mac_build_provenance_basis_evidence=(
                mac_build_provenance_basis_evidence
            ),
            mac_independent_build_replay_evidence_digests=(
                mac_independent_build_replay_evidence_digests
            ),
            mac_independent_boot_replay_evidence_digests=(
                mac_independent_boot_replay_evidence_digests
            ),
            mac_host_containment_evidence=mac_host_containment_evidence,
            mac_host_environment_evidence_digest=(
                mac_host_environment_evidence_digest
            ),
            mac_operator_installation_execution_evidence_digest=(
                mac_operator_installation_execution_evidence_digest
            ),
            mac_evidence_storage_durability_custody_digest=(
                mac_evidence_storage_durability_custody_digest
            ),
            mac_lifecycle_cleanup_recovery_evidence_digest=(
                mac_lifecycle_cleanup_recovery_evidence_digest
            ),
            mac_operational_monitoring_plan_digest=(
                mac_operational_monitoring_plan_digest
            ),
            host_attestation_digest=host_attestation_digest,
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
        }
        for field, wanted in expected.items():
            if getattr(review, field) != wanted:
                raise MacOSVMDeploymentReviewV2Error(
                    f"Mac reviewed deployment {field} discarded publication evidence"
                )
        if canonical_json_bytes(
            review.mac_qualification_output_manifest
        ) != acquired.output_manifest.to_bytes():
            raise MacOSVMDeploymentReviewV2Error(
                "Mac reviewed deployment discarded the completion manifest"
            )
        if review.mac_runner_signing_evidence != mac_runner_signing_evidence:
            raise MacOSVMDeploymentReviewV2Error(
                "Mac reviewed deployment discarded the runner signing evidence"
            )
        final = acquire_macos_vm_qualification_publication_for_review_v2(
            acquired.publication_directory
        )
        _require_same_publication(acquired, final)
        return review
    except MacOSVMDeploymentReviewV2Error:
        raise
    except Exception as exc:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac qualification publication could not enter deployment review"
        ) from exc


def review_macos_vm_qualification_publication_v2(
    publication_directory: Path,
    *,
    reviewer_conclusion: DeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
    mac_host_runtime_closure_basis_evidence: tuple[
        MacHostRuntimeClosureBasisEvidenceV2, ...
    ],
    mac_host_runtime_closure_evidence_digests: tuple[str, ...],
    mac_runner_signing_evidence: MacRunnerSigningEvidenceV2,
    mac_build_provenance_basis_evidence: tuple[
        MacBuildProvenanceBasisEvidenceV2, ...
    ],
    mac_independent_build_replay_evidence_digests: tuple[str, ...],
    mac_independent_boot_replay_evidence_digests: tuple[str, ...],
    mac_host_containment_evidence: MacHostContainmentEvidenceV2,
    mac_host_environment_evidence_digest: str,
    mac_operator_installation_execution_evidence_digest: str,
    mac_evidence_storage_durability_custody_digest: str,
    mac_lifecycle_cleanup_recovery_evidence_digest: str,
    mac_operational_monitoring_plan_digest: str,
    host_attestation_digest: str | None,
) -> ReviewedVerifierDeploymentV4:
    """Record explicit external review of one exact completed publication."""

    acquired = acquire_macos_vm_qualification_publication_for_review_v2(
        publication_directory
    )
    return _review_acquired_publication(
        acquired,
        reviewer_conclusion=reviewer_conclusion,
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
        reviewer_statement=reviewer_statement,
        mac_host_runtime_closure_basis_evidence=(
            mac_host_runtime_closure_basis_evidence
        ),
        mac_host_runtime_closure_evidence_digests=(
            mac_host_runtime_closure_evidence_digests
        ),
        mac_runner_signing_evidence=mac_runner_signing_evidence,
        mac_build_provenance_basis_evidence=mac_build_provenance_basis_evidence,
        mac_independent_build_replay_evidence_digests=(
            mac_independent_build_replay_evidence_digests
        ),
        mac_independent_boot_replay_evidence_digests=(
            mac_independent_boot_replay_evidence_digests
        ),
        mac_host_containment_evidence=mac_host_containment_evidence,
        mac_host_environment_evidence_digest=mac_host_environment_evidence_digest,
        mac_operator_installation_execution_evidence_digest=(
            mac_operator_installation_execution_evidence_digest
        ),
        mac_evidence_storage_durability_custody_digest=(
            mac_evidence_storage_durability_custody_digest
        ),
        mac_lifecycle_cleanup_recovery_evidence_digest=(
            mac_lifecycle_cleanup_recovery_evidence_digest
        ),
        mac_operational_monitoring_plan_digest=mac_operational_monitoring_plan_digest,
        host_attestation_digest=host_attestation_digest,
    )


def review_macos_vm_qualification_publication_from_input_v3(
    publication_directory: Path,
    review_input: MacOSVMDeploymentReviewInputV3,
) -> ReviewedVerifierDeploymentV4:
    """Apply one exact canonical external-review input to one publication."""

    if type(review_input) is not MacOSVMDeploymentReviewInputV3:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment review requires an exact reviewer-input record"
        )
    try:
        review_input.require_valid_digest()
        reparsed = parse_macos_vm_deployment_review_input_v3(review_input.to_bytes())
    except Exception as exc:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment reviewer-input record is invalid or mutated"
        ) from exc
    if reparsed != review_input:
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment reviewer-input record is not canonical"
        )
    acquired = acquire_macos_vm_qualification_publication_for_review_v2(
        publication_directory
    )
    if (
        review_input.candidate_digest != acquired.candidate.candidate_digest
        or review_input.qualification_output_manifest_digest
        != acquired.output_manifest.output_manifest_digest
        or review_input.host_containment_evidence.candidate_digest
        != acquired.candidate.candidate_digest
        or review_input.host_containment_evidence.host_configuration_digest
        != acquired.candidate.host_configuration_digest
    ):
        raise MacOSVMDeploymentReviewV2Error(
            "Mac deployment reviewer input names another candidate, host "
            "configuration, or publication"
        )
    return _review_acquired_publication(
        acquired,
        reviewer_conclusion=review_input.reviewer_conclusion,
        reviewed_by=review_input.reviewed_by,
        reviewed_at=review_input.reviewed_at,
        reviewer_statement=review_input.reviewer_statement,
        mac_host_runtime_closure_basis_evidence=(
            review_input.host_runtime_closure_basis_evidence
        ),
        mac_host_runtime_closure_evidence_digests=(
            review_input.host_runtime_closure_evidence_digests
        ),
        mac_runner_signing_evidence=review_input.runner_signing_evidence,
        mac_build_provenance_basis_evidence=(
            review_input.build_provenance_basis_evidence
        ),
        mac_independent_build_replay_evidence_digests=(
            review_input.independent_build_replay_evidence_digests
        ),
        mac_independent_boot_replay_evidence_digests=(
            review_input.independent_boot_replay_evidence_digests
        ),
        mac_host_containment_evidence=review_input.host_containment_evidence,
        mac_host_environment_evidence_digest=(
            review_input.host_environment_evidence_digest
        ),
        mac_operator_installation_execution_evidence_digest=(
            review_input.operator_installation_execution_evidence_digest
        ),
        mac_evidence_storage_durability_custody_digest=(
            review_input.evidence_storage_durability_custody_digest
        ),
        mac_lifecycle_cleanup_recovery_evidence_digest=(
            review_input.lifecycle_cleanup_recovery_evidence_digest
        ),
        mac_operational_monitoring_plan_digest=(
            review_input.operational_monitoring_plan_digest
        ),
        host_attestation_digest=review_input.host_attestation_digest,
    )


__all__ = [
    "MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_RECORD_TYPE",
    "MAX_MACOS_VM_DEPLOYMENT_REVIEW_INPUT_V3_BYTES",
    "MacOSVMDeploymentReviewInputV3",
    "MacOSVMDeploymentReviewV2Error",
    "MacOSVMQualificationPublicationReviewInputV2",
    "acquire_macos_vm_qualification_publication_for_review_v2",
    "parse_macos_vm_deployment_review_input_v3",
    "review_macos_vm_qualification_publication_from_input_v3",
    "review_macos_vm_qualification_publication_v2",
]
