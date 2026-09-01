"""Authority-inert Mac-hosted Linux VM qualification publication.

The lower-level deployment module deliberately separates candidate composition,
live qualification, and evidence export.  This module supplies the missing
operator custody boundary around those primitives.  It consumes only an exact
persisted Mac VM candidate, operational-corpus input archive, build-review
bundle, and canonical run request.  It then recaptures the live host adapter,
runs the existing live qualification harness, replays the retained archive,
recaptures the deployment, and publishes an exact private directory whose
manifest is written last.

Nothing in this module creates a deployment review, approval, authority-state
change, claim transition, or journal entry.
Signing, host-runtime closure, build provenance, and host attestation remain
independent reviewer inputs rather than producer-authored facts.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any, Callable, ClassVar, Final

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import StrictModel
from ._verification_filesystem_safety_v2 import (
    durable_sync_v2,
    require_no_extended_darwin_acl_v2,
)
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .verification_deployment_v2 import (
    MAX_VERIFIER_CANDIDATE_V2_BYTES,
    MacHostedLinuxVMVerifierCandidateV2,
    compose_mac_hosted_linux_vm_verifier_candidate_v2,
    parse_verifier_candidate_v2,
    run_and_export_mac_hosted_linux_vm_qualification_evidence_v2,
    verifier_candidate_v2_bytes,
)
from .verification_operational_qualification_v2 import (
    MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
    OperationalQualificationArchiveV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusInputArchiveV2,
    import_operational_qualification_archive_v2,
    load_operational_qualification_corpus_input_archive_v2,
    review_operational_qualification_bundle_v2,
)
from .verification_qualification_archive_v2 import (
    MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
    MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
    QualificationBundleArchiveV2,
    import_mac_vm_qualification_bundle_archive_v2,
)
from .verification_vm_qualification_v2 import (
    MacHostedLinuxVMQualificationReportV2,
    review_mac_hosted_linux_vm_qualification_bundle_v2,
)
from .verifier_vm_image_build_v2 import (
    MAX_BUILD_REVIEW_BUNDLE_BYTES,
    LinuxVerifierVMBuildReviewBundleV2,
    review_build_review_bundle_v2,
)
from .verifier_vm_protocol import LinuxVerifierVMRequestEnvelope
from .verifier_vm_runner import (
    LinuxVerifierVMHostPaths,
    MacOSLinuxVerifierVMHostAdapter,
)


MACOS_VM_QUALIFICATION_REQUEST_V2_RECORD_TYPE: Final = (
    "proofgraph.macos-vm-verifier-qualification-request/2"
)
MACOS_VM_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE: Final = (
    "proofgraph.macos-vm-verifier-qualification-preflight/2"
)
MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE: Final = (
    "proofgraph.macos-vm-verifier-qualification-output-manifest/2"
)

MAX_MACOS_VM_QUALIFICATION_REQUEST_V2_BYTES: Final = 4 * 1024 * 1024
MAX_MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES: Final = 4 * 1024 * 1024

_READ_CHUNK_BYTES: Final = 1024 * 1024
_PROFILE_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._+-]{0,127}(?:/[1-9][0-9]*)?\Z")
_ROLE_RE = re.compile(r"\A[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*\Z")
_ARTIFACT_PATH_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")

_REQUEST_FILE: Final = "request.json"
_CANDIDATE_FILE: Final = "candidate.json"
_CORPUS_ARCHIVE_FILE: Final = "operational-corpus-input-v2.json"
_BUILD_REVIEW_FILE: Final = "build-review.json"
_QUALIFICATION_ARCHIVE_FILE: Final = "qualification.tar"
_OUTPUT_MANIFEST_FILE: Final = "manifest.json"

_OPERATOR_IMPLEMENTATION_PROFILE: Final = (
    "proofgraph.macos-vm-verifier-qualification-operator/2"
)
_OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES: Final = (
    "_verification_filesystem_safety_v2.py",
    "_verification_mode_gated_publication_v2.py",
    "canonical.py",
    "errors.py",
    "executor_v2.py",
    "models.py",
    "verification_deployment_v2.py",
    "verification_environment_v2.py",
    "verification_macos_vm_operator_v2.py",
    "verification_operational_qualification_v2.py",
    "verification_qualification_archive_v2.py",
    "verification_reproducer_binding_v2.py",
    "verification_vm_lifecycle_v2.py",
    "verification_vm_qualification_v2.py",
    "verification_vm_runtime_v2.py",
    "verifier_vm.py",
    "verifier_vm_image_build_v2.py",
    "verifier_vm_protocol.py",
    "verifier_vm_runner.py",
)

_HOST_ARTIFACT_ROLES: Final = (
    "initial-ramdisk",
    "kernel",
    "root-filesystem",
    "runner",
)
_PUBLICATION_ROLE_PATHS: Final = {
    "build-review-bundle": _BUILD_REVIEW_FILE,
    "candidate": _CANDIDATE_FILE,
    "operational-corpus-input": _CORPUS_ARCHIVE_FILE,
    "qualification-archive": _QUALIFICATION_ARCHIVE_FILE,
    "request": _REQUEST_FILE,
}
_PUBLICATION_ARTIFACT_ROLES: Final = frozenset(_PUBLICATION_ROLE_PATHS)
_ARTIFACT_LIMITS: Final = {
    _REQUEST_FILE: MAX_MACOS_VM_QUALIFICATION_REQUEST_V2_BYTES,
    _CANDIDATE_FILE: MAX_VERIFIER_CANDIDATE_V2_BYTES,
    _CORPUS_ARCHIVE_FILE: (
        MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES
    ),
    _BUILD_REVIEW_FILE: MAX_BUILD_REVIEW_BUNDLE_BYTES,
    _QUALIFICATION_ARCHIVE_FILE: MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
    _OUTPUT_MANIFEST_FILE: MAX_MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
}
_COMPLETED_PUBLICATION_NAMES: Final = frozenset(_ARTIFACT_LIMITS)
_MAX_PUBLICATION_DIRECTORY_ENTRIES: Final = (
    len(_COMPLETED_PUBLICATION_NAMES) + 2
)


class MacOSVMQualificationOperatorV2Error(IntegrityError):
    """The Mac VM qualification operation is unsafe or inconsistent."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_absolute_path(value: object, *, field: str) -> str:
    if type(value) is not str:
        raise _schema_error(field, "must be a normalized absolute ASCII path")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must be a normalized absolute ASCII path") from exc
    candidate = PurePosixPath(value)
    if (
        not value.startswith("/")
        or value.startswith("//")
        or value == "/"
        or candidate.as_posix() != value
        or "\x00" in value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        raise _schema_error(field, "must be a normalized absolute ASCII path")
    return value


def _is_within(path: str, parent: str) -> bool:
    candidate = PurePosixPath(path)
    root = PurePosixPath(parent)
    return candidate == root or root in candidate.parents


@dataclass(frozen=True, slots=True, kw_only=True)
class MacOSVMQualificationHostArtifactV2(StrictModel):
    """One exact host path/digest copied mechanically from the candidate."""

    role: str
    absolute_path: str
    content_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.role not in _HOST_ARTIFACT_ROLES:
            raise _schema_error(f"{type(self).__name__}.role", "is unsupported")
        _require_absolute_path(
            self.absolute_path,
            field=f"{type(self).__name__}.absolute_path",
        )
        _require_digest(
            self.content_digest,
            field=f"{type(self).__name__}.content_digest",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMQualificationRequestV2(StrictModel):
    """Complete explicit input contract for one live Mac VM evidence run."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    request_digest: str = ""
    record_type: str = MACOS_VM_QUALIFICATION_REQUEST_V2_RECORD_TYPE
    profile_id: str
    profile_version: int
    operator_implementation_digest: str
    expected_candidate_digest: str
    candidate_path: str
    operational_corpus_input_archive_path: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    build_review_bundle_path: str
    build_review_bundle_digest: str
    image_manifest_digest: str
    host_configuration_digest: str
    host_artifacts: tuple[MacOSVMQualificationHostArtifactV2, ...]
    temporary_parent: str
    publication_directory: str
    external_host_signing_and_closure_review_required: bool = True
    external_build_provenance_review_required: bool = True
    external_host_toolchain_attestation_not_produced: bool = True
    external_independent_boot_replay_review_not_produced: bool = True
    manifest_is_completion_record: bool = True
    authority_effect: str = "none"
    qualification_created: bool = False
    deployment_review_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MACOS_VM_QUALIFICATION_REQUEST_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(self.request_digest, field=f"{name}.request_digest", draft=True)
        if (
            type(self.profile_id) is not str
            or _PROFILE_ID_RE.fullmatch(self.profile_id) is None
        ):
            raise _schema_error(f"{name}.profile_id", "is not canonical")
        if type(self.profile_version) is not int or self.profile_version < 1:
            raise _schema_error(f"{name}.profile_version", "must be positive")
        for field in (
            "operator_implementation_digest",
            "expected_candidate_digest",
            "operational_corpus_input_archive_digest",
            "operational_corpus_digest",
            "build_review_bundle_digest",
            "image_manifest_digest",
            "host_configuration_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        for field in (
            "candidate_path",
            "operational_corpus_input_archive_path",
            "build_review_bundle_path",
            "temporary_parent",
            "publication_directory",
        ):
            _require_absolute_path(getattr(self, field), field=f"{name}.{field}")
        if (
            type(self.host_artifacts) is not tuple
            or any(
                type(item) is not MacOSVMQualificationHostArtifactV2
                for item in self.host_artifacts
            )
            or tuple(item.role for item in self.host_artifacts)
            != _HOST_ARTIFACT_ROLES
            or len({item.absolute_path for item in self.host_artifacts})
            != len(self.host_artifacts)
        ):
            raise _schema_error(
                f"{name}.host_artifacts",
                "must contain the exact role-sorted unique host artifact set",
            )
        source_paths = (
            self.candidate_path,
            self.operational_corpus_input_archive_path,
            self.build_review_bundle_path,
        )
        if len(set(source_paths)) != len(source_paths):
            raise _schema_error(name, "persisted source paths must be distinct")
        if any(
            _is_within(path, self.publication_directory)
            or _is_within(self.publication_directory, path)
            for path in source_paths
        ):
            raise _schema_error(
                f"{name}.publication_directory",
                "must be disjoint from every persisted source file",
            )
        if any(
            _is_within(item.absolute_path, self.publication_directory)
            for item in self.host_artifacts
        ):
            raise _schema_error(
                f"{name}.publication_directory",
                "must not contain a bound VM launch artifact",
            )
        if (
            self.external_host_signing_and_closure_review_required is not True
            or self.external_build_provenance_review_required is not True
            or self.external_host_toolchain_attestation_not_produced is not True
            or self.external_independent_boot_replay_review_not_produced
            is not True
            or self.manifest_is_completion_record is not True
            or self.authority_effect != "none"
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
            or self.claim_status_modified
            or self.research_journal_modified
        ):
            raise _schema_error(name, "must preserve the authority-inert boundary")

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_MACOS_VM_QUALIFICATION_REQUEST_V2_BYTES:
            raise SchemaValidationError("Mac VM qualification request exceeds its cap")
        return payload


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMQualificationPreflightV2(StrictModel):
    """Content-addressed observation that live inputs currently align."""

    IDENTITY_FIELD: ClassVar[str] = "preflight_digest"

    schema_version: int = SCHEMA_VERSION
    preflight_digest: str = ""
    record_type: str = MACOS_VM_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE
    request_digest: str
    candidate_digest: str
    operational_corpus_input_archive_digest: str
    build_review_bundle_digest: str
    image_manifest_digest: str
    host_configuration_digest: str
    operator_implementation_digest: str
    candidate_recaptured: bool = True
    host_artifacts_rechecked: bool = True
    corpus_replayed: bool = True
    build_review_replayed: bool = True
    qualification_executed: bool = False
    authority_effect: str = "none"
    qualification_created: bool = False
    deployment_review_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MACOS_VM_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "preflight_digest",
            "request_digest",
            "candidate_digest",
            "operational_corpus_input_archive_digest",
            "build_review_bundle_digest",
            "image_manifest_digest",
            "host_configuration_digest",
            "operator_implementation_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "preflight_digest",
            )
        if (
            self.candidate_recaptured is not True
            or self.host_artifacts_rechecked is not True
            or self.corpus_replayed is not True
            or self.build_review_replayed is not True
            or self.qualification_executed is not False
            or self.authority_effect != "none"
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
        ):
            raise _schema_error(name, "must remain an authority-inert preflight")


@dataclass(frozen=True, slots=True, kw_only=True)
class MacOSVMQualificationOutputArtifactV2(StrictModel):
    relative_path: str
    role: str
    payload_digest: str
    size_bytes: int
    mode: int = 0o400

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if (
            type(self.relative_path) is not str
            or _ARTIFACT_PATH_RE.fullmatch(self.relative_path) is None
        ):
            raise _schema_error(f"{name}.relative_path", "is not canonical")
        if type(self.role) is not str or _ROLE_RE.fullmatch(self.role) is None:
            raise _schema_error(f"{name}.role", "is not canonical")
        _require_digest(self.payload_digest, field=f"{name}.payload_digest")
        if type(self.size_bytes) is not int or self.size_bytes <= 0:
            raise _schema_error(f"{name}.size_bytes", "must be positive")
        if self.mode != 0o400:
            raise _schema_error(f"{name}.mode", "must be exactly 0400")


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMQualificationOutputManifestV2(StrictModel):
    """Sole positive completion record for one retained live publication."""

    IDENTITY_FIELD: ClassVar[str] = "output_manifest_digest"

    schema_version: int = SCHEMA_VERSION
    output_manifest_digest: str = ""
    record_type: str = MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE
    request_digest: str
    candidate_digest: str
    operator_implementation_digest: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    build_review_bundle_digest: str
    image_manifest_digest: str
    host_configuration_digest: str
    qualification_archive_digest: str
    qualification_archive_manifest_digest: str
    qualification_report_digest: str
    lifecycle_report_digest: str
    artifacts: tuple[MacOSVMQualificationOutputArtifactV2, ...]
    producer_assertion_only: bool = True
    producer_asserted_candidate_recaptured_after_qualification: bool = True
    producer_asserted_host_artifacts_rechecked_after_qualification: bool = True
    producer_asserted_source_records_reread_after_qualification: bool = True
    producer_asserted_qualification_archive_reread_replayed_and_rechecked: bool = True
    external_host_signing_and_closure_review_required: bool = True
    external_build_provenance_review_required: bool = True
    external_host_toolchain_attestation_not_produced: bool = True
    external_independent_boot_replay_review_not_produced: bool = True
    authority_effect: str = "none"
    qualification_created: bool = False
    deployment_review_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "output_manifest_digest",
            "request_digest",
            "candidate_digest",
            "operator_implementation_digest",
            "operational_corpus_input_archive_digest",
            "operational_corpus_digest",
            "build_review_bundle_digest",
            "image_manifest_digest",
            "host_configuration_digest",
            "qualification_archive_digest",
            "qualification_archive_manifest_digest",
            "qualification_report_digest",
            "lifecycle_report_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "output_manifest_digest",
            )
        if (
            type(self.artifacts) is not tuple
            or any(
                type(item) is not MacOSVMQualificationOutputArtifactV2
                for item in self.artifacts
            )
            or tuple(item.relative_path for item in self.artifacts)
            != tuple(sorted(item.relative_path for item in self.artifacts))
            or len({item.relative_path for item in self.artifacts})
            != len(self.artifacts)
            or {item.role for item in self.artifacts}
            != _PUBLICATION_ARTIFACT_ROLES
            or len(self.artifacts) != len(_PUBLICATION_ARTIFACT_ROLES)
            or any(
                item.relative_path != _PUBLICATION_ROLE_PATHS[item.role]
                for item in self.artifacts
            )
        ):
            raise _schema_error(
                f"{name}.artifacts",
                "must contain the exact path-sorted publication inventory",
            )
        if (
            self.producer_assertion_only is not True
            or self.producer_asserted_candidate_recaptured_after_qualification
            is not True
            or self.producer_asserted_host_artifacts_rechecked_after_qualification
            is not True
            or self.producer_asserted_source_records_reread_after_qualification
            is not True
            or self.producer_asserted_qualification_archive_reread_replayed_and_rechecked
            is not True
            or self.external_host_signing_and_closure_review_required is not True
            or self.external_build_provenance_review_required is not True
            or self.external_host_toolchain_attestation_not_produced is not True
            or self.external_independent_boot_replay_review_not_produced
            is not True
            or self.authority_effect != "none"
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
            or self.claim_status_modified
            or self.research_journal_modified
        ):
            raise _schema_error(name, "must describe only authority-inert evidence")

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES:
            raise SchemaValidationError("Mac VM qualification manifest exceeds its cap")
        return payload


def macos_vm_qualification_operator_v2_implementation_digest() -> str:
    """Identify the complete defined source set for the live producer."""

    root = Path(__file__).resolve().parent
    try:
        source_digests = {
            name: sha256_digest((root / name).read_bytes())
            for name in _OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES
        }
    except OSError as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification operator source set is unavailable"
        ) from exc
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": _OPERATOR_IMPLEMENTATION_PROFILE,
                "source_digests": source_digests,
            }
        )
    )


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value) > 128:
        raise ValueError("JSON integer is excessive")
    return int(value)


def _reject_json_value(_value: str) -> float:
    raise ValueError("non-integral JSON numbers are unsupported")


def _require_json_bounds(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 1)]
    items = 0
    while stack:
        current, depth = stack.pop()
        if depth > 64:
            raise ValueError("JSON nesting is excessive")
        if isinstance(current, dict):
            items += len(current)
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            items += len(current)
            stack.extend((item, depth + 1) for item in current)
        if items > 1_000_000:
            raise ValueError("JSON item count is excessive")


def _decode_canonical_object(payload: bytes, *, maximum: int, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > maximum:
        raise MacOSVMQualificationOperatorV2Error(f"{label} is absent or excessive")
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
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} is not strict bounded JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} is not one canonical JSON object"
        )
    return decoded


def parse_macos_vm_qualification_request_v2(
    payload: bytes,
) -> MacHostedLinuxVMQualificationRequestV2:
    decoded = _decode_canonical_object(
        payload,
        maximum=MAX_MACOS_VM_QUALIFICATION_REQUEST_V2_BYTES,
        label="Mac VM qualification request",
    )
    try:
        request = MacHostedLinuxVMQualificationRequestV2.from_dict(decoded)
        request.require_valid_digest()
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification request is invalid"
        ) from exc
    return request


def parse_macos_vm_qualification_output_manifest_v2(
    payload: bytes,
) -> MacHostedLinuxVMQualificationOutputManifestV2:
    decoded = _decode_canonical_object(
        payload,
        maximum=MAX_MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
        label="Mac VM qualification output manifest",
    )
    try:
        manifest = MacHostedLinuxVMQualificationOutputManifestV2.from_dict(decoded)
        manifest.require_valid_digest()
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification output manifest is invalid"
        ) from exc
    return manifest


def _stable_file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _stable_directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _exact_path(path: object, *, label: str) -> Path:
    if type(path) is not type(Path()):
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} must be an exact pathlib.Path"
        )
    try:
        _require_absolute_path(path.as_posix(), field=label)
    except SchemaValidationError as exc:
        raise MacOSVMQualificationOperatorV2Error(str(exc)) from exc
    return path


def _no_symlink_components(path: Path, *, label: str) -> os.stat_result:
    cursor = Path(path.anchor)
    try:
        metadata = os.lstat(cursor)
        for component in path.parts[1:]:
            cursor = cursor / component
            metadata = os.lstat(cursor)
            if stat.S_ISLNK(metadata.st_mode):
                raise MacOSVMQualificationOperatorV2Error(
                    f"{label} path contains a symbolic link"
                )
    except MacOSVMQualificationOperatorV2Error:
        raise
    except OSError as exc:
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} path is unavailable"
        ) from exc
    return metadata


def _require_safe_parent(
    metadata: os.stat_result,
    *,
    label: str,
    current_owner: bool,
) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or metadata.st_mode & 0o022
        or (current_owner and metadata.st_uid != os.geteuid())
    ):
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} parent is not a trusted non-shared-writable directory"
        )


def _require_no_extended_acl(descriptor: int, *, label: str) -> None:
    try:
        require_no_extended_darwin_acl_v2(descriptor, label=label)
    except OSError as exc:
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} has unsafe or unprovable extended-ACL custody"
        ) from exc


def _open_parent(
    path: Path,
    *,
    label: str,
    current_owner: bool,
) -> tuple[Path, str, int, tuple[int, ...]]:
    exact = _exact_path(path, label=label)
    expected = _no_symlink_components(exact.parent, label=label)
    _require_safe_parent(expected, label=label, current_owner=current_owner)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(exact.parent, flags)
        observed = os.fstat(descriptor)
        _require_safe_parent(observed, label=label, current_owner=current_owner)
        _require_no_extended_acl(descriptor, label=f"{label} parent")
        if _stable_directory_identity(observed) != _stable_directory_identity(expected):
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} parent changed while opening"
            )
    except BaseException:
        if "descriptor" in locals():
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise
    return exact, exact.name, descriptor, _stable_directory_identity(observed)


def _require_parent_stable(
    path: Path,
    descriptor: int,
    identity: tuple[int, ...],
    *,
    label: str,
) -> None:
    named = _no_symlink_components(path.parent, label=label)
    try:
        opened = os.fstat(descriptor)
        _require_no_extended_acl(descriptor, label=f"{label} parent")
    except OSError as exc:
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} parent became unavailable"
        ) from exc
    if (
        _stable_directory_identity(named) != identity
        or _stable_directory_identity(opened) != identity
    ):
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} parent path was substituted"
        )


def _require_private_file(
    metadata: os.stat_result,
    *,
    maximum: int,
    label: str,
    current_owner: bool,
    expected_size: int | None = None,
) -> None:
    owners = {os.geteuid()} if current_owner else {0, os.geteuid()}
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in owners
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or not 0 < metadata.st_size <= maximum
        or (expected_size is not None and metadata.st_size != expected_size)
    ):
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} must be one trusted-owner mode-0400 single-link regular file"
        )


def _read_descriptor(descriptor: int, size: int, *, label: str) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            raise MacOSVMQualificationOperatorV2Error(f"{label} ended early")
        chunks.append(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        raise MacOSVMQualificationOperatorV2Error(f"{label} grew while being read")
    return b"".join(chunks)


def _read_descriptor_sha256(
    descriptor: int,
    size: int,
    *,
    label: str,
) -> bytes:
    hasher = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            raise MacOSVMQualificationOperatorV2Error(f"{label} ended early")
        hasher.update(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        raise MacOSVMQualificationOperatorV2Error(f"{label} grew while being read")
    return hasher.digest()


def _read_private_path(
    path: Path,
    *,
    maximum: int,
    label: str,
) -> bytes:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label=label,
        current_owner=False,
    )
    descriptor: int | None = None
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        _require_private_file(
            named,
            maximum=maximum,
            label=label,
            current_owner=False,
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent)
        _require_no_extended_acl(descriptor, label=label)
        before = os.fstat(descriptor)
        _require_private_file(
            before,
            maximum=maximum,
            label=label,
            current_owner=False,
        )
        if _stable_file_identity(named) != _stable_file_identity(before):
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} changed while opening"
            )
        payload = _read_descriptor(descriptor, before.st_size, label=label)
        after = os.fstat(descriptor)
        _require_no_extended_acl(descriptor, label=label)
        final_named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            _stable_file_identity(before) != _stable_file_identity(after)
            or _stable_file_identity(final_named) != _stable_file_identity(after)
        ):
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} changed while being read"
            )
        _require_parent_stable(exact, parent, parent_identity, label=label)
        return payload
    except OSError as exc:
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} cannot be read safely"
        ) from exc
    finally:
        close_error: OSError | None = None
        for value in (descriptor, parent):
            if value is None:
                continue
            try:
                os.close(value)
            except OSError as exc:
                close_error = close_error or exc
        if close_error is not None:
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} descriptors could not be closed safely"
            ) from close_error




def _write_new_private_at(
    parent: int,
    name: str,
    payload: bytes,
    *,
    maximum: int,
    label: str,
    require_parent_stable: Callable[[], None] | None = None,
) -> tuple[int, ...]:
    """Write one private file without destructive rollback."""

    try:
        result = publish_mode_gated_file_v2(
            parent_descriptor=parent,
            name=name,
            payload=payload,
            maximum_bytes=maximum,
            label=label,
            require_parent_stable=require_parent_stable,
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} commit outcome is ambiguous; the target was preserved "
                "and requires independent verification"
            ) from exc
        if exc.target_created:
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} failed before commit; its mode-0600 incomplete target "
                "was preserved"
            ) from exc
        raise MacOSVMQualificationOperatorV2Error(
            f"{label} could not be written safely"
        ) from exc
    generic = result.identity
    return (
        generic[0],
        generic[1],
        generic[2],
        generic[5],
        generic[3],
        generic[4],
        generic[6],
        generic[7],
        generic[8],
    )


def _write_new_private_path(
    path: Path,
    payload: bytes,
    *,
    maximum: int,
    label: str,
) -> Path:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label=label,
        current_owner=True,
    )
    identity: tuple[int, ...] | None = None
    primary: BaseException | None = None
    result: Path | None = None
    try:
        require_stable = lambda: _require_parent_stable(
            exact,
            parent,
            parent_identity,
            label=label,
        )
        identity = _write_new_private_at(
            parent,
            name,
            payload,
            maximum=maximum,
            label=label,
            require_parent_stable=require_stable,
        )
        require_stable()
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if _stable_file_identity(named) != identity:
            raise MacOSVMQualificationOperatorV2Error(
                f"{label} changed after publication"
            )
        result = exact
    except BaseException as exc:
        if identity is not None:
            primary = MacOSVMQualificationOperatorV2Error(
                f"{label} failed after commit; the target was preserved and "
                "requires independent verification"
            )
            primary.__cause__ = exc
        else:
            primary = exc
    finally:
        # The parent capability is read-only and carries no buffered data.
        # Once the file has been fsynced and identity-revalidated, a close
        # failure is process-local cleanup, not grounds to report that the
        # already durable no-overwrite publication failed.
        try:
            os.close(parent)
        except OSError:
            pass
    if primary is not None:
        raise primary
    assert result is not None
    return result


def write_macos_vm_qualification_request_v2(
    path: Path,
    request: MacHostedLinuxVMQualificationRequestV2,
) -> Path:
    if type(request) is not MacHostedLinuxVMQualificationRequestV2:
        raise MacOSVMQualificationOperatorV2Error(
            "request writer requires the exact Mac VM request type"
        )
    request.require_valid_digest()
    return _write_new_private_path(
        path,
        request.to_bytes(),
        maximum=MAX_MACOS_VM_QUALIFICATION_REQUEST_V2_BYTES,
        label="Mac VM qualification request",
    )


def read_macos_vm_qualification_request_v2(
    path: Path,
) -> MacHostedLinuxVMQualificationRequestV2:
    return parse_macos_vm_qualification_request_v2(
        _read_private_path(
            path,
            maximum=MAX_MACOS_VM_QUALIFICATION_REQUEST_V2_BYTES,
            label="Mac VM qualification request",
        )
    )


def _require_publication_target_absent(path: Path) -> None:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label="qualification publication",
        current_owner=True,
    )
    primary: BaseException | None = None
    try:
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise MacOSVMQualificationOperatorV2Error(
                "qualification publication already exists"
            )
        _require_parent_stable(
            exact,
            parent,
            parent_identity,
            label="qualification publication",
        )
    except BaseException as exc:
        primary = exc
    try:
        os.close(parent)
    except OSError:
        # The capability is read-only and the absence result has already been
        # identity-checked.  Process teardown remains the cleanup fallback.
        pass
    if primary is not None:
        if isinstance(primary, MacOSVMQualificationOperatorV2Error):
            raise primary
        raise MacOSVMQualificationOperatorV2Error(
            "qualification publication target cannot be checked safely"
        ) from primary


@dataclass(slots=True)
class _PinnedPublication:
    path: Path
    name: str
    parent_descriptor: int
    directory_descriptor: int
    parent_identity: tuple[int, ...]
    directory_identity: tuple[int, ...]
    closed: bool = False


def _require_publication_directory(metadata: os.stat_result) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "qualification publication must be a current-user-owned mode-0700 directory"
        )


def _require_publication_stable(publication: _PinnedPublication) -> None:
    if publication.closed:
        raise MacOSVMQualificationOperatorV2Error("publication is already closed")
    named_parent = _no_symlink_components(publication.path.parent, label="publication")
    named_directory = os.stat(
        publication.name,
        dir_fd=publication.parent_descriptor,
        follow_symlinks=False,
    )
    opened_directory = os.fstat(publication.directory_descriptor)
    _require_no_extended_acl(
        publication.parent_descriptor,
        label="qualification publication parent",
    )
    _require_no_extended_acl(
        publication.directory_descriptor,
        label="qualification publication directory",
    )
    _require_publication_directory(named_directory)
    _require_publication_directory(opened_directory)
    if (
        _stable_directory_identity(named_parent) != publication.parent_identity
        or _stable_directory_identity(os.fstat(publication.parent_descriptor))
        != publication.parent_identity
        or _stable_directory_identity(named_directory)
        != publication.directory_identity
        or _stable_directory_identity(opened_directory)
        != publication.directory_identity
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "qualification publication path was substituted"
        )


def _bounded_directory_names(descriptor: int) -> set[str]:
    names: set[str] = set()
    try:
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if len(names) >= _MAX_PUBLICATION_DIRECTORY_ENTRIES:
                    raise MacOSVMQualificationOperatorV2Error(
                        "qualification publication entry count is excessive"
                    )
                names.add(entry.name)
    except MacOSVMQualificationOperatorV2Error:
        raise
    except OSError as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "qualification publication cannot be inventoried"
        ) from exc
    return names


def _create_publication(path: Path) -> _PinnedPublication:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label="qualification publication",
        current_owner=True,
    )
    directory: int | None = None
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
        named_before = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            not stat.S_ISDIR(named_before.st_mode)
            or named_before.st_uid != os.geteuid()
            or bool(stat.S_IMODE(named_before.st_mode) & 0o077)
        ):
            raise MacOSVMQualificationOperatorV2Error(
                "new qualification publication has an unsafe initial identity"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory = os.open(name, flags, dir_fd=parent)
        opened_before = os.fstat(directory)
        if (opened_before.st_dev, opened_before.st_ino) != (
            named_before.st_dev,
            named_before.st_ino,
        ):
            raise MacOSVMQualificationOperatorV2Error(
                "qualification publication changed before mode normalization"
            )
        os.fchmod(directory, 0o700)
        _require_no_extended_acl(
            directory,
            label="qualification publication directory",
        )
        observed = os.fstat(directory)
        _require_publication_directory(observed)
        publication = _PinnedPublication(
            path=exact,
            name=name,
            parent_descriptor=parent,
            directory_descriptor=directory,
            parent_identity=parent_identity,
            directory_identity=_stable_directory_identity(observed),
        )
        _require_publication_stable(publication)
        if _bounded_directory_names(directory):
            raise MacOSVMQualificationOperatorV2Error(
                "new qualification publication is not empty"
            )
        durable_sync_v2(directory)
        durable_sync_v2(parent)
        _require_publication_stable(publication)
        return publication
    except BaseException:
        if directory is not None:
            try:
                os.close(directory)
            except OSError:
                pass
        try:
            os.close(parent)
        except OSError:
            pass
        raise


def _open_publication(path: Path) -> _PinnedPublication:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label="qualification publication",
        current_owner=False,
    )
    directory: int | None = None
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        _require_publication_directory(named)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory = os.open(name, flags, dir_fd=parent)
        _require_no_extended_acl(
            directory,
            label="qualification publication directory",
        )
        opened = os.fstat(directory)
        _require_publication_directory(opened)
        if _stable_directory_identity(named) != _stable_directory_identity(opened):
            raise MacOSVMQualificationOperatorV2Error(
                "qualification publication changed while opening"
            )
        publication = _PinnedPublication(
            path=exact,
            name=name,
            parent_descriptor=parent,
            directory_descriptor=directory,
            parent_identity=parent_identity,
            directory_identity=_stable_directory_identity(opened),
        )
        _require_publication_stable(publication)
        return publication
    except BaseException:
        if directory is not None:
            try:
                os.close(directory)
            except OSError:
                pass
        try:
            os.close(parent)
        except OSError:
            pass
        raise


def _close_publication(publication: _PinnedPublication | None) -> OSError | None:
    if publication is None or publication.closed:
        return None
    publication.closed = True
    first: OSError | None = None
    for descriptor in (
        publication.directory_descriptor,
        publication.parent_descriptor,
    ):
        try:
            os.close(descriptor)
        except OSError as exc:
            first = first or exc
    return first


def _publication_inventory(publication: _PinnedPublication) -> set[str]:
    _require_publication_stable(publication)
    return _bounded_directory_names(publication.directory_descriptor)


def _write_publication_member(
    publication: _PinnedPublication,
    name: str,
    payload: bytes,
    *,
    label: str,
) -> tuple[int, ...]:
    _require_publication_stable(publication)
    identity = _write_new_private_at(
        publication.directory_descriptor,
        name,
        payload,
        maximum=_ARTIFACT_LIMITS[name],
        label=label,
        require_parent_stable=lambda: _require_publication_stable(publication),
    )
    _require_publication_stable(publication)
    return identity


@dataclass(slots=True)
class _CompletionPublicationStateV2:
    manifest_identity: tuple[int, ...] | None = None


def _publish_completion_member(
    publication: _PinnedPublication,
    payload: bytes,
    *,
    publication_state: _CompletionPublicationStateV2 | None = None,
    precommit_check: Callable[[], None] | None = None,
) -> tuple[int, ...]:
    """Commit the final manifest by changing its reserved inode to mode 0400."""

    if publication_state is None:
        publication_state = _CompletionPublicationStateV2()
    elif (
        type(publication_state) is not _CompletionPublicationStateV2
        or publication_state.manifest_identity is not None
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "completion publication state is inexact or already used"
        )

    def remember_commit(generic: tuple[int, ...]) -> None:
        publication_state.manifest_identity = (
            generic[0],
            generic[1],
            generic[2],
            generic[5],
            generic[3],
            generic[4],
            generic[6],
            generic[7],
            generic[8],
        )

    try:
        result = publish_mode_gated_file_v2(
            parent_descriptor=publication.directory_descriptor,
            name=_OUTPUT_MANIFEST_FILE,
            payload=payload,
            maximum_bytes=_ARTIFACT_LIMITS[_OUTPUT_MANIFEST_FILE],
            label="Mac VM qualification completion manifest",
            require_parent_stable=lambda: _require_publication_stable(
                publication
            ),
            precommit_check=precommit_check,
            on_commit=remember_commit,
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM completion manifest target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM completion commit outcome is ambiguous; the final "
                "manifest was preserved and requires independent verification"
            ) from exc
        if exc.target_created:
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM completion failed before commit; its mode-0600 "
                "incomplete manifest was preserved"
            ) from exc
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM completion manifest could not be published safely"
        ) from exc
    generic = result.identity
    identity = (
        generic[0],
        generic[1],
        generic[2],
        generic[5],
        generic[3],
        generic[4],
        generic[6],
        generic[7],
        generic[8],
    )
    if publication_state.manifest_identity != identity:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM completion commit state handoff was inconsistent"
        )
    return identity


def _read_publication_member(
    publication: _PinnedPublication,
    name: str,
) -> tuple[bytes, tuple[int, ...]]:
    _require_publication_stable(publication)
    descriptor: int | None = None
    try:
        named = os.stat(
            name,
            dir_fd=publication.directory_descriptor,
            follow_symlinks=False,
        )
        _require_private_file(
            named,
            maximum=_ARTIFACT_LIMITS[name],
            label=f"publication member {name}",
            current_owner=True,
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=publication.directory_descriptor)
        _require_no_extended_acl(
            descriptor,
            label=f"publication member {name}",
        )
        before = os.fstat(descriptor)
        _require_private_file(
            before,
            maximum=_ARTIFACT_LIMITS[name],
            label=f"publication member {name}",
            current_owner=True,
        )
        if _stable_file_identity(named) != _stable_file_identity(before):
            raise MacOSVMQualificationOperatorV2Error(
                f"publication member {name} changed while opening"
            )
        payload = _read_descriptor(
            descriptor,
            before.st_size,
            label=f"publication member {name}",
        )
        after = os.fstat(descriptor)
        _require_no_extended_acl(
            descriptor,
            label=f"publication member {name}",
        )
        final_named = os.stat(
            name,
            dir_fd=publication.directory_descriptor,
            follow_symlinks=False,
        )
        if (
            _stable_file_identity(before) != _stable_file_identity(after)
            or _stable_file_identity(final_named) != _stable_file_identity(after)
        ):
            raise MacOSVMQualificationOperatorV2Error(
                f"publication member {name} changed while being read"
            )
        return payload, _stable_file_identity(after)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        _require_publication_stable(publication)


def _load_publication_snapshot(
    publication: _PinnedPublication,
    *,
    completed: bool,
) -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    expected = set(_COMPLETED_PUBLICATION_NAMES)
    if not completed:
        expected.remove(_OUTPUT_MANIFEST_FILE)
    if _publication_inventory(publication) != expected:
        raise MacOSVMQualificationOperatorV2Error(
            "qualification publication has an inexact inventory"
        )
    payloads: dict[str, bytes] = {}
    identities: dict[str, tuple[int, ...]] = {}
    for name in sorted(expected):
        payloads[name], identities[name] = _read_publication_member(
            publication,
            name,
        )
    _require_snapshot_stable(publication, identities, expected)
    return payloads, identities


def _require_snapshot_stable(
    publication: _PinnedPublication,
    identities: dict[str, tuple[int, ...]],
    names: set[str],
) -> None:
    if set(identities) != names or _publication_inventory(publication) != names:
        raise MacOSVMQualificationOperatorV2Error(
            "qualification publication inventory changed during review"
        )
    for name in sorted(names):
        observed = os.stat(
            name,
            dir_fd=publication.directory_descriptor,
            follow_symlinks=False,
        )
        if _stable_file_identity(observed) != identities[name]:
            raise MacOSVMQualificationOperatorV2Error(
                f"publication member {name} changed during review"
            )
    _require_publication_stable(publication)


def _require_precommit_snapshot_stable(
    publication: _PinnedPublication,
    identities: dict[str, tuple[int, ...]],
    manifest_size: int,
) -> None:
    retained_names = set(_COMPLETED_PUBLICATION_NAMES - {_OUTPUT_MANIFEST_FILE})
    if (
        set(identities) != retained_names
        or _publication_inventory(publication) != set(_COMPLETED_PUBLICATION_NAMES)
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "qualification inventory changed at the completion commit boundary"
        )
    for name in sorted(retained_names):
        observed = os.stat(
            name,
            dir_fd=publication.directory_descriptor,
            follow_symlinks=False,
        )
        if _stable_file_identity(observed) != identities[name]:
            raise MacOSVMQualificationOperatorV2Error(
                f"publication member {name} changed at the commit boundary"
            )
    reserved = os.stat(
        _OUTPUT_MANIFEST_FILE,
        dir_fd=publication.directory_descriptor,
        follow_symlinks=False,
    )
    if (
        not stat.S_ISREG(reserved.st_mode)
        or reserved.st_uid != os.geteuid()
        or reserved.st_nlink != 1
        or stat.S_IMODE(reserved.st_mode) != 0o600
        or reserved.st_size != manifest_size
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "reserved Mac VM completion manifest is not one exact precommit inode"
        )
    _require_publication_stable(publication)


def _host_artifacts(
    candidate: MacHostedLinuxVMVerifierCandidateV2,
) -> tuple[MacOSVMQualificationHostArtifactV2, ...]:
    host = candidate.host_configuration
    roles = {
        "runner": "runner",
        "kernel": "kernel",
        "initial-ramdisk": "initial_ramdisk",
        "root-filesystem": "root_filesystem",
    }
    return tuple(
        MacOSVMQualificationHostArtifactV2(
            role=role,
            absolute_path=host[key]["path"],
            content_digest=host[key]["digest"],
        )
        for role, key in sorted(roles.items())
    )


def _parse_candidate(payload: bytes) -> MacHostedLinuxVMVerifierCandidateV2:
    try:
        candidate = parse_verifier_candidate_v2(payload)
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "persisted Mac VM candidate is invalid"
        ) from exc
    if type(candidate) is not MacHostedLinuxVMVerifierCandidateV2:
        raise MacOSVMQualificationOperatorV2Error(
            "persisted candidate is not the exact Mac VM type"
        )
    return candidate


def _parse_build_review(payload: bytes) -> LinuxVerifierVMBuildReviewBundleV2:
    try:
        reviewed = review_build_review_bundle_v2(payload)
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "persisted Mac VM build-review bundle is invalid"
        ) from exc
    if type(reviewed) is not LinuxVerifierVMBuildReviewBundleV2:
        raise MacOSVMQualificationOperatorV2Error(
            "build-review parser returned an inexact type"
        )
    return reviewed


def _load_corpus(
    payload: bytes,
) -> tuple[
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusBundleV2,
]:
    try:
        loaded = load_operational_qualification_corpus_input_archive_v2(payload)
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "persisted operational corpus input archive is invalid"
        ) from exc
    if (
        type(loaded) is not tuple
        or len(loaded) != 2
        or type(loaded[0]) is not OperationalQualificationCorpusInputArchiveV2
        or type(loaded[1]) is not OperationalQualificationCorpusBundleV2
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "operational corpus loader returned an inexact result"
        )
    return loaded


def _require_static_input_links(
    *,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
    build_review: LinuxVerifierVMBuildReviewBundleV2,
) -> None:
    if (
        candidate.operational_corpus_digest != corpus_archive.corpus_digest
        or candidate.operational_corpus_digest != corpus_bundle.corpus.corpus_digest
        or candidate.validator_registry != corpus_bundle.corpus.validator_registry
        or candidate.acceptance_policy != corpus_bundle.corpus.acceptance_policy
        or candidate.reproducer_executable_bindings
        != corpus_bundle.corpus.reproducer_executable_bindings
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "candidate and operational corpus input are cross-paired"
        )
    corpus = corpus_bundle.corpus
    timeout_commands = tuple(
        item
        for item in candidate.guest_bootstrap.command_registry.commands
        if item.command_spec_digest
        == candidate.operational_timeout_command_spec_digest
    )
    bindings = {
        item.alias: item.digest
        for item in candidate.guest_bootstrap.executable_bindings
    }
    expected_timeout_command = tuple(
        "timeout_control.py" if item == "{timeout_driver}" else item
        for item in corpus.timeout_control_argv_template
    )
    if (
        candidate.operational_timeout_executable_alias
        != corpus.timeout_control_executable_alias
        or candidate.operational_timeout_seconds
        != corpus.timeout_control_seconds
        or candidate.operational_timeout_memory_bytes
        != corpus.timeout_control_memory_bytes
        or len(timeout_commands) != 1
        or timeout_commands[0].command != expected_timeout_command
        or bindings.get(candidate.operational_timeout_executable_alias)
        != corpus.timeout_control_executable_digest
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "candidate timeout control differs from the operational corpus"
        )
    if (
        candidate.build_review_bundle_digest != build_review.bundle_digest
        or candidate.image_manifest.manifest_digest
        != build_review.image_manifest_digest
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "candidate and build-review bundle are cross-paired"
        )


def _read_source_inputs(
    *,
    candidate_path: Path,
    corpus_path: Path,
    build_review_path: Path,
) -> tuple[
    bytes,
    MacHostedLinuxVMVerifierCandidateV2,
    bytes,
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusBundleV2,
    bytes,
    LinuxVerifierVMBuildReviewBundleV2,
]:
    candidate_payload = _read_private_path(
        candidate_path,
        maximum=MAX_VERIFIER_CANDIDATE_V2_BYTES,
        label="Mac VM candidate",
    )
    corpus_payload = _read_private_path(
        corpus_path,
        maximum=MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
        label="operational corpus input archive",
    )
    build_payload = _read_private_path(
        build_review_path,
        maximum=MAX_BUILD_REVIEW_BUNDLE_BYTES,
        label="Mac VM build-review bundle",
    )
    candidate = _parse_candidate(candidate_payload)
    corpus_archive, corpus_bundle = _load_corpus(corpus_payload)
    build_review = _parse_build_review(build_payload)
    _require_static_input_links(
        candidate=candidate,
        corpus_archive=corpus_archive,
        corpus_bundle=corpus_bundle,
        build_review=build_review,
    )
    return (
        candidate_payload,
        candidate,
        corpus_payload,
        corpus_archive,
        corpus_bundle,
        build_payload,
        build_review,
    )


def create_macos_vm_qualification_request_v2(
    *,
    candidate_path: Path,
    operational_corpus_input_archive_path: Path,
    build_review_bundle_path: Path,
    publication_directory: Path,
) -> MacHostedLinuxVMQualificationRequestV2:
    """Mechanically bind exact persisted inputs; perform no VM execution."""

    (
        _candidate_payload,
        candidate,
        _corpus_payload,
        corpus_archive,
        _corpus_bundle,
        _build_payload,
        build_review,
    ) = _read_source_inputs(
        candidate_path=candidate_path,
        corpus_path=operational_corpus_input_archive_path,
        build_review_path=build_review_bundle_path,
    )
    host = candidate.host_configuration
    return MacHostedLinuxVMQualificationRequestV2(
        profile_id=candidate.profile.profile_id,
        profile_version=candidate.profile.profile_version,
        operator_implementation_digest=(
            macos_vm_qualification_operator_v2_implementation_digest()
        ),
        expected_candidate_digest=candidate.candidate_digest,
        candidate_path=candidate_path.as_posix(),
        operational_corpus_input_archive_path=(
            operational_corpus_input_archive_path.as_posix()
        ),
        operational_corpus_input_archive_digest=corpus_archive.archive_digest,
        operational_corpus_digest=corpus_archive.corpus_digest,
        build_review_bundle_path=build_review_bundle_path.as_posix(),
        build_review_bundle_digest=build_review.bundle_digest,
        image_manifest_digest=candidate.image_manifest.manifest_digest,
        host_configuration_digest=candidate.host_configuration_digest,
        host_artifacts=_host_artifacts(candidate),
        temporary_parent=host["temporary_parent"]["path"],
        publication_directory=publication_directory.as_posix(),
    ).with_digest()


def _adapter_for_candidate(
    candidate: MacHostedLinuxVMVerifierCandidateV2,
) -> MacOSLinuxVerifierVMHostAdapter:
    host = candidate.host_configuration
    try:
        adapter = MacOSLinuxVerifierVMHostAdapter(
            candidate.image_manifest,
            paths=LinuxVerifierVMHostPaths(
                runner=Path(host["runner"]["path"]),
                kernel=Path(host["kernel"]["path"]),
                initial_ramdisk=Path(host["initial_ramdisk"]["path"]),
                root_filesystem=Path(host["root_filesystem"]["path"]),
            ),
            maximum_response_bytes=host["maximum_response_bytes"],
            temporary_parent=Path(host["temporary_parent"]["path"]),
        )
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "live Mac VM host adapter is unavailable or drifted"
        ) from exc
    if (
        adapter.configuration_digest != candidate.host_configuration_digest
        or adapter.configuration_bytes
        != canonical_json_bytes(dict(candidate.host_configuration))
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "live Mac VM host configuration differs from the candidate"
        )
    return adapter


def _recapture_candidate(
    *,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
    build_review: LinuxVerifierVMBuildReviewBundleV2,
) -> tuple[
    MacHostedLinuxVMVerifierCandidateV2,
    MacOSLinuxVerifierVMHostAdapter,
]:
    adapter = _adapter_for_candidate(candidate)
    try:
        recaptured = compose_mac_hosted_linux_vm_verifier_candidate_v2(
            profile_id=candidate.profile.profile_id,
            profile_version=candidate.profile.profile_version,
            host_adapter=adapter,
            guest_bootstrap=candidate.guest_bootstrap,
            build_review_bundle=build_review,
            qualification_probe_alias=candidate.qualification_probe_alias,
            qualification_memory_bytes=candidate.qualification_memory_bytes,
            validator_registry=candidate.validator_registry,
            acceptance_policy=candidate.acceptance_policy,
            operational_corpus_bundle=corpus_bundle,
            additional_component_digests=candidate.domain_component_digests,
        )
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "live Mac VM candidate cannot be recomposed"
        ) from exc
    if recaptured != candidate:
        raise MacOSVMQualificationOperatorV2Error(
            "live Mac VM deployment differs from the persisted candidate"
        )
    return recaptured, adapter


@dataclass(frozen=True, slots=True)
class _PreparedMacVMQualification:
    request: MacHostedLinuxVMQualificationRequestV2
    request_payload: bytes
    candidate_payload: bytes
    candidate: MacHostedLinuxVMVerifierCandidateV2
    corpus_payload: bytes
    corpus_archive: OperationalQualificationCorpusInputArchiveV2
    corpus_bundle: OperationalQualificationCorpusBundleV2
    build_review_payload: bytes
    build_review: LinuxVerifierVMBuildReviewBundleV2
    adapter: MacOSLinuxVerifierVMHostAdapter


def _prepare(
    request: MacHostedLinuxVMQualificationRequestV2,
) -> _PreparedMacVMQualification:
    if type(request) is not MacHostedLinuxVMQualificationRequestV2:
        raise MacOSVMQualificationOperatorV2Error(
            "preflight requires an exact Mac VM qualification request"
        )
    request.require_valid_digest()
    current_implementation = macos_vm_qualification_operator_v2_implementation_digest()
    if request.operator_implementation_digest != current_implementation:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification operator implementation drifted"
        )
    _require_publication_target_absent(Path(request.publication_directory))
    values = _read_source_inputs(
        candidate_path=Path(request.candidate_path),
        corpus_path=Path(request.operational_corpus_input_archive_path),
        build_review_path=Path(request.build_review_bundle_path),
    )
    (
        candidate_payload,
        candidate,
        corpus_payload,
        corpus_archive,
        corpus_bundle,
        build_payload,
        build_review,
    ) = values
    expected = {
        "profile_id": candidate.profile.profile_id,
        "profile_version": candidate.profile.profile_version,
        "expected_candidate_digest": candidate.candidate_digest,
        "operational_corpus_input_archive_digest": corpus_archive.archive_digest,
        "operational_corpus_digest": corpus_archive.corpus_digest,
        "build_review_bundle_digest": build_review.bundle_digest,
        "image_manifest_digest": candidate.image_manifest.manifest_digest,
        "host_configuration_digest": candidate.host_configuration_digest,
        "host_artifacts": _host_artifacts(candidate),
        "temporary_parent": candidate.host_configuration["temporary_parent"]["path"],
    }
    for field, wanted in expected.items():
        if getattr(request, field) != wanted:
            raise MacOSVMQualificationOperatorV2Error(
                f"Mac VM qualification request {field} differs from persisted inputs"
            )
    recaptured, adapter = _recapture_candidate(
        candidate=candidate,
        corpus_bundle=corpus_bundle,
        build_review=build_review,
    )
    return _PreparedMacVMQualification(
        request=request,
        request_payload=request.to_bytes(),
        candidate_payload=candidate_payload,
        candidate=recaptured,
        corpus_payload=corpus_payload,
        corpus_archive=corpus_archive,
        corpus_bundle=corpus_bundle,
        build_review_payload=build_payload,
        build_review=build_review,
        adapter=adapter,
    )


def preflight_macos_vm_qualification_v2(
    request: MacHostedLinuxVMQualificationRequestV2,
) -> MacHostedLinuxVMQualificationPreflightV2:
    prepared = _prepare(request)
    current_implementation = macos_vm_qualification_operator_v2_implementation_digest()
    if current_implementation != request.operator_implementation_digest:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification operator changed during preflight"
        )
    _require_publication_target_absent(Path(request.publication_directory))
    return MacHostedLinuxVMQualificationPreflightV2(
        request_digest=request.request_digest,
        candidate_digest=prepared.candidate.candidate_digest,
        operational_corpus_input_archive_digest=(
            prepared.corpus_archive.archive_digest
        ),
        build_review_bundle_digest=prepared.build_review.bundle_digest,
        image_manifest_digest=prepared.candidate.image_manifest.manifest_digest,
        host_configuration_digest=prepared.candidate.host_configuration_digest,
        operator_implementation_digest=current_implementation,
    ).with_digest()


def _require_report_matches_candidate(
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    report: MacHostedLinuxVMQualificationReportV2,
) -> None:
    expected = {
        "profile_digest": candidate.profile.profile_digest,
        "assurance_tier": candidate.profile.assurance_tier,
        "operating_system": candidate.profile.operating_system,
        "architecture": candidate.profile.architecture,
        "isolation_backend": candidate.profile.isolation_backend,
        "deployment_configuration_digest": candidate.host_configuration_digest,
        "environment_manifest_digest": candidate.image_manifest.environment_manifest_digest,
        "toolchain_manifest_digest": candidate.image_manifest.toolchain_manifest_digest,
        "image_manifest_digest": candidate.image_manifest.manifest_digest,
        "bootstrap_digest": candidate.guest_bootstrap.bootstrap_digest,
        "host_adapter_implementation_digest": (
            candidate.host_configuration["adapter_implementation"]["digest"]
        ),
        "vm_runner_implementation_digest": (
            candidate.image_manifest.vm_runner_implementation_digest
        ),
        "vm_runner_executable_digest": (
            candidate.image_manifest.vm_runner_executable_digest
        ),
        "guest_agent_implementation_digest": (
            candidate.image_manifest.guest_agent_implementation_digest
        ),
        "executor_implementation_digest": (
            candidate.image_manifest.executor_implementation_digest
        ),
        "operational_corpus_digest": candidate.operational_corpus_digest,
        "operational_validator_checker_identity_digests": (
            candidate.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": (
            candidate.reproduction_only_checker_identity_digests
        ),
    }
    try:
        report.require_valid_digest()
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification report identity is invalid"
        ) from exc
    for field, wanted in expected.items():
        if getattr(report, field) != wanted:
            raise MacOSVMQualificationOperatorV2Error(
                f"Mac VM qualification report {field} differs from the candidate"
            )
    if report.lifecycle_report_digest is None:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification report lacks retained live lifecycle evidence"
        )


def _require_qualification_inputs_match_candidate(
    *,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    bundle: object,
    report: MacHostedLinuxVMQualificationReportV2,
) -> None:
    probe_evidence = getattr(bundle, "probe_evidence", None)
    blobs = getattr(bundle, "blobs", None)
    if type(probe_evidence) is not tuple or type(blobs) is not tuple:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification bundle has an inexact evidence closure"
        )
    by_digest = {
        getattr(item, "payload_digest", None): getattr(item, "payload", None)
        for item in blobs
    }
    suite_payload = by_digest.get(report.qualification_suite_digest)
    if type(suite_payload) is not bytes:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification archive lacks its suite identity"
        )
    suite = _decode_canonical_object(
        suite_payload,
        maximum=4 * 1024 * 1024,
        label="Mac VM qualification suite identity",
    )
    if suite.get("probe_executable_alias") != candidate.qualification_probe_alias:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification suite names a different probe alias"
        )
    observed_memory: set[int] = set()
    try:
        for item in probe_evidence:
            payload = by_digest[item.request_envelope_blob_digest]
            if type(payload) is not bytes:
                raise TypeError("request envelope payload is inexact")
            envelope = LinuxVerifierVMRequestEnvelope.from_bytes(payload)
            observed_memory.add(envelope.run_request.memory_bytes)
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification request envelopes cannot be replayed"
        ) from exc
    if observed_memory != {candidate.qualification_memory_bytes}:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification memory differs from the exact candidate"
        )

    operational_payload = by_digest.get(
        report.operational_qualification_archive_digest
    )
    if type(operational_payload) is not bytes:
        raise MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification archive lacks operational evidence"
        )
    try:
        operational_archive = OperationalQualificationArchiveV2(
            archive_bytes=operational_payload,
            archive_digest=report.operational_qualification_archive_digest,
            report_digest=report.operational_qualification_report_digest,
            corpus_digest=report.operational_corpus_digest,
            size_bytes=len(operational_payload),
        )
        operational_bundle = import_operational_qualification_archive_v2(
            operational_archive
        )
        operational_report = review_operational_qualification_bundle_v2(
            operational_bundle
        )
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "retained operational qualification archive failed replay"
        ) from exc
    if (
        operational_report.report_digest
        != report.operational_qualification_report_digest
        or operational_bundle.corpus.corpus_digest
        != candidate.operational_corpus_digest
        or operational_bundle.corpus.timeout_control_executable_alias
        != candidate.operational_timeout_executable_alias
        or operational_bundle.corpus.timeout_control_seconds
        != candidate.operational_timeout_seconds
        or operational_bundle.corpus.timeout_control_memory_bytes
        != candidate.operational_timeout_memory_bytes
    ):
        raise MacOSVMQualificationOperatorV2Error(
            "retained operational evidence differs from the exact candidate"
        )


def _replay_qualification(
    payload: bytes,
    *,
    manifest_digest: str,
    expected_archive_digest: str | None,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
) -> tuple[QualificationBundleArchiveV2, MacHostedLinuxVMQualificationReportV2]:
    archive = QualificationBundleArchiveV2(
        archive_bytes=payload,
        archive_digest=sha256_digest(payload),
        manifest_digest=manifest_digest,
        bundle_kind=MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
        size_bytes=len(payload),
    )
    if expected_archive_digest is not None and archive.archive_digest != expected_archive_digest:
        raise MacOSVMQualificationOperatorV2Error(
            "persisted qualification archive differs from the live export"
        )
    try:
        bundle = import_mac_vm_qualification_bundle_archive_v2(archive)
        report = review_mac_hosted_linux_vm_qualification_bundle_v2(bundle)
    except Exception as exc:
        raise MacOSVMQualificationOperatorV2Error(
            "persisted Mac VM qualification archive failed strict replay"
        ) from exc
    _require_report_matches_candidate(candidate, report)
    _require_qualification_inputs_match_candidate(
        candidate=candidate,
        bundle=bundle,
        report=report,
    )
    return archive, report


def _artifact(
    name: str,
    payload: bytes,
    *,
    role: str,
) -> MacOSVMQualificationOutputArtifactV2:
    return MacOSVMQualificationOutputArtifactV2(
        relative_path=name,
        role=role,
        payload_digest=sha256_digest(payload),
        size_bytes=len(payload),
    )


@dataclass(frozen=True, slots=True)
class MacHostedLinuxVMQualificationPublicationV2:
    """One fully replayed snapshot of a completed publication."""

    manifest: MacHostedLinuxVMQualificationOutputManifestV2
    request: MacHostedLinuxVMQualificationRequestV2
    candidate: MacHostedLinuxVMVerifierCandidateV2
    corpus_archive: OperationalQualificationCorpusInputArchiveV2
    corpus_bundle: OperationalQualificationCorpusBundleV2
    build_review_bundle: LinuxVerifierVMBuildReviewBundleV2
    qualification_archive: QualificationBundleArchiveV2
    qualification_report: MacHostedLinuxVMQualificationReportV2
    member_digests: tuple[tuple[str, str], ...]


def _parse_publication_payloads(
    payloads: dict[str, bytes],
) -> MacHostedLinuxVMQualificationPublicationV2:
    manifest = parse_macos_vm_qualification_output_manifest_v2(
        payloads[_OUTPUT_MANIFEST_FILE]
    )
    request = parse_macos_vm_qualification_request_v2(payloads[_REQUEST_FILE])
    candidate = _parse_candidate(payloads[_CANDIDATE_FILE])
    corpus_archive, corpus_bundle = _load_corpus(payloads[_CORPUS_ARCHIVE_FILE])
    build_review = _parse_build_review(payloads[_BUILD_REVIEW_FILE])
    _require_static_input_links(
        candidate=candidate,
        corpus_archive=corpus_archive,
        corpus_bundle=corpus_bundle,
        build_review=build_review,
    )
    qualification, report = _replay_qualification(
        payloads[_QUALIFICATION_ARCHIVE_FILE],
        manifest_digest=manifest.qualification_archive_manifest_digest,
        expected_archive_digest=manifest.qualification_archive_digest,
        candidate=candidate,
    )
    artifacts = tuple(
        sorted(
            (
                _artifact(_REQUEST_FILE, payloads[_REQUEST_FILE], role="request"),
                _artifact(_CANDIDATE_FILE, payloads[_CANDIDATE_FILE], role="candidate"),
                _artifact(
                    _CORPUS_ARCHIVE_FILE,
                    payloads[_CORPUS_ARCHIVE_FILE],
                    role="operational-corpus-input",
                ),
                _artifact(
                    _BUILD_REVIEW_FILE,
                    payloads[_BUILD_REVIEW_FILE],
                    role="build-review-bundle",
                ),
                _artifact(
                    _QUALIFICATION_ARCHIVE_FILE,
                    payloads[_QUALIFICATION_ARCHIVE_FILE],
                    role="qualification-archive",
                ),
            ),
            key=lambda item: item.relative_path,
        )
    )
    expected = {
        "request_digest": request.request_digest,
        "candidate_digest": candidate.candidate_digest,
        "operator_implementation_digest": request.operator_implementation_digest,
        "operational_corpus_input_archive_digest": corpus_archive.archive_digest,
        "operational_corpus_digest": corpus_archive.corpus_digest,
        "build_review_bundle_digest": build_review.bundle_digest,
        "image_manifest_digest": candidate.image_manifest.manifest_digest,
        "host_configuration_digest": candidate.host_configuration_digest,
        "qualification_archive_digest": qualification.archive_digest,
        "qualification_archive_manifest_digest": qualification.manifest_digest,
        "qualification_report_digest": report.report_digest,
        "lifecycle_report_digest": report.lifecycle_report_digest,
        "artifacts": artifacts,
    }
    for field, wanted in expected.items():
        if getattr(manifest, field) != wanted:
            raise MacOSVMQualificationOperatorV2Error(
                f"qualification publication manifest {field} differs from retained evidence"
            )
    request_expected = {
        "profile_id": candidate.profile.profile_id,
        "profile_version": candidate.profile.profile_version,
        "expected_candidate_digest": candidate.candidate_digest,
        "operational_corpus_input_archive_digest": corpus_archive.archive_digest,
        "operational_corpus_digest": corpus_archive.corpus_digest,
        "build_review_bundle_digest": build_review.bundle_digest,
        "image_manifest_digest": candidate.image_manifest.manifest_digest,
        "host_configuration_digest": candidate.host_configuration_digest,
        "host_artifacts": _host_artifacts(candidate),
        "temporary_parent": candidate.host_configuration["temporary_parent"]["path"],
    }
    for field, wanted in request_expected.items():
        if getattr(request, field) != wanted:
            raise MacOSVMQualificationOperatorV2Error(
                f"retained request {field} differs from retained evidence"
            )
    return MacHostedLinuxVMQualificationPublicationV2(
        manifest=manifest,
        request=request,
        candidate=candidate,
        corpus_archive=corpus_archive,
        corpus_bundle=corpus_bundle,
        build_review_bundle=build_review,
        qualification_archive=qualification,
        qualification_report=report,
        member_digests=tuple(
            (name, sha256_digest(payload)) for name, payload in sorted(payloads.items())
        ),
    )


def run_macos_vm_qualification_v2(
    request: MacHostedLinuxVMQualificationRequestV2,
) -> MacHostedLinuxVMQualificationOutputManifestV2:
    """Run, replay, recapture, and publish one live authority-inert package."""

    prepared = _prepare(request)
    publication: _PinnedPublication | None = None
    manifest_identity: tuple[int, ...] | None = None
    completion_publication = _CompletionPublicationStateV2()
    manifest: MacHostedLinuxVMQualificationOutputManifestV2 | None = None
    primary: BaseException | None = None
    try:
        publication = _create_publication(Path(request.publication_directory))
        for name, payload, label in (
            (_REQUEST_FILE, prepared.request_payload, "retained qualification request"),
            (_CANDIDATE_FILE, prepared.candidate_payload, "retained Mac VM candidate"),
            (_CORPUS_ARCHIVE_FILE, prepared.corpus_payload, "retained operational corpus"),
            (_BUILD_REVIEW_FILE, prepared.build_review_payload, "retained build review"),
        ):
            _write_publication_member(publication, name, payload, label=label)

        archive = run_and_export_mac_hosted_linux_vm_qualification_evidence_v2(
            candidate=prepared.candidate,
            host_adapter=prepared.adapter,
            build_review_bundle=prepared.build_review,
            operational_corpus_bundle=prepared.corpus_bundle,
            archive_path=None,
        )
        _write_publication_member(
            publication,
            _QUALIFICATION_ARCHIVE_FILE,
            archive.archive_bytes,
            label="retained Mac VM qualification archive",
        )

        # Re-read all external inputs and independently reconstruct the live
        # adapter before the sole completion record is allowed to exist.
        reread = _read_source_inputs(
            candidate_path=Path(request.candidate_path),
            corpus_path=Path(request.operational_corpus_input_archive_path),
            build_review_path=Path(request.build_review_bundle_path),
        )
        if (
            reread[0] != prepared.candidate_payload
            or reread[2] != prepared.corpus_payload
            or reread[5] != prepared.build_review_payload
        ):
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM qualification source records changed during execution"
            )
        recaptured, _adapter_after = _recapture_candidate(
            candidate=prepared.candidate,
            corpus_bundle=prepared.corpus_bundle,
            build_review=prepared.build_review,
        )
        if recaptured != prepared.candidate:
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM candidate drifted after qualification"
            )
        current_implementation = macos_vm_qualification_operator_v2_implementation_digest()
        if current_implementation != request.operator_implementation_digest:
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM qualification operator changed during execution"
            )

        payloads, identities = _load_publication_snapshot(publication, completed=False)
        retained_request = parse_macos_vm_qualification_request_v2(
            payloads[_REQUEST_FILE]
        )
        retained_candidate = _parse_candidate(payloads[_CANDIDATE_FILE])
        retained_corpus, retained_corpus_bundle = _load_corpus(
            payloads[_CORPUS_ARCHIVE_FILE]
        )
        retained_build = _parse_build_review(payloads[_BUILD_REVIEW_FILE])
        _require_static_input_links(
            candidate=retained_candidate,
            corpus_archive=retained_corpus,
            corpus_bundle=retained_corpus_bundle,
            build_review=retained_build,
        )
        retained_archive, report = _replay_qualification(
            payloads[_QUALIFICATION_ARCHIVE_FILE],
            manifest_digest=archive.manifest_digest,
            expected_archive_digest=archive.archive_digest,
            candidate=retained_candidate,
        )
        if (
            retained_request != request
            or retained_candidate != prepared.candidate
            or retained_corpus.archive_bytes != prepared.corpus_archive.archive_bytes
            or retained_build != prepared.build_review
        ):
            raise MacOSVMQualificationOperatorV2Error(
                "retained pre-manifest evidence differs from live inputs"
            )
        artifacts = tuple(
            sorted(
                (
                    _artifact(_REQUEST_FILE, payloads[_REQUEST_FILE], role="request"),
                    _artifact(_CANDIDATE_FILE, payloads[_CANDIDATE_FILE], role="candidate"),
                    _artifact(
                        _CORPUS_ARCHIVE_FILE,
                        payloads[_CORPUS_ARCHIVE_FILE],
                        role="operational-corpus-input",
                    ),
                    _artifact(
                        _BUILD_REVIEW_FILE,
                        payloads[_BUILD_REVIEW_FILE],
                        role="build-review-bundle",
                    ),
                    _artifact(
                        _QUALIFICATION_ARCHIVE_FILE,
                        payloads[_QUALIFICATION_ARCHIVE_FILE],
                        role="qualification-archive",
                    ),
                ),
                key=lambda item: item.relative_path,
            )
        )
        assert report.lifecycle_report_digest is not None
        manifest = MacHostedLinuxVMQualificationOutputManifestV2(
            request_digest=request.request_digest,
            candidate_digest=retained_candidate.candidate_digest,
            operator_implementation_digest=current_implementation,
            operational_corpus_input_archive_digest=retained_corpus.archive_digest,
            operational_corpus_digest=retained_corpus.corpus_digest,
            build_review_bundle_digest=retained_build.bundle_digest,
            image_manifest_digest=retained_candidate.image_manifest.manifest_digest,
            host_configuration_digest=retained_candidate.host_configuration_digest,
            qualification_archive_digest=retained_archive.archive_digest,
            qualification_archive_manifest_digest=retained_archive.manifest_digest,
            qualification_report_digest=report.report_digest,
            lifecycle_report_digest=report.lifecycle_report_digest,
            artifacts=artifacts,
        ).with_digest()
        manifest_payload = manifest.to_bytes()

        def require_commit_boundary_stable() -> None:
            # Source custody and live host bindings are not derivable from the
            # completed package. Recheck them immediately before mode 0400
            # makes the manifest consumable by an independent reviewer.
            commit_reread = _read_source_inputs(
                candidate_path=Path(request.candidate_path),
                corpus_path=Path(request.operational_corpus_input_archive_path),
                build_review_path=Path(request.build_review_bundle_path),
            )
            if (
                commit_reread[0] != prepared.candidate_payload
                or commit_reread[2] != prepared.corpus_payload
                or commit_reread[5] != prepared.build_review_payload
            ):
                raise MacOSVMQualificationOperatorV2Error(
                    "Mac VM source records changed at the completion commit boundary"
                )
            commit_candidate, _commit_adapter = _recapture_candidate(
                candidate=prepared.candidate,
                corpus_bundle=prepared.corpus_bundle,
                build_review=prepared.build_review,
            )
            if commit_candidate != prepared.candidate:
                raise MacOSVMQualificationOperatorV2Error(
                    "Mac VM candidate drifted at the completion commit boundary"
                )
            _require_precommit_snapshot_stable(
                publication,
                identities,
                len(manifest_payload),
            )
            if (
                macos_vm_qualification_operator_v2_implementation_digest()
                != current_implementation
            ):
                raise MacOSVMQualificationOperatorV2Error(
                    "Mac VM operator changed at the completion commit boundary"
                )

        manifest_identity = _publish_completion_member(
            publication,
            manifest_payload,
            publication_state=completion_publication,
            precommit_check=require_commit_boundary_stable,
        )
        if manifest_identity != completion_publication.manifest_identity:
            raise MacOSVMQualificationOperatorV2Error(
                "completion publication returned an inconsistent identity"
            )
        retained_manifest, retained_identity = _read_publication_member(
            publication,
            _OUTPUT_MANIFEST_FILE,
        )
        if (
            retained_identity != manifest_identity
            or retained_manifest != manifest_payload
            or parse_macos_vm_qualification_output_manifest_v2(retained_manifest)
            != manifest
        ):
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM completion manifest changed during publication"
            )
        completed_identities = dict(identities)
        completed_identities[_OUTPUT_MANIFEST_FILE] = retained_identity
        durable_sync_v2(publication.directory_descriptor)
        durable_sync_v2(publication.parent_descriptor)
        _require_snapshot_stable(
            publication,
            completed_identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
        if (
            macos_vm_qualification_operator_v2_implementation_digest()
            != current_implementation
        ):
            raise MacOSVMQualificationOperatorV2Error(
                "Mac VM qualification operator changed during publication"
            )
    except BaseException as exc:
        primary = exc
    close_error: OSError | None = None
    try:
        close_error = _close_publication(publication)
    except BaseException as exc:
        if primary is None:
            primary = exc
    published_manifest_identity = completion_publication.manifest_identity
    if primary is not None and published_manifest_identity is not None:
        commit_cause = primary
        primary = MacOSVMQualificationOperatorV2Error(
            "Mac VM qualification failed after its completion commit; the "
            "manifest was preserved and requires independent verification"
        )
        primary.__cause__ = commit_cause
    if primary is not None:
        raise primary
    # Both capabilities are read-only and all durable data was already fsynced
    # and revalidated.  Their close outcome cannot change a completed result.
    del close_error
    assert manifest is not None
    return manifest


def acquire_macos_vm_qualification_publication_v2(
    publication_directory: Path,
) -> MacHostedLinuxVMQualificationPublicationV2:
    """Pin, replay, and return one completed publication snapshot."""

    publication = _open_publication(publication_directory)
    primary: BaseException | None = None
    acquired: MacHostedLinuxVMQualificationPublicationV2 | None = None
    try:
        payloads, identities = _load_publication_snapshot(publication, completed=True)
        acquired = _parse_publication_payloads(payloads)
        _require_snapshot_stable(
            publication,
            identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
    except BaseException as exc:
        primary = exc
    close_error = _close_publication(publication)
    if primary is not None:
        raise primary
    # Reviewer acquisition holds only read-only capabilities after replay.
    del close_error
    assert acquired is not None
    return acquired


def verify_macos_vm_qualification_output_v2(
    publication_directory: Path,
) -> MacHostedLinuxVMQualificationOutputManifestV2:
    """Reopen a completed publication and replay every retained member."""

    return acquire_macos_vm_qualification_publication_v2(
        publication_directory
    ).manifest


__all__ = [
    "MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE",
    "MACOS_VM_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE",
    "MACOS_VM_QUALIFICATION_REQUEST_V2_RECORD_TYPE",
    "MAX_MACOS_VM_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES",
    "MAX_MACOS_VM_QUALIFICATION_REQUEST_V2_BYTES",
    "MacHostedLinuxVMQualificationOutputManifestV2",
    "MacHostedLinuxVMQualificationPreflightV2",
    "MacHostedLinuxVMQualificationPublicationV2",
    "MacHostedLinuxVMQualificationRequestV2",
    "MacOSVMQualificationHostArtifactV2",
    "MacOSVMQualificationOperatorV2Error",
    "MacOSVMQualificationOutputArtifactV2",
    "acquire_macos_vm_qualification_publication_v2",
    "create_macos_vm_qualification_request_v2",
    "macos_vm_qualification_operator_v2_implementation_digest",
    "parse_macos_vm_qualification_output_manifest_v2",
    "parse_macos_vm_qualification_request_v2",
    "preflight_macos_vm_qualification_v2",
    "read_macos_vm_qualification_request_v2",
    "run_macos_vm_qualification_v2",
    "verify_macos_vm_qualification_output_v2",
    "write_macos_vm_qualification_request_v2",
]
