"""Manifest-last, authority-inert native Darwin V2 qualification operator.

The deployment and qualification modules expose deliberately low-level record
and execution primitives.  This module is the installed operator boundary: it
binds one committed candidate and one committed operational corpus into a
canonical request, recaptures the candidate from the live host before and
after qualification, independently replays the exported qualification, and
publishes a private evidence directory whose manifest is the sole completion
record and is committed last.

Nothing in this module creates a deployment review, approval, authority-state
entry, resolver, claim upgrade, or research-journal event.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Callable, ClassVar, Final

from ._verification_filesystem_safety_v2 import (
    durable_sync_v2,
    require_no_extended_darwin_acl_v2,
)
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import StrictModel
from .verification_native_darwin_deployment_v2 import (
    MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
    NativeDarwinRuntimeClosureReviewV2,
    NativeDarwinVerifierCandidateV2,
    capture_native_darwin_verifier_candidate_v2,
    parse_native_darwin_runtime_closure_review_v2,
    parse_native_darwin_verifier_candidate_v2,
    reconstruct_native_darwin_executor_v2,
)
from .verification_native_darwin_environment_v2 import (
    NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2,
    NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2,
)
from .verification_native_darwin_qualification_v2 import (
    NativeDarwinQualificationReportV2,
    native_darwin_qualification_source_closure_v2,
    review_native_darwin_qualification_bundle_v2,
    run_native_darwin_qualification_v2 as run_native_darwin_qualification_harness_v2,
)
from .verification_operational_qualification_v2 import (
    MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusInputArchiveV2,
    load_operational_qualification_corpus_input_archive_v2,
    review_operational_qualification_corpus_v2,
)
from .verification_qualification_archive_v2 import (
    MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
    NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
    export_qualification_bundle_archive_v2,
    import_native_darwin_qualification_bundle_archive_v2,
)


NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-verifier-qualification-request/2"
)
NATIVE_DARWIN_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-verifier-qualification-preflight/2"
)
NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-verifier-qualification-output-manifest/2"
)

MAX_NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_BYTES: Final = 8 * 1024 * 1024
MAX_NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES: Final = 4 * 1024 * 1024

_REQUEST_FILE: Final = "request.json"
_CLOSURE_REVIEW_FILE: Final = "runtime-closure-review.json"
_CORPUS_ARCHIVE_FILE: Final = "operational-corpus-input-v2.json"
_CANDIDATE_FILE: Final = "candidate.json"
_QUALIFICATION_ARCHIVE_FILE: Final = "qualification.tar"
_OUTPUT_MANIFEST_FILE: Final = "manifest.json"
_ARTIFACT_ROLE_PATHS: Final = {
    "request": _REQUEST_FILE,
    "runtime-closure-review": _CLOSURE_REVIEW_FILE,
    "operational-corpus-input": _CORPUS_ARCHIVE_FILE,
    "candidate": _CANDIDATE_FILE,
    "qualification-archive": _QUALIFICATION_ARCHIVE_FILE,
}
_ARTIFACT_ROLES: Final = frozenset(_ARTIFACT_ROLE_PATHS)
_ARTIFACT_LIMITS: Final = {
    _REQUEST_FILE: MAX_NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_BYTES,
    _CLOSURE_REVIEW_FILE: MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
    _CORPUS_ARCHIVE_FILE: (
        MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES
    ),
    _CANDIDATE_FILE: MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
    _QUALIFICATION_ARCHIVE_FILE: MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
    _OUTPUT_MANIFEST_FILE: MAX_NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
}
_COMPLETED_PUBLICATION_NAMES: Final = frozenset(_ARTIFACT_LIMITS)
_MAX_PUBLICATION_DIRECTORY_ENTRIES: Final = len(_COMPLETED_PUBLICATION_NAMES) + 2
_READ_CHUNK_BYTES: Final = 1024 * 1024
_PROFILE_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._+-]{0,127}(?:/[1-9][0-9]*)?\Z")
_ROLE_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")
_ARTIFACT_PATH_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")
_OPERATOR_IMPLEMENTATION_PROFILE: Final = (
    "proofgraph.native-darwin-verifier-qualification-operator/2"
)
_OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES: Final = (
    native_darwin_qualification_source_closure_v2()
)


class NativeDarwinQualificationOperatorV2Error(IntegrityError):
    """A native Darwin qualification operation is unsafe or inconsistent."""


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
    value: object,
    *,
    field: str,
    nonempty: bool = False,
) -> tuple[str, ...]:
    if (
        type(value) is not tuple
        or (nonempty and not value)
        or value != tuple(sorted(set(value)))
    ):
        raise _schema_error(field, "must be a sorted unique exact digest array")
    for item in value:
        _require_digest(item, field=field)
    return value


def _require_absolute_path(value: object, *, field: str) -> str:
    if (
        type(value) is not str
        or not value
        or value == "/"
        or value.startswith("//")
        or "\x00" in value
    ):
        raise _schema_error(field, "must be a normalized absolute non-root POSIX path")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must be valid UTF-8") from exc
    selected = PurePosixPath(value)
    if (
        len(encoded) > 64 * 1024
        or not selected.is_absolute()
        or selected.as_posix() != value
        or any(part in {"", ".", ".."} for part in selected.parts[1:])
    ):
        raise _schema_error(field, "must be a normalized absolute non-root POSIX path")
    return value


def _is_within(path: str, root: str) -> bool:
    selected = PurePosixPath(path)
    boundary = PurePosixPath(root)
    return selected == boundary or boundary in selected.parents


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationCriticalFileV2(StrictModel):
    """One role/path/content binding needed to reproduce live recapture."""

    role: str
    absolute_path: str
    content_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if type(self.role) is not str or _ROLE_RE.fullmatch(self.role) is None:
            raise _schema_error(f"{name}.role", "is not canonical")
        _require_absolute_path(self.absolute_path, field=f"{name}.absolute_path")
        _require_digest(self.content_digest, field=f"{name}.content_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationRequestV2(StrictModel):
    """Complete explicit contract for one live native Darwin qualification."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    request_digest: str = ""
    record_type: str = NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_RECORD_TYPE
    profile_id: str
    profile_version: int
    operator_implementation_digest: str
    expected_candidate_digest: str
    candidate_path: str
    runtime_closure_review_path: str
    runtime_closure_review_digest: str
    deployment_configuration_record_digest: str
    environment_manifest_digest: str
    runtime_closure_digest: str
    operational_corpus_input_archive_path: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    critical_files: tuple[NativeDarwinQualificationCriticalFileV2, ...]
    candidate_core_component_digests: tuple[str, ...]
    candidate_domain_component_digests: tuple[str, ...]
    execution_roots: tuple[str, ...]
    qualification_root: str
    publication_directory: str
    independent_runtime_closure_review_required: bool = True
    external_deployment_review_required: bool = True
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
        if self.record_type != NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(self.request_digest, field=f"{name}.request_digest", draft=True)
        if type(self.profile_id) is not str or _PROFILE_ID_RE.fullmatch(self.profile_id) is None:
            raise _schema_error(f"{name}.profile_id", "is not canonical")
        if type(self.profile_version) is not int or self.profile_version < 1:
            raise _schema_error(f"{name}.profile_version", "must be positive")
        for field in (
            "operator_implementation_digest",
            "expected_candidate_digest",
            "runtime_closure_review_digest",
            "deployment_configuration_record_digest",
            "environment_manifest_digest",
            "runtime_closure_digest",
            "operational_corpus_input_archive_digest",
            "operational_corpus_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        for field in (
            "candidate_path",
            "runtime_closure_review_path",
            "operational_corpus_input_archive_path",
            "qualification_root",
            "publication_directory",
        ):
            _require_absolute_path(getattr(self, field), field=f"{name}.{field}")
        if (
            type(self.critical_files) is not tuple
            or not self.critical_files
            or any(type(item) is not NativeDarwinQualificationCriticalFileV2 for item in self.critical_files)
        ):
            raise _schema_error(f"{name}.critical_files", "must be a nonempty exact array")
        ordering = tuple((item.role, item.absolute_path) for item in self.critical_files)
        if ordering != tuple(sorted(set(ordering))):
            raise _schema_error(f"{name}.critical_files", "must be role/path-sorted and unique")
        if len({item.role for item in self.critical_files}) != len(self.critical_files):
            raise _schema_error(f"{name}.critical_files", "contains duplicate roles")
        if len({item.absolute_path for item in self.critical_files}) != len(self.critical_files):
            raise _schema_error(f"{name}.critical_files", "contains duplicate paths")
        _require_digest_tuple(
            self.candidate_core_component_digests,
            field=f"{name}.candidate_core_component_digests",
            nonempty=True,
        )
        _require_digest_tuple(
            self.candidate_domain_component_digests,
            field=f"{name}.candidate_domain_component_digests",
        )
        if (
            type(self.execution_roots) is not tuple
            or not self.execution_roots
            or self.execution_roots != tuple(sorted(set(self.execution_roots)))
        ):
            raise _schema_error(f"{name}.execution_roots", "must be sorted, unique, and nonempty")
        for index, root in enumerate(self.execution_roots):
            _require_absolute_path(root, field=f"{name}.execution_roots[{index}]")
        if not any(
            self.qualification_root != root and _is_within(self.qualification_root, root)
            for root in self.execution_roots
        ):
            raise _schema_error(
                f"{name}.qualification_root",
                "must be a dedicated strict descendant of one execution root",
            )
        sources = (
            self.candidate_path,
            self.runtime_closure_review_path,
            self.operational_corpus_input_archive_path,
        )
        if len(set(sources)) != len(sources):
            raise _schema_error(name, "persisted source paths must be distinct")
        if any(any(_is_within(source, root) for root in self.execution_roots) for source in sources):
            raise _schema_error(name, "persisted source paths must be outside every execution root")
        if any(
            _is_within(self.publication_directory, root)
            or _is_within(root, self.publication_directory)
            for root in self.execution_roots
        ):
            raise _schema_error(
                f"{name}.publication_directory",
                "must be disjoint from every execution root",
            )
        if any(
            _is_within(source, self.publication_directory)
            or _is_within(self.publication_directory, source)
            for source in sources
        ):
            raise _schema_error(
                f"{name}.publication_directory",
                "must be disjoint from every persisted source",
            )
        if any(
            _is_within(item.absolute_path, self.publication_directory)
            for item in self.critical_files
        ):
            raise _schema_error(
                f"{name}.publication_directory",
                "must not contain a candidate critical file",
            )
        if (
            self.independent_runtime_closure_review_required is not True
            or self.external_deployment_review_required is not True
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
            raise _schema_error(name, "must preserve the authority-inert operator boundary")

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_BYTES:
            raise SchemaValidationError("native Darwin qualification request exceeds its cap")
        return payload


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationPreflightV2(StrictModel):
    """Content-addressed observation that every live input currently aligns."""

    IDENTITY_FIELD: ClassVar[str] = "preflight_digest"

    schema_version: int = SCHEMA_VERSION
    preflight_digest: str = ""
    record_type: str = NATIVE_DARWIN_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE
    request_digest: str
    candidate_digest: str
    operator_implementation_digest: str
    deployment_configuration_record_digest: str
    environment_manifest_digest: str
    runtime_closure_digest: str
    runtime_closure_review_digest: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    execution_roots: tuple[str, ...]
    qualification_root: str
    publication_directory: str
    producer_assertion_only: bool = True
    producer_asserted_live_executor_reconstructed: bool = True
    producer_asserted_live_candidate_recaptured: bool = True
    producer_asserted_runtime_closure_review_rechecked: bool = True
    producer_asserted_source_records_reread: bool = True
    producer_asserted_qualification_root_empty_before_preflight: bool = True
    producer_asserted_qualification_root_empty_after_preflight: bool = True
    qualification_executed: bool = False
    authority_effect: str = "none"
    qualification_created: bool = False
    deployment_review_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_DARWIN_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "preflight_digest",
            "request_digest",
            "candidate_digest",
            "operator_implementation_digest",
            "deployment_configuration_record_digest",
            "environment_manifest_digest",
            "runtime_closure_digest",
            "runtime_closure_review_digest",
            "operational_corpus_input_archive_digest",
            "operational_corpus_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "preflight_digest",
            )
        if (
            type(self.execution_roots) is not tuple
            or not self.execution_roots
            or self.execution_roots != tuple(sorted(set(self.execution_roots)))
        ):
            raise _schema_error(f"{name}.execution_roots", "must be sorted, unique, and nonempty")
        for index, root in enumerate(self.execution_roots):
            _require_absolute_path(root, field=f"{name}.execution_roots[{index}]")
        _require_absolute_path(self.qualification_root, field=f"{name}.qualification_root")
        _require_absolute_path(self.publication_directory, field=f"{name}.publication_directory")
        if (
            self.producer_assertion_only is not True
            or self.producer_asserted_live_executor_reconstructed is not True
            or self.producer_asserted_live_candidate_recaptured is not True
            or self.producer_asserted_runtime_closure_review_rechecked is not True
            or self.producer_asserted_source_records_reread is not True
            or self.producer_asserted_qualification_root_empty_before_preflight is not True
            or self.producer_asserted_qualification_root_empty_after_preflight is not True
            or self.qualification_executed is not False
            or self.authority_effect != "none"
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
        ):
            raise _schema_error(name, "must describe only an authority-inert preflight")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationOutputArtifactV2(StrictModel):
    """One immutable non-manifest member of a completed publication."""

    relative_path: str
    role: str
    payload_digest: str
    size_bytes: int
    mode: int = 0o400

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if type(self.relative_path) is not str or _ARTIFACT_PATH_RE.fullmatch(self.relative_path) is None:
            raise _schema_error(f"{name}.relative_path", "is not canonical")
        if self.role not in _ARTIFACT_ROLES:
            raise _schema_error(f"{name}.role", "is not a closed output role")
        if self.relative_path != _ARTIFACT_ROLE_PATHS[self.role]:
            raise _schema_error(name, "role and output path differ")
        _require_digest(self.payload_digest, field=f"{name}.payload_digest")
        if type(self.size_bytes) is not int or self.size_bytes <= 0:
            raise _schema_error(f"{name}.size_bytes", "must be positive")
        if self.mode != 0o400:
            raise _schema_error(f"{name}.mode", "must be exactly 0400")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationOutputManifestV2(StrictModel):
    """Sole durable completion record for one native Darwin operator run."""

    IDENTITY_FIELD: ClassVar[str] = "output_manifest_digest"

    schema_version: int = SCHEMA_VERSION
    output_manifest_digest: str = ""
    record_type: str = NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE
    request_digest: str
    candidate_digest: str
    operator_implementation_digest: str
    deployment_configuration_record_digest: str
    environment_manifest_digest: str
    runtime_closure_digest: str
    runtime_closure_review_digest: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    qualification_archive_digest: str
    qualification_archive_manifest_digest: str
    qualification_report_digest: str
    execution_roots: tuple[str, ...]
    qualification_root: str
    artifacts: tuple[NativeDarwinQualificationOutputArtifactV2, ...]
    producer_assertion_only: bool = True
    producer_asserted_candidate_recaptured_before_qualification: bool = True
    producer_asserted_candidate_recaptured_after_qualification: bool = True
    producer_asserted_runtime_closure_review_rechecked: bool = True
    producer_asserted_source_records_reread_after_qualification: bool = True
    producer_asserted_qualification_archive_reread_replayed_and_rechecked: bool = True
    producer_asserted_qualification_root_empty_before_qualification: bool = True
    producer_asserted_qualification_root_empty_after_qualification: bool = True
    external_deployment_review_required: bool = True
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
        if self.record_type != NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "output_manifest_digest",
            "request_digest",
            "candidate_digest",
            "operator_implementation_digest",
            "deployment_configuration_record_digest",
            "environment_manifest_digest",
            "runtime_closure_digest",
            "runtime_closure_review_digest",
            "operational_corpus_input_archive_digest",
            "operational_corpus_digest",
            "qualification_archive_digest",
            "qualification_archive_manifest_digest",
            "qualification_report_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "output_manifest_digest",
            )
        if (
            type(self.execution_roots) is not tuple
            or not self.execution_roots
            or self.execution_roots != tuple(sorted(set(self.execution_roots)))
        ):
            raise _schema_error(f"{name}.execution_roots", "must be sorted, unique, and nonempty")
        for index, root in enumerate(self.execution_roots):
            _require_absolute_path(root, field=f"{name}.execution_roots[{index}]")
        _require_absolute_path(self.qualification_root, field=f"{name}.qualification_root")
        if (
            type(self.artifacts) is not tuple
            or len(self.artifacts) != len(_ARTIFACT_ROLES)
            or any(type(item) is not NativeDarwinQualificationOutputArtifactV2 for item in self.artifacts)
            or tuple(item.relative_path for item in self.artifacts)
            != tuple(sorted(item.relative_path for item in self.artifacts))
            or {item.role for item in self.artifacts} != _ARTIFACT_ROLES
        ):
            raise _schema_error(f"{name}.artifacts", "must contain the exact path-sorted output inventory")
        if (
            self.producer_assertion_only is not True
            or self.producer_asserted_candidate_recaptured_before_qualification is not True
            or self.producer_asserted_candidate_recaptured_after_qualification is not True
            or self.producer_asserted_runtime_closure_review_rechecked is not True
            or self.producer_asserted_source_records_reread_after_qualification is not True
            or self.producer_asserted_qualification_archive_reread_replayed_and_rechecked is not True
            or self.producer_asserted_qualification_root_empty_before_qualification is not True
            or self.producer_asserted_qualification_root_empty_after_qualification is not True
            or self.external_deployment_review_required is not True
            or self.authority_effect != "none"
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
            or self.claim_status_modified
            or self.research_journal_modified
        ):
            raise _schema_error(name, "must describe only authority-inert retained evidence")

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES:
            raise SchemaValidationError("native Darwin qualification manifest exceeds its cap")
        return payload


def native_darwin_qualification_operator_v2_implementation_digest() -> str:
    """Identify the exact source closure of the live evidence producer."""

    root = Path(__file__).resolve().parent
    try:
        sources = {
            name: sha256_digest((root / name).read_bytes())
            for name in _OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES
        }
    except OSError as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification operator source set is unavailable"
        ) from exc
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": _OPERATOR_IMPLEMENTATION_PROFILE,
                "source_digests": sources,
            }
        )
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value) > 128:
        raise ValueError("JSON integer is excessive")
    return int(value)


def _reject_json_number(_value: str) -> float:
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
        elif isinstance(current, str) and len(current.encode("utf-8")) > 8 * 1024 * 1024:
            raise ValueError("JSON string is excessive")
        if items > 250_000:
            raise ValueError("JSON item count is excessive")


def _decode_canonical_object(
    payload: bytes,
    *,
    maximum: int,
    label: str,
) -> dict[str, object]:
    if type(payload) is not bytes or not payload or len(payload) > maximum:
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} payload is absent or excessive"
        )
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_int=_bounded_int,
            parse_float=_reject_json_number,
            parse_constant=_reject_json_number,
        )
        _require_json_bounds(decoded)
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} is not strict bounded JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} is not one canonical JSON object"
        )
    return decoded


def parse_native_darwin_qualification_request_v2(
    payload: bytes,
) -> NativeDarwinQualificationRequestV2:
    decoded = _decode_canonical_object(
        payload,
        maximum=MAX_NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_BYTES,
        label="native Darwin qualification request",
    )
    try:
        request = NativeDarwinQualificationRequestV2.from_dict(decoded)
        request.require_valid_digest()
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification request is invalid"
        ) from exc
    if type(request) is not NativeDarwinQualificationRequestV2:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification request type is inexact"
        )
    return request


def parse_native_darwin_qualification_output_manifest_v2(
    payload: bytes,
) -> NativeDarwinQualificationOutputManifestV2:
    decoded = _decode_canonical_object(
        payload,
        maximum=MAX_NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
        label="native Darwin qualification output manifest",
    )
    try:
        manifest = NativeDarwinQualificationOutputManifestV2.from_dict(decoded)
        manifest.require_valid_digest()
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification output manifest is invalid"
        ) from exc
    if type(manifest) is not NativeDarwinQualificationOutputManifestV2:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification output manifest type is inexact"
        )
    return manifest


def _stable_file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_nlink,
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
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} must be an exact pathlib.Path"
        )
    try:
        _require_absolute_path(path.as_posix(), field=label)
    except SchemaValidationError as exc:
        raise NativeDarwinQualificationOperatorV2Error(str(exc)) from exc
    return path


def _no_symlink_components(path: Path, *, label: str) -> os.stat_result:
    cursor = Path(path.anchor)
    try:
        metadata = os.lstat(cursor)
        for component in path.parts[1:]:
            cursor = cursor / component
            metadata = os.lstat(cursor)
            if stat.S_ISLNK(metadata.st_mode):
                raise NativeDarwinQualificationOperatorV2Error(
                    f"{label} path contains a symbolic link"
                )
    except NativeDarwinQualificationOperatorV2Error:
        raise
    except OSError as exc:
        raise NativeDarwinQualificationOperatorV2Error(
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
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} parent is not a trusted non-shared-writable directory"
        )


def _require_no_extended_acl(descriptor: int, *, label: str) -> None:
    try:
        require_no_extended_darwin_acl_v2(descriptor, label=label)
    except OSError as exc:
        raise NativeDarwinQualificationOperatorV2Error(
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
    _require_safe_parent(
        expected,
        label=label,
        current_owner=current_owner,
    )
    descriptor: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(exact.parent, flags)
        observed = os.fstat(descriptor)
        _require_safe_parent(
            observed,
            label=label,
            current_owner=current_owner,
        )
        _require_no_extended_acl(descriptor, label=f"{label} parent")
        if _stable_directory_identity(observed) != _stable_directory_identity(
            expected
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                f"{label} parent changed while opening"
            )
    except BaseException:
        if descriptor is not None:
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
    opened = os.fstat(descriptor)
    _require_no_extended_acl(descriptor, label=f"{label} parent")
    if (
        _stable_directory_identity(named) != identity
        or _stable_directory_identity(opened) != identity
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} parent path was substituted"
        )


def _require_private_file(
    metadata: os.stat_result,
    *,
    maximum: int,
    label: str,
    current_owner: bool,
) -> None:
    owners = {os.geteuid()} if current_owner else {0, os.geteuid()}
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in owners
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or not 0 < metadata.st_size <= maximum
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} must be one trusted-owner mode-0400 single-link regular file"
        )


def _read_descriptor(descriptor: int, size: int, *, label: str) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            raise NativeDarwinQualificationOperatorV2Error(f"{label} ended early")
        chunks.append(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} grew while being read"
        )
    return b"".join(chunks)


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
    primary: BaseException | None = None
    payload: bytes | None = None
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
            raise NativeDarwinQualificationOperatorV2Error(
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
            raise NativeDarwinQualificationOperatorV2Error(
                f"{label} changed while being read"
            )
        _require_parent_stable(
            exact,
            parent,
            parent_identity,
            label=label,
        )
    except BaseException as exc:
        primary = exc
    close_error: OSError | None = None
    for value in (descriptor, parent):
        if value is None:
            continue
        try:
            os.close(value)
        except OSError as exc:
            close_error = close_error or exc
    if primary is not None:
        if isinstance(primary, NativeDarwinQualificationOperatorV2Error):
            raise primary
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} cannot be read safely"
        ) from primary
    if close_error is not None:
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} descriptors could not be closed safely"
        ) from close_error
    assert payload is not None
    return payload


def _publish_private_at(
    parent_descriptor: int,
    name: str,
    payload: bytes,
    *,
    maximum: int,
    label: str,
    require_parent_stable: Callable[[], None] | None = None,
    precommit_check: Callable[[], None] | None = None,
    on_commit: Callable[[tuple[int, ...]], None] | None = None,
) -> tuple[int, ...]:
    try:
        result = publish_mode_gated_file_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=payload,
            maximum_bytes=maximum,
            label=label,
            require_parent_stable=require_parent_stable,
            precommit_check=precommit_check,
            on_commit=on_commit,
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise NativeDarwinQualificationOperatorV2Error(
                f"{label} target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise NativeDarwinQualificationOperatorV2Error(
                f"{label} commit outcome is ambiguous; the target was preserved "
                "and requires independent verification"
            ) from exc
        if exc.target_created:
            raise NativeDarwinQualificationOperatorV2Error(
                f"{label} failed before commit; its mode-0600 incomplete target "
                "was preserved"
            ) from exc
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} could not be published safely"
        ) from exc
    return result.identity


def _write_private_path(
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
    try:
        stable = lambda: _require_parent_stable(
            exact,
            parent,
            parent_identity,
            label=label,
        )
        identity = _publish_private_at(
            parent,
            name,
            payload,
            maximum=maximum,
            label=label,
            require_parent_stable=stable,
        )
        stable()
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if _stable_file_identity(named) != identity:
            raise NativeDarwinQualificationOperatorV2Error(
                f"{label} changed after publication"
            )
    except BaseException as exc:
        if identity is None:
            primary = exc
        else:
            primary = NativeDarwinQualificationOperatorV2Error(
                f"{label} failed after commit; the target was preserved and "
                "requires independent verification"
            )
            primary.__cause__ = exc
    try:
        os.close(parent)
    except OSError:
        pass
    if primary is not None:
        raise primary
    return exact


def write_native_darwin_qualification_request_v2(
    path: Path,
    request: NativeDarwinQualificationRequestV2,
) -> Path:
    """Exclusively publish one canonical mode-0400 request."""

    if type(request) is not NativeDarwinQualificationRequestV2:
        raise NativeDarwinQualificationOperatorV2Error(
            "request writer requires the exact native Darwin request type"
        )
    request.require_valid_digest()
    return _write_private_path(
        path,
        request.to_bytes(),
        maximum=MAX_NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_BYTES,
        label="native Darwin qualification request",
    )


def read_native_darwin_qualification_request_v2(
    path: Path,
) -> NativeDarwinQualificationRequestV2:
    """Read one committed request through the strict custody boundary."""

    return parse_native_darwin_qualification_request_v2(
        _read_private_path(
            path,
            maximum=MAX_NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_BYTES,
            label="native Darwin qualification request",
        )
    )


def _require_publication_target_absent(path: Path) -> None:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label="native Darwin qualification publication",
        current_owner=True,
    )
    primary: BaseException | None = None
    try:
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin qualification publication already exists"
            )
        _require_parent_stable(
            exact,
            parent,
            parent_identity,
            label="native Darwin qualification publication",
        )
    except BaseException as exc:
        primary = exc
    try:
        os.close(parent)
    except OSError:
        pass
    if primary is not None:
        raise primary


def _require_owned_private_directory(
    metadata: os.stat_result,
    *,
    label: str,
) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} must be a current-user-owned mode-0700 directory"
        )


@dataclass(slots=True)
class _PinnedDirectoryV2:
    path: Path
    name: str
    parent_descriptor: int
    directory_descriptor: int
    parent_identity: tuple[int, ...]
    directory_identity: tuple[int, ...]
    label: str
    closed: bool = False


def _directory_names(descriptor: int, *, label: str) -> set[str]:
    names: set[str] = set()
    try:
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if len(names) >= _MAX_PUBLICATION_DIRECTORY_ENTRIES:
                    raise NativeDarwinQualificationOperatorV2Error(
                        f"{label} entry count is excessive"
                    )
                names.add(entry.name)
    except NativeDarwinQualificationOperatorV2Error:
        raise
    except OSError as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            f"{label} cannot be inventoried"
        ) from exc
    return names


def _require_pinned_directory_stable(
    pinned: _PinnedDirectoryV2,
    *,
    require_empty: bool = False,
) -> None:
    if pinned.closed:
        raise NativeDarwinQualificationOperatorV2Error(
            f"{pinned.label} is already closed"
        )
    named_parent = _no_symlink_components(pinned.path.parent, label=pinned.label)
    named_directory = os.stat(
        pinned.name,
        dir_fd=pinned.parent_descriptor,
        follow_symlinks=False,
    )
    opened_parent = os.fstat(pinned.parent_descriptor)
    opened_directory = os.fstat(pinned.directory_descriptor)
    _require_no_extended_acl(
        pinned.parent_descriptor,
        label=f"{pinned.label} parent",
    )
    _require_no_extended_acl(pinned.directory_descriptor, label=pinned.label)
    _require_owned_private_directory(named_directory, label=pinned.label)
    _require_owned_private_directory(opened_directory, label=pinned.label)
    if (
        _stable_directory_identity(named_parent) != pinned.parent_identity
        or _stable_directory_identity(opened_parent) != pinned.parent_identity
        or _stable_directory_identity(named_directory) != pinned.directory_identity
        or _stable_directory_identity(opened_directory) != pinned.directory_identity
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            f"{pinned.label} path was substituted"
        )
    if require_empty and _directory_names(
        pinned.directory_descriptor,
        label=pinned.label,
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            f"{pinned.label} must remain empty"
        )


def _open_owned_directory(
    path: Path,
    *,
    label: str,
    require_empty: bool,
) -> _PinnedDirectoryV2:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label=label,
        current_owner=True,
    )
    directory: int | None = None
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        _require_owned_private_directory(named, label=label)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory = os.open(name, flags, dir_fd=parent)
        _require_no_extended_acl(directory, label=label)
        opened = os.fstat(directory)
        _require_owned_private_directory(opened, label=label)
        if _stable_directory_identity(named) != _stable_directory_identity(opened):
            raise NativeDarwinQualificationOperatorV2Error(
                f"{label} changed while opening"
            )
        pinned = _PinnedDirectoryV2(
            path=exact,
            name=name,
            parent_descriptor=parent,
            directory_descriptor=directory,
            parent_identity=parent_identity,
            directory_identity=_stable_directory_identity(opened),
            label=label,
        )
        _require_pinned_directory_stable(pinned, require_empty=require_empty)
        return pinned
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


def _create_publication(path: Path) -> _PinnedDirectoryV2:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label="native Darwin qualification publication",
        current_owner=True,
    )
    directory: int | None = None
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (
            not stat.S_ISDIR(named.st_mode)
            or named.st_uid != os.geteuid()
            or stat.S_IMODE(named.st_mode) & 0o077
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                "new native Darwin qualification publication is unsafe"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory = os.open(name, flags, dir_fd=parent)
        opened = os.fstat(directory)
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin qualification publication changed while opening"
            )
        os.fchmod(directory, 0o700)
        _require_no_extended_acl(
            directory,
            label="native Darwin qualification publication",
        )
        normalized = os.fstat(directory)
        _require_owned_private_directory(
            normalized,
            label="native Darwin qualification publication",
        )
        pinned = _PinnedDirectoryV2(
            path=exact,
            name=name,
            parent_descriptor=parent,
            directory_descriptor=directory,
            parent_identity=parent_identity,
            directory_identity=_stable_directory_identity(normalized),
            label="native Darwin qualification publication",
        )
        _require_pinned_directory_stable(pinned, require_empty=True)
        durable_sync_v2(directory)
        durable_sync_v2(parent)
        _require_pinned_directory_stable(pinned, require_empty=True)
        return pinned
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


def _close_pinned_directory(pinned: _PinnedDirectoryV2 | None) -> OSError | None:
    if pinned is None or pinned.closed:
        return None
    pinned.closed = True
    first: OSError | None = None
    for descriptor in (pinned.directory_descriptor, pinned.parent_descriptor):
        try:
            os.close(descriptor)
        except OSError as exc:
            first = first or exc
    return first


def _request_critical_files(
    candidate: NativeDarwinVerifierCandidateV2,
) -> tuple[NativeDarwinQualificationCriticalFileV2, ...]:
    return tuple(
        NativeDarwinQualificationCriticalFileV2(
            role=item.role,
            absolute_path=item.absolute_path,
            content_digest=item.content_digest,
        )
        for item in candidate.environment_manifest.critical_files
    )


def _candidate_execution_roots(
    candidate: NativeDarwinVerifierCandidateV2,
) -> tuple[str, ...]:
    try:
        roots = tuple(
            item["path"]
            for item in candidate.deployment_configuration.executor_configuration[
                "execution_roots"
            ]
        )
    except (KeyError, TypeError) as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin candidate execution roots are invalid"
        ) from exc
    if any(type(item) is not str for item in roots):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin candidate execution roots are invalid"
        )
    return tuple(sorted(roots))


def _read_source_inputs(
    candidate_path: Path,
    closure_review_path: Path,
    corpus_path: Path,
) -> tuple[
    bytes,
    NativeDarwinVerifierCandidateV2,
    bytes,
    NativeDarwinRuntimeClosureReviewV2,
    bytes,
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusBundleV2,
]:
    candidate_payload = _read_private_path(
        candidate_path,
        maximum=MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
        label="native Darwin verifier candidate",
    )
    try:
        candidate = parse_native_darwin_verifier_candidate_v2(candidate_payload)
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "persisted native Darwin candidate is invalid"
        ) from exc
    closure_review_payload = _read_private_path(
        closure_review_path,
        maximum=MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
        label="native Darwin runtime-closure review",
    )
    try:
        closure_review = parse_native_darwin_runtime_closure_review_v2(
            closure_review_payload
        )
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "persisted native Darwin runtime-closure review is invalid"
        ) from exc
    corpus_payload = _read_private_path(
        corpus_path,
        maximum=MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
        label="operational corpus input archive",
    )
    try:
        corpus_archive, corpus_bundle = (
            load_operational_qualification_corpus_input_archive_v2(corpus_payload)
        )
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "persisted operational corpus input archive is invalid"
        ) from exc
    return (
        candidate_payload,
        candidate,
        closure_review_payload,
        closure_review,
        corpus_payload,
        corpus_archive,
        corpus_bundle,
    )


def _require_candidate_corpus_match(
    candidate: NativeDarwinVerifierCandidateV2,
    closure_review: NativeDarwinRuntimeClosureReviewV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
) -> None:
    try:
        candidate.require_valid_digest()
        closure_review.require_valid_digest()
        corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin candidate or operational corpus is invalid"
        ) from exc
    if (
        closure_review.candidate != candidate
        or closure_review.candidate_digest != candidate.candidate_digest
        or closure_review.runtime_closure_digest != candidate.runtime_closure_digest
        or corpus_archive.corpus_digest != corpus.corpus_digest
        or candidate.operational_corpus_digest != corpus.corpus_digest
        or candidate.validator_registry != corpus.validator_registry
        or candidate.acceptance_policy != corpus.acceptance_policy
        or candidate.reproducer_executable_bindings
        != corpus.reproducer_executable_bindings
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin closure review, candidate, and corpus are cross-paired"
        )


def create_native_darwin_qualification_request_v2(
    *,
    candidate_path: Path,
    runtime_closure_review_path: Path,
    operational_corpus_input_archive_path: Path,
    qualification_root: Path,
    publication_directory: Path,
) -> NativeDarwinQualificationRequestV2:
    """Bind exact committed inputs and explicit roots into one request."""

    for path, label in (
        (candidate_path, "candidate_path"),
        (runtime_closure_review_path, "runtime_closure_review_path"),
        (
            operational_corpus_input_archive_path,
            "operational_corpus_input_archive_path",
        ),
        (qualification_root, "qualification_root"),
        (publication_directory, "publication_directory"),
    ):
        _exact_path(path, label=label)
    (
        _candidate_payload,
        candidate,
        _closure_review_payload,
        closure_review,
        _corpus_payload,
        corpus_archive,
        corpus_bundle,
    ) = _read_source_inputs(
        candidate_path,
        runtime_closure_review_path,
        operational_corpus_input_archive_path,
    )
    _require_candidate_corpus_match(
        candidate,
        closure_review,
        corpus_archive,
        corpus_bundle,
    )
    return NativeDarwinQualificationRequestV2(
        profile_id=candidate.profile.profile_id,
        profile_version=candidate.profile.profile_version,
        operator_implementation_digest=(
            native_darwin_qualification_operator_v2_implementation_digest()
        ),
        expected_candidate_digest=candidate.candidate_digest,
        candidate_path=candidate_path.as_posix(),
        runtime_closure_review_path=runtime_closure_review_path.as_posix(),
        runtime_closure_review_digest=(
            closure_review.runtime_closure_review_digest
        ),
        deployment_configuration_record_digest=(
            candidate.deployment_configuration_record_digest
        ),
        environment_manifest_digest=candidate.environment_manifest_digest,
        runtime_closure_digest=candidate.runtime_closure_digest,
        operational_corpus_input_archive_path=(
            operational_corpus_input_archive_path.as_posix()
        ),
        operational_corpus_input_archive_digest=corpus_archive.archive_digest,
        operational_corpus_digest=corpus_archive.corpus_digest,
        critical_files=_request_critical_files(candidate),
        candidate_core_component_digests=candidate.core_component_digests,
        candidate_domain_component_digests=candidate.domain_component_digests,
        execution_roots=_candidate_execution_roots(candidate),
        qualification_root=qualification_root.as_posix(),
        publication_directory=publication_directory.as_posix(),
    ).with_digest()


def _require_request_inputs_match(
    request: NativeDarwinQualificationRequestV2,
    candidate: NativeDarwinVerifierCandidateV2,
    closure_review: NativeDarwinRuntimeClosureReviewV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
) -> None:
    _require_candidate_corpus_match(
        candidate,
        closure_review,
        corpus_archive,
        corpus_bundle,
    )
    expected = {
        "profile_id": candidate.profile.profile_id,
        "profile_version": candidate.profile.profile_version,
        "expected_candidate_digest": candidate.candidate_digest,
        "runtime_closure_review_digest": (
            closure_review.runtime_closure_review_digest
        ),
        "deployment_configuration_record_digest": (
            candidate.deployment_configuration_record_digest
        ),
        "environment_manifest_digest": candidate.environment_manifest_digest,
        "runtime_closure_digest": candidate.runtime_closure_digest,
        "operational_corpus_input_archive_digest": corpus_archive.archive_digest,
        "operational_corpus_digest": corpus_archive.corpus_digest,
        "critical_files": _request_critical_files(candidate),
        "candidate_core_component_digests": candidate.core_component_digests,
        "candidate_domain_component_digests": candidate.domain_component_digests,
        "execution_roots": _candidate_execution_roots(candidate),
    }
    for field, wanted in expected.items():
        if getattr(request, field) != wanted:
            raise NativeDarwinQualificationOperatorV2Error(
                f"native Darwin operator request {field} differs from its inputs"
            )


def _recapture_candidate(
    request: NativeDarwinQualificationRequestV2,
    candidate: NativeDarwinVerifierCandidateV2,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
    executor: object,
) -> NativeDarwinVerifierCandidateV2:
    coordinator: list[tuple[str, Path]] = []
    additional: list[tuple[str, Path]] = []
    for item in candidate.environment_manifest.critical_files:
        if item.role.startswith("executor-closure-"):
            continue
        selected = (item.role, Path(item.absolute_path))
        if (
            item.role == NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2
            or item.role.startswith(NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2)
        ):
            coordinator.append(selected)
        else:
            additional.append(selected)
    try:
        captured = capture_native_darwin_verifier_candidate_v2(
            profile_id=request.profile_id,
            profile_version=request.profile_version,
            executor=executor,  # type: ignore[arg-type]
            validator_registry=candidate.validator_registry,
            acceptance_policy=candidate.acceptance_policy,
            operational_corpus_bundle=corpus_bundle,
            coordinator_runtime_files=tuple(sorted(coordinator)),
            additional_critical_files=tuple(sorted(additional)),
            additional_core_component_digests=(
                request.candidate_core_component_digests
            ),
            additional_domain_component_digests=(
                request.candidate_domain_component_digests
            ),
        )
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "live native Darwin candidate recapture failed"
        ) from exc
    if captured != candidate or captured.candidate_digest != request.expected_candidate_digest:
        raise NativeDarwinQualificationOperatorV2Error(
            "live native Darwin candidate differs from the committed candidate"
        )
    return captured


@dataclass(slots=True)
class _PreparedNativeDarwinQualificationV2:
    request: NativeDarwinQualificationRequestV2
    request_payload: bytes
    candidate_payload: bytes
    candidate: NativeDarwinVerifierCandidateV2
    closure_review_payload: bytes
    closure_review: NativeDarwinRuntimeClosureReviewV2
    corpus_payload: bytes
    corpus_archive: OperationalQualificationCorpusInputArchiveV2
    corpus_bundle: OperationalQualificationCorpusBundleV2
    executor: object
    qualification_root_handle: _PinnedDirectoryV2


def _reread_prepared_sources(prepared: _PreparedNativeDarwinQualificationV2) -> None:
    (
        candidate_payload,
        candidate,
        closure_review_payload,
        closure_review,
        corpus_payload,
        corpus_archive,
        corpus_bundle,
    ) = _read_source_inputs(
        Path(prepared.request.candidate_path),
        Path(prepared.request.runtime_closure_review_path),
        Path(prepared.request.operational_corpus_input_archive_path),
    )
    _require_request_inputs_match(
        prepared.request,
        candidate,
        closure_review,
        corpus_archive,
        corpus_bundle,
    )
    if (
        candidate_payload != prepared.candidate_payload
        or candidate != prepared.candidate
        or closure_review_payload != prepared.closure_review_payload
        or closure_review != prepared.closure_review
        or corpus_payload != prepared.corpus_payload
        or corpus_archive.archive_digest != prepared.corpus_archive.archive_digest
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin operator source records changed during qualification"
        )


def _prepare_native_darwin_qualification_v2(
    request: NativeDarwinQualificationRequestV2,
) -> _PreparedNativeDarwinQualificationV2:
    if type(request) is not NativeDarwinQualificationRequestV2:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification request type is inexact"
        )
    request.require_valid_digest()
    current_implementation = (
        native_darwin_qualification_operator_v2_implementation_digest()
    )
    if request.operator_implementation_digest != current_implementation:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin request names a different operator implementation"
        )
    _require_publication_target_absent(Path(request.publication_directory))
    (
        candidate_payload,
        candidate,
        closure_review_payload,
        closure_review,
        corpus_payload,
        corpus_archive,
        corpus_bundle,
    ) = _read_source_inputs(
        Path(request.candidate_path),
        Path(request.runtime_closure_review_path),
        Path(request.operational_corpus_input_archive_path),
    )
    _require_request_inputs_match(
        request,
        candidate,
        closure_review,
        corpus_archive,
        corpus_bundle,
    )
    try:
        executor = reconstruct_native_darwin_executor_v2(
            candidate.deployment_configuration
        )
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "committed native Darwin executor cannot be reconstructed on this host"
        ) from exc
    roots = tuple(sorted(path.resolve(strict=True).as_posix() for path in executor.execution_roots))
    if roots != request.execution_roots:
        raise NativeDarwinQualificationOperatorV2Error(
            "live native Darwin executor roots differ from the request"
        )
    qualification_handle = _open_owned_directory(
        Path(request.qualification_root),
        label="native Darwin qualification root",
        require_empty=True,
    )
    prepared = _PreparedNativeDarwinQualificationV2(
        request=request,
        request_payload=request.to_bytes(),
        candidate_payload=candidate_payload,
        candidate=candidate,
        closure_review_payload=closure_review_payload,
        closure_review=closure_review,
        corpus_payload=corpus_payload,
        corpus_archive=corpus_archive,
        corpus_bundle=corpus_bundle,
        executor=executor,
        qualification_root_handle=qualification_handle,
    )
    try:
        _recapture_candidate(request, candidate, corpus_bundle, executor)
        _reread_prepared_sources(prepared)
        _require_pinned_directory_stable(qualification_handle, require_empty=True)
        if (
            native_darwin_qualification_operator_v2_implementation_digest()
            != current_implementation
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin operator implementation changed during preparation"
            )
        return prepared
    except BaseException:
        _close_pinned_directory(qualification_handle)
        raise


def preflight_native_darwin_qualification_v2(
    request: NativeDarwinQualificationRequestV2,
) -> NativeDarwinQualificationPreflightV2:
    """Recapture and recheck every live input without running qualification."""

    prepared = _prepare_native_darwin_qualification_v2(request)
    primary: BaseException | None = None
    result: NativeDarwinQualificationPreflightV2 | None = None
    try:
        _recapture_candidate(
            request,
            prepared.candidate,
            prepared.corpus_bundle,
            prepared.executor,
        )
        _reread_prepared_sources(prepared)
        _require_pinned_directory_stable(
            prepared.qualification_root_handle,
            require_empty=True,
        )
        current_implementation = (
            native_darwin_qualification_operator_v2_implementation_digest()
        )
        if current_implementation != request.operator_implementation_digest:
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin operator implementation changed during preflight"
            )
        result = NativeDarwinQualificationPreflightV2(
            request_digest=request.request_digest,
            candidate_digest=prepared.candidate.candidate_digest,
            operator_implementation_digest=current_implementation,
            deployment_configuration_record_digest=(
                prepared.candidate.deployment_configuration_record_digest
            ),
            environment_manifest_digest=(
                prepared.candidate.environment_manifest_digest
            ),
            runtime_closure_digest=prepared.candidate.runtime_closure_digest,
            runtime_closure_review_digest=(
                prepared.closure_review.runtime_closure_review_digest
            ),
            operational_corpus_input_archive_digest=(
                prepared.corpus_archive.archive_digest
            ),
            operational_corpus_digest=prepared.corpus_archive.corpus_digest,
            execution_roots=request.execution_roots,
            qualification_root=request.qualification_root,
            publication_directory=request.publication_directory,
        ).with_digest()
    except BaseException as exc:
        primary = exc
    close_error = _close_pinned_directory(prepared.qualification_root_handle)
    if primary is not None:
        raise primary
    if close_error is not None:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin preflight descriptors could not be closed safely"
        ) from close_error
    assert result is not None
    return result


def _open_publication(path: Path) -> _PinnedDirectoryV2:
    exact, name, parent, parent_identity = _open_parent(
        path,
        label="native Darwin qualification publication",
        current_owner=False,
    )
    directory: int | None = None
    try:
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        _require_owned_private_directory(
            named,
            label="native Darwin qualification publication",
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory = os.open(name, flags, dir_fd=parent)
        _require_no_extended_acl(
            directory,
            label="native Darwin qualification publication",
        )
        opened = os.fstat(directory)
        _require_owned_private_directory(
            opened,
            label="native Darwin qualification publication",
        )
        if _stable_directory_identity(named) != _stable_directory_identity(opened):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin qualification publication changed while opening"
            )
        pinned = _PinnedDirectoryV2(
            path=exact,
            name=name,
            parent_descriptor=parent,
            directory_descriptor=directory,
            parent_identity=parent_identity,
            directory_identity=_stable_directory_identity(opened),
            label="native Darwin qualification publication",
        )
        _require_pinned_directory_stable(pinned)
        return pinned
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


def _publication_inventory(publication: _PinnedDirectoryV2) -> set[str]:
    _require_pinned_directory_stable(publication)
    return _directory_names(
        publication.directory_descriptor,
        label="native Darwin qualification publication",
    )


def _write_publication_member(
    publication: _PinnedDirectoryV2,
    name: str,
    payload: bytes,
    *,
    label: str,
) -> tuple[int, ...]:
    if name not in _ARTIFACT_LIMITS or name == _OUTPUT_MANIFEST_FILE:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin publication member name is invalid"
        )
    _require_pinned_directory_stable(publication)
    identity = _publish_private_at(
        publication.directory_descriptor,
        name,
        payload,
        maximum=_ARTIFACT_LIMITS[name],
        label=label,
        require_parent_stable=lambda: _require_pinned_directory_stable(
            publication
        ),
    )
    _require_pinned_directory_stable(publication)
    return identity


def _read_publication_member(
    publication: _PinnedDirectoryV2,
    name: str,
) -> tuple[bytes, tuple[int, ...]]:
    if name not in _ARTIFACT_LIMITS:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin publication member name is invalid"
        )
    _require_pinned_directory_stable(publication)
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
            label=f"native Darwin publication member {name}",
            current_owner=True,
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(
            name,
            flags,
            dir_fd=publication.directory_descriptor,
        )
        _require_no_extended_acl(
            descriptor,
            label=f"native Darwin publication member {name}",
        )
        before = os.fstat(descriptor)
        _require_private_file(
            before,
            maximum=_ARTIFACT_LIMITS[name],
            label=f"native Darwin publication member {name}",
            current_owner=True,
        )
        if _stable_file_identity(named) != _stable_file_identity(before):
            raise NativeDarwinQualificationOperatorV2Error(
                f"native Darwin publication member {name} changed while opening"
            )
        payload = _read_descriptor(
            descriptor,
            before.st_size,
            label=f"native Darwin publication member {name}",
        )
        after = os.fstat(descriptor)
        _require_no_extended_acl(
            descriptor,
            label=f"native Darwin publication member {name}",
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
            raise NativeDarwinQualificationOperatorV2Error(
                f"native Darwin publication member {name} changed while being read"
            )
        return payload, _stable_file_identity(after)
    except OSError as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            f"native Darwin publication member {name} cannot be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        _require_pinned_directory_stable(publication)


def _require_publication_snapshot_stable(
    publication: _PinnedDirectoryV2,
    identities: dict[str, tuple[int, ...]],
    names: set[str],
) -> None:
    if set(identities) != names or _publication_inventory(publication) != names:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification publication inventory changed"
        )
    for name in sorted(names):
        observed = os.stat(
            name,
            dir_fd=publication.directory_descriptor,
            follow_symlinks=False,
        )
        if _stable_file_identity(observed) != identities[name]:
            raise NativeDarwinQualificationOperatorV2Error(
                f"native Darwin publication member {name} changed during review"
            )
    _require_pinned_directory_stable(publication)


def _load_publication_snapshot(
    publication: _PinnedDirectoryV2,
    *,
    completed: bool,
) -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    expected = set(_COMPLETED_PUBLICATION_NAMES)
    if not completed:
        expected.remove(_OUTPUT_MANIFEST_FILE)
    if _publication_inventory(publication) != expected:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification publication has an inexact inventory"
        )
    payloads: dict[str, bytes] = {}
    identities: dict[str, tuple[int, ...]] = {}
    for name in sorted(expected):
        payloads[name], identities[name] = _read_publication_member(
            publication,
            name,
        )
    _require_publication_snapshot_stable(publication, identities, expected)
    return payloads, identities


def _require_precommit_snapshot_stable(
    publication: _PinnedDirectoryV2,
    identities: dict[str, tuple[int, ...]],
    manifest_size: int,
) -> None:
    retained = set(_COMPLETED_PUBLICATION_NAMES - {_OUTPUT_MANIFEST_FILE})
    if (
        set(identities) != retained
        or _publication_inventory(publication)
        != set(_COMPLETED_PUBLICATION_NAMES)
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification inventory changed at completion"
        )
    for name in sorted(retained):
        observed = os.stat(
            name,
            dir_fd=publication.directory_descriptor,
            follow_symlinks=False,
        )
        if _stable_file_identity(observed) != identities[name]:
            raise NativeDarwinQualificationOperatorV2Error(
                f"native Darwin publication member {name} changed at completion"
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
        raise NativeDarwinQualificationOperatorV2Error(
            "reserved native Darwin completion manifest is not exact"
        )
    _require_pinned_directory_stable(publication)


@dataclass(slots=True)
class _CompletionPublicationStateV2:
    manifest_identity: tuple[int, ...] | None = None


def _publish_completion_member(
    publication: _PinnedDirectoryV2,
    payload: bytes,
    *,
    publication_state: _CompletionPublicationStateV2,
    precommit_check: Callable[[], None],
) -> tuple[int, ...]:
    if (
        type(publication_state) is not _CompletionPublicationStateV2
        or publication_state.manifest_identity is not None
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin completion publication state is invalid"
        )

    def remember(identity: tuple[int, ...]) -> None:
        publication_state.manifest_identity = identity

    identity = _publish_private_at(
        publication.directory_descriptor,
        _OUTPUT_MANIFEST_FILE,
        payload,
        maximum=MAX_NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
        label="native Darwin qualification completion manifest",
        require_parent_stable=lambda: _require_pinned_directory_stable(
            publication
        ),
        precommit_check=precommit_check,
        on_commit=remember,
    )
    if publication_state.manifest_identity != identity:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin completion commit state handoff was inconsistent"
        )
    return identity


def _artifact(
    name: str,
    payload: bytes,
    *,
    role: str,
) -> NativeDarwinQualificationOutputArtifactV2:
    return NativeDarwinQualificationOutputArtifactV2(
        relative_path=name,
        role=role,
        payload_digest=sha256_digest(payload),
        size_bytes=len(payload),
    )


def _artifacts(
    payloads: dict[str, bytes],
) -> tuple[NativeDarwinQualificationOutputArtifactV2, ...]:
    return tuple(
        sorted(
            (
                _artifact(path, payloads[path], role=role)
                for role, path in _ARTIFACT_ROLE_PATHS.items()
            ),
            key=lambda item: item.relative_path,
        )
    )


def _require_report_matches_candidate(
    candidate: NativeDarwinVerifierCandidateV2,
    report: NativeDarwinQualificationReportV2,
) -> None:
    try:
        report.require_valid_digest()
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification report identity is invalid"
        ) from exc
    expected = {
        "candidate_digest": candidate.candidate_digest,
        "profile_digest": candidate.profile.profile_digest,
        "deployment_configuration_digest": (
            candidate.deployment_configuration_digest
        ),
        "environment_manifest_digest": candidate.environment_manifest_digest,
        "toolchain_manifest_digest": candidate.toolchain_manifest_digest,
        "runtime_closure_digest": candidate.runtime_closure_digest,
        "operational_corpus_digest": candidate.operational_corpus_digest,
        "operational_validator_checker_identity_digests": (
            candidate.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": (
            candidate.reproduction_only_checker_identity_digests
        ),
    }
    for field, wanted in expected.items():
        if getattr(report, field) != wanted:
            raise NativeDarwinQualificationOperatorV2Error(
                f"native Darwin qualification report {field} differs from candidate"
            )


def _replay_qualification(
    payload: bytes,
    candidate: NativeDarwinVerifierCandidateV2,
) -> tuple[QualificationBundleArchiveV2, NativeDarwinQualificationReportV2]:
    try:
        bundle = import_native_darwin_qualification_bundle_archive_v2(payload)
        report = review_native_darwin_qualification_bundle_v2(bundle)
        archive = export_qualification_bundle_archive_v2(bundle)
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification archive cannot be independently replayed"
        ) from exc
    if (
        archive.bundle_kind != NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2
        or archive.archive_bytes != payload
        or archive.archive_digest != sha256_digest(payload)
        or archive.size_bytes != len(payload)
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification archive is not canonical after replay"
        )
    _require_report_matches_candidate(candidate, report)
    return archive, report


def _parse_pre_manifest_evidence(
    payloads: dict[str, bytes],
) -> tuple[
    NativeDarwinQualificationRequestV2,
    NativeDarwinVerifierCandidateV2,
    NativeDarwinRuntimeClosureReviewV2,
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusBundleV2,
    QualificationBundleArchiveV2,
    NativeDarwinQualificationReportV2,
]:
    expected = set(_COMPLETED_PUBLICATION_NAMES - {_OUTPUT_MANIFEST_FILE})
    if set(payloads) != expected:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin retained evidence inventory is inexact"
        )
    request = parse_native_darwin_qualification_request_v2(
        payloads[_REQUEST_FILE]
    )
    if (
        request.operator_implementation_digest
        != native_darwin_qualification_operator_v2_implementation_digest()
    ):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin retained request names a different operator implementation"
        )
    try:
        candidate = parse_native_darwin_verifier_candidate_v2(
            payloads[_CANDIDATE_FILE]
        )
        closure_review = parse_native_darwin_runtime_closure_review_v2(
            payloads[_CLOSURE_REVIEW_FILE]
        )
        corpus_archive, corpus_bundle = (
            load_operational_qualification_corpus_input_archive_v2(
                payloads[_CORPUS_ARCHIVE_FILE]
            )
        )
    except Exception as exc:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin retained candidate or corpus is invalid"
        ) from exc
    _require_request_inputs_match(
        request,
        candidate,
        closure_review,
        corpus_archive,
        corpus_bundle,
    )
    archive, report = _replay_qualification(
        payloads[_QUALIFICATION_ARCHIVE_FILE],
        candidate,
    )
    return (
        request,
        candidate,
        closure_review,
        corpus_archive,
        corpus_bundle,
        archive,
        report,
    )


def run_native_darwin_qualification_v2(
    request: NativeDarwinQualificationRequestV2,
) -> NativeDarwinQualificationOutputManifestV2:
    """Run, replay, recapture, and manifest-last publish exact evidence."""

    prepared = _prepare_native_darwin_qualification_v2(request)
    publication: _PinnedDirectoryV2 | None = None
    manifest: NativeDarwinQualificationOutputManifestV2 | None = None
    completion = _CompletionPublicationStateV2()
    primary: BaseException | None = None
    try:
        publication = _create_publication(Path(request.publication_directory))
        _write_publication_member(
            publication,
            _REQUEST_FILE,
            prepared.request_payload,
            label="retained native Darwin qualification request",
        )
        _write_publication_member(
            publication,
            _CLOSURE_REVIEW_FILE,
            prepared.closure_review_payload,
            label="retained native Darwin runtime-closure review",
        )
        _write_publication_member(
            publication,
            _CORPUS_ARCHIVE_FILE,
            prepared.corpus_payload,
            label="retained native Darwin operational corpus input",
        )
        _write_publication_member(
            publication,
            _CANDIDATE_FILE,
            prepared.candidate_payload,
            label="retained native Darwin verifier candidate",
        )

        # This is the explicit pre-qualification recapture.  Preparation also
        # recaptures, but no run begins solely on that earlier observation.
        _recapture_candidate(
            request,
            prepared.candidate,
            prepared.corpus_bundle,
            prepared.executor,
        )
        _reread_prepared_sources(prepared)
        _require_pinned_directory_stable(
            prepared.qualification_root_handle,
            require_empty=True,
        )
        if (
            native_darwin_qualification_operator_v2_implementation_digest()
            != request.operator_implementation_digest
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin operator implementation changed before qualification"
            )

        bundle = run_native_darwin_qualification_harness_v2(
            candidate=prepared.candidate,
            corpus_bundle=prepared.corpus_bundle,
            executor=prepared.executor,
            qualification_root=Path(request.qualification_root),
        )
        live_report = review_native_darwin_qualification_bundle_v2(bundle)
        _require_report_matches_candidate(prepared.candidate, live_report)
        live_archive = export_qualification_bundle_archive_v2(bundle)
        if live_archive.bundle_kind != NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2:
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin qualification export has the wrong bundle kind"
            )
        _write_publication_member(
            publication,
            _QUALIFICATION_ARCHIVE_FILE,
            live_archive.archive_bytes,
            label="retained native Darwin qualification archive",
        )

        # Re-establish the live host, source records, scratch cleanup, and
        # operator source identity after the qualification process completed.
        _recapture_candidate(
            request,
            prepared.candidate,
            prepared.corpus_bundle,
            prepared.executor,
        )
        _reread_prepared_sources(prepared)
        _require_pinned_directory_stable(
            prepared.qualification_root_handle,
            require_empty=True,
        )
        current_implementation = (
            native_darwin_qualification_operator_v2_implementation_digest()
        )
        if current_implementation != request.operator_implementation_digest:
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin operator implementation changed during qualification"
            )

        payloads, identities = _load_publication_snapshot(
            publication,
            completed=False,
        )
        (
            retained_request,
            retained_candidate,
            retained_closure_review,
            retained_corpus,
            _retained_corpus_bundle,
            retained_archive,
            retained_report,
        ) = _parse_pre_manifest_evidence(payloads)
        if (
            retained_request != request
            or retained_candidate != prepared.candidate
            or retained_closure_review != prepared.closure_review
            or retained_corpus.archive_digest != prepared.corpus_archive.archive_digest
            or retained_archive.archive_digest != live_archive.archive_digest
            or retained_archive.manifest_digest != live_archive.manifest_digest
            or retained_report != live_report
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin retained evidence differs from the live run"
            )
        if (
            native_darwin_qualification_operator_v2_implementation_digest()
            != current_implementation
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin operator implementation changed during replay"
            )

        manifest = NativeDarwinQualificationOutputManifestV2(
            request_digest=request.request_digest,
            candidate_digest=retained_candidate.candidate_digest,
            operator_implementation_digest=current_implementation,
            deployment_configuration_record_digest=(
                retained_candidate.deployment_configuration_record_digest
            ),
            environment_manifest_digest=(
                retained_candidate.environment_manifest_digest
            ),
            runtime_closure_digest=retained_candidate.runtime_closure_digest,
            runtime_closure_review_digest=(
                retained_closure_review.runtime_closure_review_digest
            ),
            operational_corpus_input_archive_digest=(
                retained_corpus.archive_digest
            ),
            operational_corpus_digest=retained_corpus.corpus_digest,
            qualification_archive_digest=retained_archive.archive_digest,
            qualification_archive_manifest_digest=retained_archive.manifest_digest,
            qualification_report_digest=retained_report.report_digest,
            execution_roots=request.execution_roots,
            qualification_root=request.qualification_root,
            artifacts=_artifacts(payloads),
        ).with_digest()
        manifest_payload = manifest.to_bytes()

        def require_completion_boundary_stable() -> None:
            _recapture_candidate(
                request,
                prepared.candidate,
                prepared.corpus_bundle,
                prepared.executor,
            )
            _reread_prepared_sources(prepared)
            _require_pinned_directory_stable(
                prepared.qualification_root_handle,
                require_empty=True,
            )
            _require_precommit_snapshot_stable(
                publication,
                identities,
                len(manifest_payload),
            )
            if (
                native_darwin_qualification_operator_v2_implementation_digest()
                != current_implementation
            ):
                raise NativeDarwinQualificationOperatorV2Error(
                    "native Darwin operator implementation changed at completion"
                )

        manifest_identity = _publish_completion_member(
            publication,
            manifest_payload,
            publication_state=completion,
            precommit_check=require_completion_boundary_stable,
        )
        retained_manifest_payload, retained_manifest_identity = (
            _read_publication_member(publication, _OUTPUT_MANIFEST_FILE)
        )
        if (
            retained_manifest_identity != manifest_identity
            or retained_manifest_payload != manifest_payload
            or parse_native_darwin_qualification_output_manifest_v2(
                retained_manifest_payload
            )
            != manifest
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin completion manifest differs after publication"
            )
        complete_identities = dict(identities)
        complete_identities[_OUTPUT_MANIFEST_FILE] = retained_manifest_identity
        _require_publication_snapshot_stable(
            publication,
            complete_identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
        _require_pinned_directory_stable(
            prepared.qualification_root_handle,
            require_empty=True,
        )
        if (
            native_darwin_qualification_operator_v2_implementation_digest()
            != current_implementation
        ):
            raise NativeDarwinQualificationOperatorV2Error(
                "native Darwin operator implementation changed after completion"
            )
        durable_sync_v2(publication.directory_descriptor)
        durable_sync_v2(publication.parent_descriptor)
        _require_publication_snapshot_stable(
            publication,
            complete_identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
    except BaseException as exc:
        primary = exc

    publication_close_error = _close_pinned_directory(publication)
    qualification_close_error = _close_pinned_directory(
        prepared.qualification_root_handle
    )
    close_error = publication_close_error or qualification_close_error
    if primary is None and close_error is not None:
        primary = NativeDarwinQualificationOperatorV2Error(
            "native Darwin operator descriptors could not be closed safely"
        )
        primary.__cause__ = close_error
    if primary is not None and completion.manifest_identity is not None:
        committed_cause = primary
        primary = NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification failed after completion commit; the "
            "manifest was preserved and requires independent verification"
        )
        primary.__cause__ = committed_cause
    if primary is not None:
        raise primary
    if manifest is None or completion.manifest_identity is None:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification completed without an exact manifest"
        )
    return manifest


@dataclass(frozen=True, slots=True)
class NativeDarwinQualificationPublicationV2:
    """One fully replayed snapshot of a completed Darwin publication."""

    manifest: NativeDarwinQualificationOutputManifestV2
    request: NativeDarwinQualificationRequestV2
    candidate: NativeDarwinVerifierCandidateV2
    runtime_closure_review: NativeDarwinRuntimeClosureReviewV2
    corpus_archive: OperationalQualificationCorpusInputArchiveV2
    corpus_bundle: OperationalQualificationCorpusBundleV2
    qualification_archive: QualificationBundleArchiveV2
    qualification_report: NativeDarwinQualificationReportV2
    member_digests: tuple[tuple[str, str], ...]


def _parse_publication_payloads(
    payloads: dict[str, bytes],
) -> NativeDarwinQualificationPublicationV2:
    if set(payloads) != set(_COMPLETED_PUBLICATION_NAMES):
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin completed publication inventory is inexact"
        )
    manifest = parse_native_darwin_qualification_output_manifest_v2(
        payloads[_OUTPUT_MANIFEST_FILE]
    )
    pre_manifest = {
        name: payload
        for name, payload in payloads.items()
        if name != _OUTPUT_MANIFEST_FILE
    }
    (
        request,
        candidate,
        closure_review,
        corpus_archive,
        corpus_bundle,
        qualification_archive,
        report,
    ) = _parse_pre_manifest_evidence(pre_manifest)
    if _artifacts(pre_manifest) != manifest.artifacts:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin qualification artifact inventory differs from manifest"
        )
    expected = {
        "request_digest": request.request_digest,
        "candidate_digest": candidate.candidate_digest,
        "operator_implementation_digest": request.operator_implementation_digest,
        "deployment_configuration_record_digest": (
            candidate.deployment_configuration_record_digest
        ),
        "environment_manifest_digest": candidate.environment_manifest_digest,
        "runtime_closure_digest": candidate.runtime_closure_digest,
        "runtime_closure_review_digest": (
            closure_review.runtime_closure_review_digest
        ),
        "operational_corpus_input_archive_digest": corpus_archive.archive_digest,
        "operational_corpus_digest": corpus_archive.corpus_digest,
        "qualification_archive_digest": qualification_archive.archive_digest,
        "qualification_archive_manifest_digest": (
            qualification_archive.manifest_digest
        ),
        "qualification_report_digest": report.report_digest,
        "execution_roots": request.execution_roots,
        "qualification_root": request.qualification_root,
    }
    for field, wanted in expected.items():
        if getattr(manifest, field) != wanted:
            raise NativeDarwinQualificationOperatorV2Error(
                f"native Darwin qualification manifest {field} differs from evidence"
            )
    return NativeDarwinQualificationPublicationV2(
        manifest=manifest,
        request=request,
        candidate=candidate,
        runtime_closure_review=closure_review,
        corpus_archive=corpus_archive,
        corpus_bundle=corpus_bundle,
        qualification_archive=qualification_archive,
        qualification_report=report,
        member_digests=tuple(
            (name, sha256_digest(payloads[name]))
            for name in sorted(payloads)
        ),
    )


def acquire_native_darwin_qualification_publication_v2(
    publication_directory: Path,
) -> NativeDarwinQualificationPublicationV2:
    """Pin, fully replay, and return one completed publication snapshot."""

    publication = _open_publication(publication_directory)
    primary: BaseException | None = None
    acquired: NativeDarwinQualificationPublicationV2 | None = None
    try:
        payloads, identities = _load_publication_snapshot(
            publication,
            completed=True,
        )
        acquired = _parse_publication_payloads(payloads)
        _require_publication_snapshot_stable(
            publication,
            identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
    except BaseException as exc:
        primary = exc
    close_error = _close_pinned_directory(publication)
    if primary is not None:
        raise primary
    if close_error is not None:
        raise NativeDarwinQualificationOperatorV2Error(
            "native Darwin acquisition descriptors could not be closed safely"
        ) from close_error
    assert acquired is not None
    return acquired


def verify_native_darwin_qualification_output_v2(
    publication_directory: Path,
) -> NativeDarwinQualificationOutputManifestV2:
    """Reopen a completed publication and independently replay all evidence."""

    return acquire_native_darwin_qualification_publication_v2(
        publication_directory
    ).manifest


__all__ = [
    "MAX_NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES",
    "MAX_NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_BYTES",
    "NATIVE_DARWIN_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE",
    "NATIVE_DARWIN_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE",
    "NATIVE_DARWIN_QUALIFICATION_REQUEST_V2_RECORD_TYPE",
    "NativeDarwinQualificationCriticalFileV2",
    "NativeDarwinQualificationOperatorV2Error",
    "NativeDarwinQualificationOutputArtifactV2",
    "NativeDarwinQualificationOutputManifestV2",
    "NativeDarwinQualificationPreflightV2",
    "NativeDarwinQualificationPublicationV2",
    "NativeDarwinQualificationRequestV2",
    "acquire_native_darwin_qualification_publication_v2",
    "create_native_darwin_qualification_request_v2",
    "native_darwin_qualification_operator_v2_implementation_digest",
    "parse_native_darwin_qualification_output_manifest_v2",
    "parse_native_darwin_qualification_request_v2",
    "preflight_native_darwin_qualification_v2",
    "read_native_darwin_qualification_request_v2",
    "run_native_darwin_qualification_v2",
    "verify_native_darwin_qualification_output_v2",
    "write_native_darwin_qualification_request_v2",
]
