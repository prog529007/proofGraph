"""Fail-closed, authority-inert native Linux V2 qualification operation.

The low-level deployment module deliberately exposes composition and evidence
capture separately.  This module supplies the narrow production-host
orchestration boundary around those primitives.  It accepts only a canonical
request, a persisted operational corpus, and an independently produced native
runtime-closure review which embeds the exact expected candidate.

Running this operator captures that candidate again from the live host, runs
the fixed qualification harness, rereads and replays the resulting archive,
recaptures the live candidate after the run, and publishes a private evidence
directory whose manifest is written last.  It never creates a deployment
review, approval, enabled authority-state entry, resolver state, claim upgrade,
or research-journal event.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
from typing import Callable, ClassVar, Final

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import StrictModel
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .verification_deployment_review_v2 import (
    NativePreControlRuntimeClosureReviewV2,
)
from .verification_deployment_v2 import (
    MAX_VERIFIER_CANDIDATE_V2_BYTES,
    NativeLinuxVerifierCandidateV2,
    capture_native_linux_verifier_candidate_v2,
    parse_verifier_candidate_v2,
    reconstruct_native_linux_executor_v2,
    run_and_export_native_linux_qualification_evidence_v2,
    verifier_candidate_v2_bytes,
)
from .verification_operational_qualification_v2 import (
    MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusBundleV2,
    import_operational_qualification_corpus_input_archive_v2,
    load_operational_qualification_corpus_input_archive_v2,
    review_operational_qualification_corpus_v2,
)
from .verification_qualification_archive_v2 import (
    LINUX_QUALIFICATION_BUNDLE_KIND_V2,
    MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
    QualificationBundleArchiveV2,
    import_linux_qualification_bundle_archive_v2,
)
from .verification_qualification_v2 import (
    VerificationQualificationReportV2,
    review_qualification_bundle_v2,
)


NATIVE_LINUX_QUALIFICATION_REQUEST_V2_RECORD_TYPE: Final = (
    "proofgraph.native-linux-verifier-qualification-request/2"
)
NATIVE_LINUX_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE: Final = (
    "proofgraph.native-linux-verifier-qualification-preflight/2"
)
NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE: Final = (
    "proofgraph.native-linux-verifier-qualification-output-manifest/2"
)

MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES: Final = 4 * 1024 * 1024
MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES: Final = 128 * 1024 * 1024
MAX_NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES: Final = 4 * 1024 * 1024

_READ_CHUNK_BYTES: Final = 1024 * 1024
_PROFILE_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._+-]{0,127}(?:/[1-9][0-9]*)?\Z")
_ROLE_RE = re.compile(r"\A[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*\Z")
_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_ARTIFACT_PATH_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")

_REQUEST_FILE: Final = "request.json"
_CLOSURE_REVIEW_FILE: Final = "runtime-closure-review.json"
_CORPUS_ARCHIVE_FILE: Final = "operational-corpus-input-v2.json"
_CANDIDATE_FILE: Final = "candidate.json"
_QUALIFICATION_ARCHIVE_FILE: Final = "qualification.tar"
_OUTPUT_MANIFEST_FILE: Final = "manifest.json"

_OPERATOR_IMPLEMENTATION_PROFILE: Final = (
    "proofgraph.native-linux-verifier-qualification-operator/2"
)
_OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES: Final = (
    "_verification_filesystem_safety_v2.py",
    "_verification_mode_gated_publication_v2.py",
    "_executor_v2_worker.py",
    "canonical.py",
    "errors.py",
    "executor_v2.py",
    "models.py",
    "verification_deployment_review_v2.py",
    "verification_deployment_v2.py",
    "verification_environment_v2.py",
    "verification_native_linux_operator_v2.py",
    "verification_operational_qualification_v2.py",
    "verification_qualification_archive_v2.py",
    "verification_qualification_v2.py",
    "verification_reproducer_binding_v2.py",
)

_ARTIFACT_ROLES: Final = frozenset(
    {
        "request",
        "runtime-closure-review",
        "operational-corpus-input",
        "candidate",
        "qualification-archive",
    }
)
_ARTIFACT_LIMITS: Final = {
    _REQUEST_FILE: MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES,
    _CLOSURE_REVIEW_FILE: MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
    _CORPUS_ARCHIVE_FILE: MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
    _CANDIDATE_FILE: MAX_VERIFIER_CANDIDATE_V2_BYTES,
    _QUALIFICATION_ARCHIVE_FILE: MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
    _OUTPUT_MANIFEST_FILE: MAX_NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
}
_COMPLETED_PUBLICATION_NAMES: Final = frozenset(_ARTIFACT_LIMITS)
_MAX_PUBLICATION_DIRECTORY_ENTRIES: Final = (
    len(_COMPLETED_PUBLICATION_NAMES) + 2
)


class NativeLinuxQualificationOperatorV2Error(IntegrityError):
    """A native Linux qualification operation is unsafe or inconsistent."""


def native_linux_qualification_operator_v2_implementation_digest() -> str:
    """Identify the defined source set for this evidence producer."""

    root = Path(__file__).resolve().parent
    try:
        source_digests = {
            name: sha256_digest((root / name).read_bytes())
            for name in _OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES
        }
    except OSError as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "native Linux qualification operator source set is unavailable"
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


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_digest_tuple(value: object, *, field: str) -> tuple[str, ...]:
    if type(value) is not tuple or value != tuple(sorted(set(value))):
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
    candidate = PurePosixPath(value)
    if (
        len(encoded) > 64 * 1024
        or not candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        raise _schema_error(field, "must be a normalized absolute non-root POSIX path")
    return value


def _is_within(path: str, root: str) -> bool:
    selected = PurePosixPath(path)
    boundary = PurePosixPath(root)
    return selected == boundary or boundary in selected.parents


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxQualificationCriticalFileV2(StrictModel):
    """One explicit role/path/content binding in an operator request."""

    role: str
    absolute_path: str
    content_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if type(self.role) is not str or _ROLE_RE.fullmatch(self.role) is None:
            raise _schema_error(f"{name}.role", "is not a canonical critical-file role")
        _require_absolute_path(self.absolute_path, field=f"{name}.absolute_path")
        _require_digest(self.content_digest, field=f"{name}.content_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxQualificationRequestV2(StrictModel):
    """Complete explicit input contract for one authority-inert live run."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    request_digest: str = ""
    record_type: str = NATIVE_LINUX_QUALIFICATION_REQUEST_V2_RECORD_TYPE
    profile_id: str
    profile_version: int
    operator_implementation_digest: str
    expected_candidate_digest: str
    runtime_closure_review_path: str
    runtime_closure_review_digest: str
    operational_corpus_input_archive_path: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    critical_files: tuple[NativeLinuxQualificationCriticalFileV2, ...]
    checker_executable_aliases: tuple[str, ...]
    qualification_probe_alias: str
    candidate_domain_component_digests: tuple[str, ...]
    execution_roots: tuple[str, ...]
    qualification_root: str
    publication_directory: str
    independent_runtime_closure_review_required: bool = True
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
        if self.record_type != NATIVE_LINUX_QUALIFICATION_REQUEST_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(self.request_digest, field=f"{name}.request_digest", draft=True)
        if type(self.profile_id) is not str or _PROFILE_ID_RE.fullmatch(self.profile_id) is None:
            raise _schema_error(f"{name}.profile_id", "is not canonical")
        if type(self.profile_version) is not int or self.profile_version < 1:
            raise _schema_error(f"{name}.profile_version", "must be positive")
        for field in (
            "expected_candidate_digest",
            "operator_implementation_digest",
            "runtime_closure_review_digest",
            "operational_corpus_input_archive_digest",
            "operational_corpus_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        for field in (
            "runtime_closure_review_path",
            "operational_corpus_input_archive_path",
            "qualification_root",
            "publication_directory",
        ):
            _require_absolute_path(getattr(self, field), field=f"{name}.{field}")
        if (
            type(self.critical_files) is not tuple
            or not self.critical_files
            or any(type(item) is not NativeLinuxQualificationCriticalFileV2 for item in self.critical_files)
        ):
            raise _schema_error(f"{name}.critical_files", "must be a nonempty exact array")
        order = tuple((item.role, item.absolute_path) for item in self.critical_files)
        if order != tuple(sorted(set(order))):
            raise _schema_error(f"{name}.critical_files", "must be role/path-sorted and unique")
        if len({item.role for item in self.critical_files}) != len(self.critical_files):
            raise _schema_error(f"{name}.critical_files", "contains duplicate roles")
        if len({item.absolute_path for item in self.critical_files}) != len(self.critical_files):
            raise _schema_error(f"{name}.critical_files", "contains duplicate paths")
        if (
            type(self.checker_executable_aliases) is not tuple
            or not self.checker_executable_aliases
            or self.checker_executable_aliases
            != tuple(sorted(set(self.checker_executable_aliases)))
            or any(
                type(item) is not str or _ALIAS_RE.fullmatch(item) is None
                for item in self.checker_executable_aliases
            )
        ):
            raise _schema_error(
                f"{name}.checker_executable_aliases",
                "must be a sorted unique nonempty alias array",
            )
        if (
            type(self.qualification_probe_alias) is not str
            or _ALIAS_RE.fullmatch(self.qualification_probe_alias) is None
        ):
            raise _schema_error(f"{name}.qualification_probe_alias", "is invalid")
        _require_digest_tuple(
            self.candidate_domain_component_digests,
            field=f"{name}.candidate_domain_component_digests",
        )
        if (
            type(self.execution_roots) is not tuple
            or not self.execution_roots
            or self.execution_roots != tuple(sorted(set(self.execution_roots)))
        ):
            raise _schema_error(f"{name}.execution_roots", "must be sorted and unique")
        for index, value in enumerate(self.execution_roots):
            _require_absolute_path(value, field=f"{name}.execution_roots[{index}]")
        if not any(
            self.qualification_root != root
            and _is_within(self.qualification_root, root)
            for root in self.execution_roots
        ):
            raise _schema_error(
                f"{name}.qualification_root",
                "must be a dedicated strict descendant of one execution root",
            )
        protected_paths = (
            self.runtime_closure_review_path,
            self.operational_corpus_input_archive_path,
            self.publication_directory,
        )
        for protected in protected_paths:
            if any(_is_within(protected, root) for root in self.execution_roots):
                raise _schema_error(
                    name,
                    "publication and external input paths must be outside every execution root",
                )
        if any(
            _is_within(root, self.publication_directory)
            for root in self.execution_roots
        ):
            raise _schema_error(
                f"{name}.publication_directory",
                "must not contain an execution root",
            )
        if len(
            {
                self.runtime_closure_review_path,
                self.operational_corpus_input_archive_path,
                self.qualification_root,
                self.publication_directory,
            }
        ) != 4:
            raise _schema_error(
                name, "input, scratch, and publication paths must be distinct"
            )
        inert = (
            self.independent_runtime_closure_review_required is True
            and self.manifest_is_completion_record is True
            and self.authority_effect == "none"
            and self.qualification_created is False
            and self.deployment_review_created is False
            and self.approval_created is False
            and self.activation_created is False
            and self.trust_allowlist_modified is False
            and self.claim_status_modified is False
            and self.research_journal_modified is False
        )
        if not inert:
            raise _schema_error(name, "must preserve the authority-inert operator boundary")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxQualificationPreflightV2(StrictModel):
    """Content-addressed statement that the live inputs currently align."""

    IDENTITY_FIELD: ClassVar[str] = "preflight_digest"

    schema_version: int = SCHEMA_VERSION
    preflight_digest: str = ""
    record_type: str = NATIVE_LINUX_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE
    request_digest: str
    candidate_digest: str
    operator_implementation_digest: str
    runtime_closure_review_digest: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    execution_roots: tuple[str, ...]
    qualification_root: str
    publication_directory: str
    producer_assertion_only: bool = True
    producer_asserted_live_candidate_recaptured: bool = True
    producer_asserted_runtime_closure_review_rechecked: bool = True
    producer_asserted_operational_corpus_imported_and_reviewed: bool = True
    producer_asserted_qualification_root_empty_before_preflight: bool = True
    producer_asserted_qualification_root_empty_after_preflight: bool = True
    authority_effect: str = "none"
    qualification_created: bool = False
    deployment_review_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_LINUX_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "preflight_digest",
            "request_digest",
            "candidate_digest",
            "operator_implementation_digest",
            "runtime_closure_review_digest",
            "operational_corpus_input_archive_digest",
            "operational_corpus_digest",
        ):
            _require_digest(
                getattr(self, field), field=f"{name}.{field}", draft=field == "preflight_digest"
            )
        if (
            type(self.execution_roots) is not tuple
            or not self.execution_roots
            or self.execution_roots != tuple(sorted(set(self.execution_roots)))
        ):
            raise _schema_error(
                f"{name}.execution_roots", "must be sorted, unique, and nonempty"
            )
        for index, value in enumerate(self.execution_roots):
            _require_absolute_path(value, field=f"{name}.execution_roots[{index}]")
        _require_absolute_path(self.qualification_root, field=f"{name}.qualification_root")
        _require_absolute_path(
            self.publication_directory, field=f"{name}.publication_directory"
        )
        if not any(
            self.qualification_root != root
            and _is_within(self.qualification_root, root)
            for root in self.execution_roots
        ):
            raise _schema_error(
                f"{name}.qualification_root",
                "must be a dedicated strict descendant of one execution root",
            )
        if any(
            _is_within(self.publication_directory, root)
            or _is_within(root, self.publication_directory)
            for root in self.execution_roots
        ):
            raise _schema_error(
                f"{name}.publication_directory",
                "must be disjoint from every execution root",
            )
        if (
            self.producer_assertion_only is not True
            or self.producer_asserted_live_candidate_recaptured is not True
            or self.producer_asserted_runtime_closure_review_rechecked is not True
            or self.producer_asserted_operational_corpus_imported_and_reviewed is not True
            or self.producer_asserted_qualification_root_empty_before_preflight
            is not True
            or self.producer_asserted_qualification_root_empty_after_preflight
            is not True
            or self.authority_effect != "none"
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
        ):
            raise _schema_error(name, "must describe only an authority-inert successful preflight")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxQualificationOutputArtifactV2(StrictModel):
    """One non-manifest member of a completed operator output directory."""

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
            raise _schema_error(f"{name}.relative_path", "is not a safe output filename")
        if self.role not in _ARTIFACT_ROLES:
            raise _schema_error(f"{name}.role", "is not a closed output role")
        _require_digest(self.payload_digest, field=f"{name}.payload_digest")
        if type(self.size_bytes) is not int or self.size_bytes <= 0:
            raise _schema_error(f"{name}.size_bytes", "must be positive")
        if self.mode != 0o400:
            raise _schema_error(f"{name}.mode", "must be exactly 0400")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxQualificationOutputManifestV2(StrictModel):
    """Durable completion record for one authority-inert qualification run."""

    IDENTITY_FIELD: ClassVar[str] = "output_manifest_digest"

    schema_version: int = SCHEMA_VERSION
    output_manifest_digest: str = ""
    record_type: str = NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE
    request_digest: str
    candidate_digest: str
    operator_implementation_digest: str
    runtime_closure_review_digest: str
    operational_corpus_input_archive_digest: str
    operational_corpus_digest: str
    qualification_archive_digest: str
    qualification_archive_manifest_digest: str
    qualification_report_digest: str
    execution_roots: tuple[str, ...]
    qualification_root: str
    artifacts: tuple[NativeLinuxQualificationOutputArtifactV2, ...]
    producer_assertion_only: bool = True
    producer_asserted_candidate_recaptured_after_qualification: bool = True
    producer_asserted_qualification_archive_reread: bool = True
    producer_asserted_qualification_archive_imported_replayed_and_rechecked: bool = True
    producer_asserted_input_records_reread_after_qualification: bool = True
    producer_asserted_qualification_root_empty_before_qualification: bool = True
    producer_asserted_qualification_root_empty_after_qualification: bool = True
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
        if self.record_type != NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "output_manifest_digest",
            "request_digest",
            "candidate_digest",
            "operator_implementation_digest",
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
            raise _schema_error(
                f"{name}.execution_roots", "must be sorted, unique, and nonempty"
            )
        for index, value in enumerate(self.execution_roots):
            _require_absolute_path(value, field=f"{name}.execution_roots[{index}]")
        _require_absolute_path(self.qualification_root, field=f"{name}.qualification_root")
        if (
            type(self.artifacts) is not tuple
            or len(self.artifacts) != len(_ARTIFACT_ROLES)
            or any(type(item) is not NativeLinuxQualificationOutputArtifactV2 for item in self.artifacts)
        ):
            raise _schema_error(f"{name}.artifacts", "must contain the exact output inventory")
        paths = tuple(item.relative_path for item in self.artifacts)
        roles = tuple(item.role for item in self.artifacts)
        if paths != tuple(sorted(set(paths))) or set(roles) != _ARTIFACT_ROLES:
            raise _schema_error(f"{name}.artifacts", "must be path-sorted with every role exactly once")
        if (
            self.producer_assertion_only is not True
            or self.producer_asserted_candidate_recaptured_after_qualification is not True
            or self.producer_asserted_qualification_archive_reread is not True
            or self.producer_asserted_qualification_archive_imported_replayed_and_rechecked
            is not True
            or self.producer_asserted_input_records_reread_after_qualification is not True
            or self.producer_asserted_qualification_root_empty_before_qualification
            is not True
            or self.producer_asserted_qualification_root_empty_after_qualification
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
            raise _schema_error(name, "must describe only authority-inert retained evidence")


def _bounded_int(value: str) -> int:
    if len(value) > 20:
        raise ValueError("integer exceeds operator JSON boundary")
    return int(value)


def _bounded_float(value: str) -> float:
    if len(value) > 64:
        raise ValueError("number exceeds operator JSON boundary")
    return float(value)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _require_json_bounds(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > 500_000 or depth > 128:
            raise NativeLinuxQualificationOperatorV2Error(
                "operator JSON exceeds its structural boundary"
            )
        if type(current) is dict:
            stack.extend((item, depth + 1) for item in current.values())
        elif type(current) is list:
            stack.extend((item, depth + 1) for item in current)


def _decode_canonical_object(payload: bytes, *, maximum: int, label: str) -> dict[str, object]:
    if type(payload) is not bytes or not payload or len(payload) > maximum:
        raise NativeLinuxQualificationOperatorV2Error(f"{label} exceeds its byte boundary")
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_int=_bounded_int,
            parse_float=_bounded_float,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"forbidden JSON constant {value}")
            ),
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} is not strict canonical JSON"
        ) from exc
    if type(decoded) is not dict:
        raise NativeLinuxQualificationOperatorV2Error(f"{label} must be an object")
    _require_json_bounds(decoded)
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError, RecursionError) as exc:
        raise NativeLinuxQualificationOperatorV2Error(f"{label} is not canonical JSON") from exc
    if canonical != payload:
        raise NativeLinuxQualificationOperatorV2Error(f"{label} is not encoded canonically")
    return decoded


def _stable_identity(metadata: os.stat_result) -> tuple[int, ...]:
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


def _parent_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _exact_absolute_path(path: object, *, label: str) -> Path:
    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or path.as_posix().startswith("//")
        or path.name in {"", ".", ".."}
        or ".." in path.parts
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} path must be one normalized absolute pathlib.Path"
        )
    return path


def _no_symlink_components(path: Path, *, label: str) -> os.stat_result:
    cursor = Path(path.anchor)
    try:
        metadata = os.lstat(cursor)
        for component in path.parts[1:]:
            cursor = cursor / component
            metadata = os.lstat(cursor)
            if stat.S_ISLNK(metadata.st_mode):
                raise NativeLinuxQualificationOperatorV2Error(
                    f"{label} path contains a symbolic link: {cursor}"
                )
    except NativeLinuxQualificationOperatorV2Error:
        raise
    except OSError as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} path is unavailable"
        ) from exc
    return metadata


def _require_safe_parent(
    metadata: os.stat_result, *, label: str, require_current_owner: bool
) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or metadata.st_mode & 0o022
        or (require_current_owner and metadata.st_uid != os.geteuid())
    ):
        owner = "current-user-owned and " if require_current_owner else "trusted and "
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} parent must be {owner}not shared-writable"
        )


def _open_exact_parent(
    path: object, *, label: str, require_current_owner: bool
) -> tuple[Path, str, int, tuple[int, ...]]:
    exact = _exact_absolute_path(path, label=label)
    expected = _no_symlink_components(exact.parent, label=label)
    _require_safe_parent(
        expected, label=label, require_current_owner=require_current_owner
    )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(exact.parent, flags)
        observed = os.fstat(descriptor)
        _require_safe_parent(
            observed, label=label, require_current_owner=require_current_owner
        )
        if _parent_identity(observed) != _parent_identity(expected):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} parent identity changed while opening"
            )
    except BaseException as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if isinstance(exc, OSError):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} parent cannot be opened safely"
            ) from exc
        raise
    return exact, exact.name, descriptor, _parent_identity(observed)


def _require_parent_stable(
    path: Path,
    descriptor: int,
    expected_identity: tuple[int, ...],
    *,
    label: str,
) -> None:
    by_path = _no_symlink_components(path.parent, label=label)
    try:
        by_descriptor = os.fstat(descriptor)
    except OSError as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} parent identity became unavailable"
        ) from exc
    _require_safe_parent(by_path, label=label, require_current_owner=False)
    _require_safe_parent(by_descriptor, label=label, require_current_owner=False)
    if (
        _parent_identity(by_path) != expected_identity
        or _parent_identity(by_descriptor) != expected_identity
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} parent path was substituted"
        )


def _require_safe_private_file(
    metadata: os.stat_result,
    *,
    maximum: int,
    label: str,
    require_current_owner: bool,
    expected_size: int | None = None,
) -> None:
    permitted_owners = {os.geteuid()} if require_current_owner else {0, os.geteuid()}
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in permitted_owners
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or not 0 < metadata.st_size <= maximum
        or (expected_size is not None and metadata.st_size != expected_size)
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} must be one trusted-owner mode-0400 single-link regular file within bounds"
        )


def _close_descriptors(*descriptors: int | None) -> OSError | None:
    first: OSError | None = None
    for descriptor in descriptors:
        if descriptor is None:
            continue
        try:
            os.close(descriptor)
        except OSError as exc:
            if first is None:
                first = exc
    return first


def _raise_boundary_error(error: BaseException, *, label: str) -> None:
    if isinstance(error, NativeLinuxQualificationOperatorV2Error):
        raise error
    if isinstance(error, OSError):
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} failed at its filesystem boundary"
        ) from error
    raise error


def _read_private_path(
    path: Path,
    *,
    maximum: int,
    label: str,
    parser: object | None = None,
) -> tuple[bytes, object | None]:
    exact, name, parent_descriptor, parent_identity = _open_exact_parent(
        path, label=label, require_current_owner=False
    )
    descriptor: int | None = None
    primary: BaseException | None = None
    result: tuple[bytes, object | None] | None = None
    try:
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        _require_safe_private_file(
            named,
            maximum=maximum,
            label=label,
            require_current_owner=False,
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        before = os.fstat(descriptor)
        _require_safe_private_file(
            before,
            maximum=maximum,
            label=label,
            require_current_owner=False,
        )
        if (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} path changed while opening"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise NativeLinuxQualificationOperatorV2Error(f"{label} ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise NativeLinuxQualificationOperatorV2Error(f"{label} grew while being read")
        after = os.fstat(descriptor)
        if _stable_identity(before) != _stable_identity(after):
            raise NativeLinuxQualificationOperatorV2Error(f"{label} changed while being read")
        payload = b"".join(chunks)
        parsed = parser(payload) if callable(parser) else None
        final_named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        if _stable_identity(final_named) != _stable_identity(after):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} path changed while being parsed"
            )
        _require_parent_stable(
            exact, parent_descriptor, parent_identity, label=label
        )
        result = payload, parsed
    except BaseException as exc:
        primary = exc
    close_error = _close_descriptors(descriptor, parent_descriptor)
    if primary is not None:
        _raise_boundary_error(primary, label=label)
    if close_error is not None:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} descriptors could not be closed safely"
        ) from close_error
    assert result is not None
    return result


def _write_new_private_at(
    parent_descriptor: int,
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
            parent_descriptor=parent_descriptor,
            name=name,
            payload=payload,
            maximum_bytes=maximum,
            label=label,
            require_parent_stable=require_parent_stable,
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} commit outcome is ambiguous; the target was preserved "
                "and requires independent verification"
            ) from exc
        if exc.target_created:
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} failed before commit; its mode-0600 incomplete target "
                "was preserved"
            ) from exc
        raise NativeLinuxQualificationOperatorV2Error(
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
    path: Path, payload: bytes, *, maximum: int, label: str
) -> Path:
    exact, name, parent_descriptor, parent_identity = _open_exact_parent(
        path, label=label, require_current_owner=True
    )
    identity: tuple[int, ...] | None = None
    primary: BaseException | None = None
    try:
        require_stable = lambda: _require_parent_stable(
            exact,
            parent_descriptor,
            parent_identity,
            label=label,
        )
        identity = _write_new_private_at(
            parent_descriptor,
            name,
            payload,
            maximum=maximum,
            label=label,
            require_parent_stable=require_stable,
        )
        require_stable()
        final_named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        if _stable_identity(final_named) != identity:
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} path changed after durable publication"
            )
    except BaseException as exc:
        # Never remove a final pathname after publication. A same-UID peer can
        # replace it between any identity check and unlink; preserving the name
        # leaves committed output available for independent verification.
        if identity is not None:
            primary = NativeLinuxQualificationOperatorV2Error(
                f"{label} failed after commit; the target was preserved and "
                "requires independent verification"
            )
            primary.__cause__ = exc
        else:
            primary = exc
    close_error = _close_descriptors(parent_descriptor)
    if primary is not None:
        raise primary
    if close_error is not None:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} parent descriptor could not be closed safely"
        ) from close_error
    return exact


def _parse_request_payload(payload: bytes) -> NativeLinuxQualificationRequestV2:
    decoded = _decode_canonical_object(
        payload,
        maximum=MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES,
        label="native Linux qualification request",
    )
    try:
        request = NativeLinuxQualificationRequestV2.from_dict(decoded)
        request.require_valid_digest()
    except Exception as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "native Linux qualification request is invalid"
        ) from exc
    if type(request) is not NativeLinuxQualificationRequestV2:
        raise NativeLinuxQualificationOperatorV2Error(
            "native Linux qualification request type was substituted"
        )
    return request


def _parse_runtime_closure_review_payload(
    payload: bytes,
) -> NativePreControlRuntimeClosureReviewV2:
    decoded = _decode_canonical_object(
        payload,
        maximum=MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
        label="native runtime-closure review",
    )
    try:
        review = NativePreControlRuntimeClosureReviewV2.from_dict(decoded)
        review.require_valid_digest()
    except Exception as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "native runtime-closure review is invalid"
        ) from exc
    if type(review) is not NativePreControlRuntimeClosureReviewV2:
        raise NativeLinuxQualificationOperatorV2Error(
            "native runtime-closure review type was substituted"
        )
    return review


def read_native_linux_qualification_request_v2(path: Path) -> NativeLinuxQualificationRequestV2:
    _payload, parsed = _read_private_path(
        path,
        maximum=MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES,
        label="native Linux qualification request",
        parser=_parse_request_payload,
    )
    assert type(parsed) is NativeLinuxQualificationRequestV2
    return parsed


def read_native_runtime_closure_review_v2(path: Path) -> NativePreControlRuntimeClosureReviewV2:
    _payload, parsed = _read_private_path(
        path,
        maximum=MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
        label="native runtime-closure review",
        parser=_parse_runtime_closure_review_payload,
    )
    assert type(parsed) is NativePreControlRuntimeClosureReviewV2
    return parsed


def native_linux_qualification_request_v2_bytes(
    request: NativeLinuxQualificationRequestV2,
) -> bytes:
    if type(request) is not NativeLinuxQualificationRequestV2:
        raise NativeLinuxQualificationOperatorV2Error("qualification request type is inexact")
    request.require_valid_digest()
    payload = canonical_json_bytes(request.to_dict())
    if len(payload) > MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES:
        raise NativeLinuxQualificationOperatorV2Error("qualification request is excessive")
    return payload


def native_runtime_closure_review_v2_bytes(
    review: NativePreControlRuntimeClosureReviewV2,
) -> bytes:
    if type(review) is not NativePreControlRuntimeClosureReviewV2:
        raise NativeLinuxQualificationOperatorV2Error(
            "runtime-closure review type is inexact"
        )
    review.require_valid_digest()
    payload = canonical_json_bytes(review.to_dict())
    if not payload or len(payload) > MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES:
        raise NativeLinuxQualificationOperatorV2Error(
            "runtime-closure review exceeds its byte boundary"
        )
    return payload


def write_native_linux_qualification_request_v2(
    path: Path,
    request: NativeLinuxQualificationRequestV2,
) -> Path:
    """Exclusively persist one canonical request as a private mode-0400 file."""

    return _write_new_private_path(
        path,
        native_linux_qualification_request_v2_bytes(request),
        maximum=MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES,
        label="native Linux qualification request",
    )


def write_native_runtime_closure_review_v2(
    path: Path,
    review: NativePreControlRuntimeClosureReviewV2,
) -> Path:
    """Exclusively persist one independently created closure-review record."""

    return _write_new_private_path(
        path,
        native_runtime_closure_review_v2_bytes(review),
        maximum=MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
        label="native runtime-closure review",
    )


def _request_critical_files(candidate: NativeLinuxVerifierCandidateV2) -> tuple[NativeLinuxQualificationCriticalFileV2, ...]:
    return tuple(
        NativeLinuxQualificationCriticalFileV2(
            role=item.role,
            absolute_path=item.absolute_path,
            content_digest=item.content_digest,
        )
        for item in candidate.environment_manifest.critical_files
    )


def _candidate_execution_roots(candidate: NativeLinuxVerifierCandidateV2) -> tuple[str, ...]:
    roots = tuple(
        item["path"]
        for item in candidate.deployment_configuration.configuration["execution_roots"]
    )
    if any(type(item) is not str for item in roots):
        raise NativeLinuxQualificationOperatorV2Error("candidate execution roots are invalid")
    return tuple(sorted(roots))


def create_native_linux_qualification_request_v2(
    *,
    runtime_closure_review: NativePreControlRuntimeClosureReviewV2,
    runtime_closure_review_path: Path,
    operational_corpus_input_archive: OperationalQualificationCorpusInputArchiveV2,
    operational_corpus_input_archive_path: Path,
    qualification_root: Path,
    publication_directory: Path,
) -> NativeLinuxQualificationRequestV2:
    """Mechanically bind reviewed inputs and explicit roots into a request.

    This helper performs no runtime-closure review and creates no authority.  It
    merely copies exact identities from a pre-existing external review and a
    reviewed persisted corpus into the canonical run contract.
    """

    if type(runtime_closure_review) is not NativePreControlRuntimeClosureReviewV2:
        raise NativeLinuxQualificationOperatorV2Error("runtime-closure review type is inexact")
    runtime_closure_review.require_valid_digest()
    if type(operational_corpus_input_archive) is not OperationalQualificationCorpusInputArchiveV2:
        raise NativeLinuxQualificationOperatorV2Error("operational corpus input archive type is inexact")
    corpus_bundle = import_operational_qualification_corpus_input_archive_v2(
        operational_corpus_input_archive
    )
    corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    candidate = runtime_closure_review.candidate
    if (
        corpus.corpus_digest != candidate.operational_corpus_digest
        or candidate.reproducer_executable_bindings
        != corpus.reproducer_executable_bindings
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "reviewed candidate and operational corpus identities differ"
        )
    for path, field in (
        (runtime_closure_review_path, "runtime_closure_review_path"),
        (operational_corpus_input_archive_path, "operational_corpus_input_archive_path"),
        (qualification_root, "qualification_root"),
        (publication_directory, "publication_directory"),
    ):
        if (
            type(path) is not type(Path())
            or not path.is_absolute()
            or path.as_posix().startswith("//")
        ):
            raise NativeLinuxQualificationOperatorV2Error(f"{field} must be one exact absolute Path")
    return NativeLinuxQualificationRequestV2(
        profile_id=candidate.profile.profile_id,
        profile_version=candidate.profile.profile_version,
        operator_implementation_digest=(
            native_linux_qualification_operator_v2_implementation_digest()
        ),
        expected_candidate_digest=candidate.candidate_digest,
        runtime_closure_review_path=runtime_closure_review_path.as_posix(),
        runtime_closure_review_digest=(
            runtime_closure_review.runtime_closure_review_digest
        ),
        operational_corpus_input_archive_path=operational_corpus_input_archive_path.as_posix(),
        operational_corpus_input_archive_digest=operational_corpus_input_archive.archive_digest,
        operational_corpus_digest=operational_corpus_input_archive.corpus_digest,
        critical_files=_request_critical_files(candidate),
        checker_executable_aliases=candidate.checker_executable_aliases,
        qualification_probe_alias=candidate.qualification_probe_alias,
        candidate_domain_component_digests=candidate.domain_component_digests,
        execution_roots=_candidate_execution_roots(candidate),
        qualification_root=qualification_root.as_posix(),
        publication_directory=publication_directory.as_posix(),
    ).with_digest()


def _require_review_and_request_match(
    request: NativeLinuxQualificationRequestV2,
    review: NativePreControlRuntimeClosureReviewV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
) -> NativeLinuxVerifierCandidateV2:
    candidate = review.candidate
    corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    expected = {
        "runtime_closure_review_digest": review.runtime_closure_review_digest,
        "operational_corpus_input_archive_digest": corpus_archive.archive_digest,
        "operational_corpus_digest": corpus.corpus_digest,
        "expected_candidate_digest": candidate.candidate_digest,
        "profile_id": candidate.profile.profile_id,
        "profile_version": candidate.profile.profile_version,
        "critical_files": _request_critical_files(candidate),
        "checker_executable_aliases": candidate.checker_executable_aliases,
        "qualification_probe_alias": candidate.qualification_probe_alias,
        "candidate_domain_component_digests": candidate.domain_component_digests,
        "execution_roots": _candidate_execution_roots(candidate),
    }
    for field, wanted in expected.items():
        if getattr(request, field) != wanted:
            raise NativeLinuxQualificationOperatorV2Error(
                f"operator request {field} differs from its reviewed candidate or corpus"
            )
    if (
        corpus_archive.corpus_digest != corpus.corpus_digest
        or candidate.operational_corpus_digest != corpus.corpus_digest
        or candidate.validator_registry != corpus.validator_registry
        or candidate.acceptance_policy != corpus.acceptance_policy
        or candidate.reproducer_executable_bindings
        != corpus.reproducer_executable_bindings
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "reviewed candidate and persisted operational corpus are cross-paired"
        )
    return candidate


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


def _require_private_directory(metadata: os.stat_result, *, label: str) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} must be a current-user-owned mode-0700 directory"
        )


def _directory_is_empty(descriptor: int, *, label: str) -> bool:
    """Check emptiness without materializing an attacker-sized directory."""

    try:
        with os.scandir(descriptor) as entries:
            return next(entries, None) is None
    except OSError as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} cannot be inventoried safely"
        ) from exc


def _bounded_publication_names(descriptor: int) -> set[str]:
    """Read no more than the publication protocol's bounded inventory."""

    names: set[str] = set()
    try:
        with os.scandir(descriptor) as entries:
            for entry in entries:
                if len(names) >= _MAX_PUBLICATION_DIRECTORY_ENTRIES:
                    raise NativeLinuxQualificationOperatorV2Error(
                        "qualification publication entry count is excessive"
                    )
                names.add(entry.name)
    except NativeLinuxQualificationOperatorV2Error:
        raise
    except OSError as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "publication directory cannot be inventoried"
        ) from exc
    return names


def _open_pinned_directory(
    path: Path, *, label: str, require_empty: bool
) -> _PinnedDirectoryV2:
    exact, name, parent_descriptor, parent_identity = _open_exact_parent(
        path, label=label, require_current_owner=False
    )
    directory_descriptor: int | None = None
    primary: BaseException | None = None
    pinned: _PinnedDirectoryV2 | None = None
    try:
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        _require_private_directory(named, label=label)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory_descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        observed = os.fstat(directory_descriptor)
        _require_private_directory(observed, label=label)
        if _directory_identity(named) != _directory_identity(observed):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} identity changed while opening"
            )
        _require_parent_stable(
            exact, parent_descriptor, parent_identity, label=label
        )
        if require_empty and not _directory_is_empty(
            directory_descriptor, label=label
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} must be dedicated and empty"
            )
        pinned = _PinnedDirectoryV2(
            path=exact,
            name=name,
            parent_descriptor=parent_descriptor,
            directory_descriptor=directory_descriptor,
            parent_identity=parent_identity,
            directory_identity=_directory_identity(observed),
            label=label,
        )
    except BaseException as exc:
        primary = exc
    if primary is not None:
        close_error = _close_descriptors(directory_descriptor, parent_descriptor)
        if close_error is not None and isinstance(primary, OSError):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} could not be opened or closed safely"
            ) from primary
        _raise_boundary_error(primary, label=label)
    assert pinned is not None
    return pinned


def _require_pinned_directory_stable(
    pinned: _PinnedDirectoryV2, *, require_empty: bool = False
) -> None:
    if pinned.closed:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{pinned.label} descriptor is already closed"
        )
    _require_parent_stable(
        pinned.path,
        pinned.parent_descriptor,
        pinned.parent_identity,
        label=pinned.label,
    )
    try:
        named = os.stat(
            pinned.name,
            dir_fd=pinned.parent_descriptor,
            follow_symlinks=False,
        )
        observed = os.fstat(pinned.directory_descriptor)
        _require_private_directory(named, label=pinned.label)
        _require_private_directory(observed, label=pinned.label)
        if (
            _directory_identity(named) != pinned.directory_identity
            or _directory_identity(observed) != pinned.directory_identity
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{pinned.label} path or descriptor was substituted"
            )
        if require_empty and not _directory_is_empty(
            pinned.directory_descriptor, label=pinned.label
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{pinned.label} is no longer empty"
            )
    except NativeLinuxQualificationOperatorV2Error:
        raise
    except OSError as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{pinned.label} cannot be rechecked safely"
        ) from exc


def _close_pinned_directory(pinned: _PinnedDirectoryV2) -> OSError | None:
    if pinned.closed:
        return None
    pinned.closed = True
    return _close_descriptors(
        pinned.directory_descriptor,
        pinned.parent_descriptor,
    )


def _close_prepared_roots(
    prepared: _PreparedNativeLinuxQualificationV2,
) -> OSError | None:
    first = _close_pinned_directory(prepared.qualification_root_handle)
    for handle in reversed(prepared.execution_root_handles):
        error = _close_pinned_directory(handle)
        if first is None:
            first = error
    return first


def _require_publication_target_absent(path: Path) -> None:
    exact, name, parent_descriptor, parent_identity = _open_exact_parent(
        path, label="publication directory", require_current_owner=True
    )
    primary: BaseException | None = None
    try:
        try:
            os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise NativeLinuxQualificationOperatorV2Error(
                "publication directory already exists"
            )
        _require_parent_stable(
            exact,
            parent_descriptor,
            parent_identity,
            label="publication directory",
        )
    except BaseException as exc:
        primary = exc
    close_error = _close_descriptors(parent_descriptor)
    if primary is not None:
        _raise_boundary_error(primary, label="publication directory")
    if close_error is not None:
        raise NativeLinuxQualificationOperatorV2Error(
            "publication parent descriptor could not be closed safely"
        ) from close_error


def _create_pinned_publication_directory(path: Path) -> _PinnedDirectoryV2:
    exact, name, parent_descriptor, parent_identity = _open_exact_parent(
        path, label="publication directory", require_current_owner=True
    )
    directory_descriptor: int | None = None
    directory_created = False
    primary: BaseException | None = None
    pinned: _PinnedDirectoryV2 | None = None
    try:
        try:
            os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise NativeLinuxQualificationOperatorV2Error(
                "publication directory already exists"
            )
        os.mkdir(name, 0o700, dir_fd=parent_descriptor)
        directory_created = True
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        if (
            not stat.S_ISDIR(named.st_mode)
            or named.st_uid != os.geteuid()
            or bool(stat.S_IMODE(named.st_mode) & 0o077)
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "new publication directory has an unsafe initial identity"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory_descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        opened_before = os.fstat(directory_descriptor)
        if (opened_before.st_dev, opened_before.st_ino) != (
            named.st_dev,
            named.st_ino,
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "publication directory changed before mode normalization"
            )
        os.fchmod(directory_descriptor, 0o700)
        observed = os.fstat(directory_descriptor)
        _require_private_directory(observed, label="publication directory")
        if _directory_identity(named) != _directory_identity(observed):
            raise NativeLinuxQualificationOperatorV2Error(
                "publication directory changed while opening"
            )
        if not _directory_is_empty(
            directory_descriptor, label="new publication directory"
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "new publication directory is not empty"
            )
        os.fsync(directory_descriptor)
        os.fsync(parent_descriptor)
        _require_parent_stable(
            exact,
            parent_descriptor,
            parent_identity,
            label="publication directory",
        )
        final_named = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if _directory_identity(final_named) != _directory_identity(observed):
            raise NativeLinuxQualificationOperatorV2Error(
                "publication directory changed during durable creation"
            )
        pinned = _PinnedDirectoryV2(
            path=exact,
            name=name,
            parent_descriptor=parent_descriptor,
            directory_descriptor=directory_descriptor,
            parent_identity=parent_identity,
            directory_identity=_directory_identity(observed),
            label="publication directory",
        )
    except BaseException as exc:
        primary = exc
    if primary is not None:
        _close_descriptors(directory_descriptor)
        _close_descriptors(parent_descriptor)
        if directory_created:
            raise NativeLinuxQualificationOperatorV2Error(
                "publication directory creation failed after reservation; the "
                "incomplete mode-0700 directory was preserved"
            ) from primary
        _raise_boundary_error(primary, label="publication directory")
    assert pinned is not None
    return pinned


def _publication_inventory(pinned: _PinnedDirectoryV2) -> set[str]:
    _require_pinned_directory_stable(pinned)
    names = _bounded_publication_names(pinned.directory_descriptor)
    _require_pinned_directory_stable(pinned)
    return names




def _write_publication_member(
    pinned: _PinnedDirectoryV2,
    name: str,
    payload: bytes,
    *,
    maximum: int,
    label: str,
) -> tuple[int, ...]:
    _require_pinned_directory_stable(pinned)
    identity = _write_new_private_at(
        pinned.directory_descriptor,
        name,
        payload,
        maximum=maximum,
        label=label,
        require_parent_stable=lambda: _require_pinned_directory_stable(pinned),
    )
    _require_pinned_directory_stable(pinned)
    named = os.stat(
        name, dir_fd=pinned.directory_descriptor, follow_symlinks=False
    )
    if _stable_identity(named) != identity:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} changed after publication; the target was preserved"
        )
    return identity


def _require_completion_payload_at(
    parent_descriptor: int,
    name: str,
    descriptor: int,
    payload: bytes,
    *,
    expected_link_count: int,
) -> tuple[int, ...]:
    """Require a named read capability to retain the exact frozen manifest."""

    before = os.fstat(descriptor)
    named_before = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.geteuid()
        or before.st_nlink != expected_link_count
        or before.st_size != len(payload)
        or stat.S_IMODE(before.st_mode) != 0o400
        or _stable_identity(named_before) != _stable_identity(before)
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification completion manifest has an unsafe identity"
        )
    os.lseek(descriptor, 0, os.SEEK_SET)
    offset = 0
    while offset < len(payload):
        chunk = os.read(
            descriptor,
            min(len(payload) - offset, _READ_CHUNK_BYTES),
        )
        if not chunk or chunk != payload[offset : offset + len(chunk)]:
            raise NativeLinuxQualificationOperatorV2Error(
                "qualification completion manifest readback differs from input"
            )
        offset += len(chunk)
    if os.read(descriptor, 1):
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification completion manifest grew during readback"
        )
    after = os.fstat(descriptor)
    named_after = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if (
        _stable_identity(after) != _stable_identity(before)
        or _stable_identity(named_after) != _stable_identity(after)
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification completion manifest changed during readback"
        )
    return _stable_identity(after)


@dataclass(slots=True)
class _CompletionPublicationStateV2:
    manifest_identity: tuple[int, ...] | None = None


def _publish_completion_member(
    publication: _PinnedDirectoryV2,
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
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification completion publication state is inexact or already used"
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
            maximum_bytes=MAX_NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
            label="qualification completion manifest",
            require_parent_stable=lambda: _require_pinned_directory_stable(
                publication
            ),
            precommit_check=precommit_check,
            on_commit=remember_commit,
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise NativeLinuxQualificationOperatorV2Error(
                "qualification completion manifest target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise NativeLinuxQualificationOperatorV2Error(
                "qualification completion commit outcome is ambiguous; the final "
                "manifest was preserved and requires independent verification"
            ) from exc
        if exc.target_created:
            raise NativeLinuxQualificationOperatorV2Error(
                "qualification completion failed before commit; its mode-0600 "
                "incomplete manifest was preserved"
            ) from exc
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification completion manifest could not be published safely"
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
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification completion commit state handoff was inconsistent"
        )
    return identity


def _read_publication_member(
    pinned: _PinnedDirectoryV2,
    name: str,
    *,
    maximum: int,
    label: str,
) -> tuple[bytes, tuple[int, ...]]:
    _require_pinned_directory_stable(pinned)
    descriptor: int | None = None
    primary: BaseException | None = None
    payload: bytes | None = None
    identity: tuple[int, ...] | None = None
    try:
        named = os.stat(
            name, dir_fd=pinned.directory_descriptor, follow_symlinks=False
        )
        _require_safe_private_file(
            named,
            maximum=maximum,
            label=label,
            require_current_owner=True,
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=pinned.directory_descriptor)
        before = os.fstat(descriptor)
        _require_safe_private_file(
            before,
            maximum=maximum,
            label=label,
            require_current_owner=True,
        )
        if (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} changed while opening"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise NativeLinuxQualificationOperatorV2Error(
                    f"{label} ended early"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} grew while being read"
            )
        after = os.fstat(descriptor)
        final_named = os.stat(
            name, dir_fd=pinned.directory_descriptor, follow_symlinks=False
        )
        if (
            _stable_identity(before) != _stable_identity(after)
            or _stable_identity(final_named) != _stable_identity(after)
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                f"{label} changed or was substituted while being read"
            )
        payload = b"".join(chunks)
        identity = _stable_identity(after)
    except BaseException as exc:
        primary = exc
    close_error = _close_descriptors(descriptor)
    if primary is not None:
        _raise_boundary_error(primary, label=label)
    if close_error is not None:
        raise NativeLinuxQualificationOperatorV2Error(
            f"{label} descriptor could not be closed safely"
        ) from close_error
    _require_pinned_directory_stable(pinned)
    assert payload is not None and identity is not None
    return payload, identity


def _load_publication_snapshot(
    pinned: _PinnedDirectoryV2, *, completed: bool
) -> tuple[dict[str, bytes], dict[str, tuple[int, ...]]]:
    expected = (
        set(_COMPLETED_PUBLICATION_NAMES)
        if completed
        else set(_COMPLETED_PUBLICATION_NAMES - {_OUTPUT_MANIFEST_FILE})
    )
    if _publication_inventory(pinned) != expected:
        state = "completed" if completed else "pre-manifest"
        raise NativeLinuxQualificationOperatorV2Error(
            f"publication inventory is not the exact {state} inventory"
        )
    payloads: dict[str, bytes] = {}
    identities: dict[str, tuple[int, ...]] = {}
    for name in sorted(expected):
        payload, identity = _read_publication_member(
            pinned,
            name,
            maximum=_ARTIFACT_LIMITS[name],
            label=f"publication member {name}",
        )
        payloads[name] = payload
        identities[name] = identity
    _require_publication_snapshot_stable(pinned, identities, expected)
    return payloads, identities


def _require_publication_snapshot_stable(
    pinned: _PinnedDirectoryV2,
    identities: dict[str, tuple[int, ...]],
    expected_names: set[str],
) -> None:
    if set(identities) != expected_names or _publication_inventory(pinned) != expected_names:
        raise NativeLinuxQualificationOperatorV2Error(
            "publication inventory changed during review"
        )
    for name in sorted(expected_names):
        try:
            observed = os.stat(
                name,
                dir_fd=pinned.directory_descriptor,
                follow_symlinks=False,
            )
        except OSError as exc:
            raise NativeLinuxQualificationOperatorV2Error(
                f"publication member {name} became unavailable"
            ) from exc
        _require_safe_private_file(
            observed,
            maximum=_ARTIFACT_LIMITS[name],
            label=f"publication member {name}",
            require_current_owner=True,
        )
        if _stable_identity(observed) != identities[name]:
            raise NativeLinuxQualificationOperatorV2Error(
                f"publication member {name} changed during review"
            )
    _require_pinned_directory_stable(pinned)


def _require_precommit_snapshot_stable(
    pinned: _PinnedDirectoryV2,
    identities: dict[str, tuple[int, ...]],
    manifest_size: int,
) -> None:
    retained_names = set(_COMPLETED_PUBLICATION_NAMES - {_OUTPUT_MANIFEST_FILE})
    if (
        set(identities) != retained_names
        or _publication_inventory(pinned) != set(_COMPLETED_PUBLICATION_NAMES)
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "publication inventory changed at the completion commit boundary"
        )
    for name in sorted(retained_names):
        observed = os.stat(
            name,
            dir_fd=pinned.directory_descriptor,
            follow_symlinks=False,
        )
        _require_safe_private_file(
            observed,
            maximum=_ARTIFACT_LIMITS[name],
            label=f"publication member {name}",
            require_current_owner=True,
        )
        if _stable_identity(observed) != identities[name]:
            raise NativeLinuxQualificationOperatorV2Error(
                f"publication member {name} changed at the commit boundary"
            )
    reserved = os.stat(
        _OUTPUT_MANIFEST_FILE,
        dir_fd=pinned.directory_descriptor,
        follow_symlinks=False,
    )
    if (
        not stat.S_ISREG(reserved.st_mode)
        or reserved.st_uid != os.geteuid()
        or reserved.st_nlink != 1
        or stat.S_IMODE(reserved.st_mode) != 0o600
        or reserved.st_size != manifest_size
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "reserved completion manifest is not one exact precommit inode"
        )
    _require_pinned_directory_stable(pinned)


@dataclass(frozen=True, slots=True)
class _PreparedNativeLinuxQualificationV2:
    request: NativeLinuxQualificationRequestV2
    request_payload: bytes
    closure_review: NativePreControlRuntimeClosureReviewV2
    closure_review_payload: bytes
    corpus_archive: OperationalQualificationCorpusInputArchiveV2
    corpus_bundle: OperationalQualificationCorpusBundleV2
    candidate: NativeLinuxVerifierCandidateV2
    executor: object
    execution_root_handles: tuple[_PinnedDirectoryV2, ...]
    qualification_root_handle: _PinnedDirectoryV2


def _capture_expected_candidate(
    prepared: _PreparedNativeLinuxQualificationV2,
) -> NativeLinuxVerifierCandidateV2:
    request = prepared.request
    candidate = prepared.candidate
    captured = capture_native_linux_verifier_candidate_v2(
        profile_id=request.profile_id,
        profile_version=request.profile_version,
        executor=prepared.executor,  # type: ignore[arg-type]
        critical_files=tuple(
            (item.role, Path(item.absolute_path)) for item in request.critical_files
        ),
        checker_executable_aliases=request.checker_executable_aliases,
        qualification_probe_alias=request.qualification_probe_alias,
        validator_registry=prepared.corpus_bundle.corpus.validator_registry,
        acceptance_policy=prepared.corpus_bundle.corpus.acceptance_policy,
        operational_corpus_bundle=prepared.corpus_bundle,
        additional_component_digests=request.candidate_domain_component_digests,
    )
    if captured != candidate or captured.candidate_digest != request.expected_candidate_digest:
        raise NativeLinuxQualificationOperatorV2Error(
            "live native Linux candidate differs from the independently reviewed candidate"
        )
    return captured


def _prepare_native_linux_qualification_v2(
    request: NativeLinuxQualificationRequestV2,
) -> _PreparedNativeLinuxQualificationV2:
    if type(request) is not NativeLinuxQualificationRequestV2:
        raise NativeLinuxQualificationOperatorV2Error("qualification request type is inexact")
    request.require_valid_digest()
    current_implementation = (
        native_linux_qualification_operator_v2_implementation_digest()
    )
    if request.operator_implementation_digest != current_implementation:
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification request names a different operator implementation"
        )
    request_payload = native_linux_qualification_request_v2_bytes(request)
    _require_publication_target_absent(Path(request.publication_directory))

    closure_path = Path(request.runtime_closure_review_path)
    closure_payload, closure_raw = _read_private_path(
        closure_path,
        maximum=MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
        label="native runtime-closure review",
        parser=_parse_runtime_closure_review_payload,
    )
    assert type(closure_raw) is NativePreControlRuntimeClosureReviewV2
    closure = closure_raw

    corpus_path = Path(request.operational_corpus_input_archive_path)
    _corpus_payload, corpus_raw = _read_private_path(
        corpus_path,
        maximum=MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
        label="operational corpus input archive",
        parser=load_operational_qualification_corpus_input_archive_v2,
    )
    if (
        type(corpus_raw) is not tuple
        or len(corpus_raw) != 2
        or type(corpus_raw[0]) is not OperationalQualificationCorpusInputArchiveV2
        or type(corpus_raw[1]) is not OperationalQualificationCorpusBundleV2
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "operational corpus loader returned an inexact result"
        )
    corpus_archive, corpus_bundle = corpus_raw
    candidate = _require_review_and_request_match(
        request, closure, corpus_archive, corpus_bundle
    )
    try:
        executor = reconstruct_native_linux_executor_v2(
            candidate.deployment_configuration
        )
    except Exception as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "reviewed native Linux executor cannot be reconstructed on this host"
        ) from exc
    roots = tuple(sorted(path.as_posix() for path in executor.execution_roots))
    if roots != request.execution_roots:
        raise NativeLinuxQualificationOperatorV2Error(
            "live executor roots differ from the explicit operator request"
        )
    qualification_root = Path(request.qualification_root)
    if not any(Path(root) in qualification_root.parents for root in roots):
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification root is not a dedicated descendant of an execution root"
        )
    execution_handles: list[_PinnedDirectoryV2] = []
    qualification_handle: _PinnedDirectoryV2 | None = None
    try:
        for index, root in enumerate(roots):
            execution_handles.append(
                _open_pinned_directory(
                    Path(root), label=f"execution root {index}", require_empty=False
                )
            )
        qualification_handle = _open_pinned_directory(
            qualification_root,
            label="qualification root",
            require_empty=True,
        )
        prepared = _PreparedNativeLinuxQualificationV2(
            request=request,
            request_payload=request_payload,
            closure_review=closure,
            closure_review_payload=closure_payload,
            corpus_archive=corpus_archive,
            corpus_bundle=corpus_bundle,
            candidate=candidate,
            executor=executor,
            execution_root_handles=tuple(execution_handles),
            qualification_root_handle=qualification_handle,
        )
        _capture_expected_candidate(prepared)
        _require_pinned_directory_stable(qualification_handle, require_empty=True)
        for handle in execution_handles:
            _require_pinned_directory_stable(handle)
        return prepared
    except BaseException:
        if qualification_handle is not None:
            _close_pinned_directory(qualification_handle)
        for handle in reversed(execution_handles):
            _close_pinned_directory(handle)
        raise


def preflight_native_linux_qualification_v2(
    request: NativeLinuxQualificationRequestV2,
) -> NativeLinuxQualificationPreflightV2:
    """Recheck every live input without running or publishing qualification."""

    prepared = _prepare_native_linux_qualification_v2(request)
    primary: BaseException | None = None
    record: NativeLinuxQualificationPreflightV2 | None = None
    try:
        _require_pinned_directory_stable(
            prepared.qualification_root_handle, require_empty=True
        )
        for handle in prepared.execution_root_handles:
            _require_pinned_directory_stable(handle)
        current_implementation = (
            native_linux_qualification_operator_v2_implementation_digest()
        )
        if current_implementation != request.operator_implementation_digest:
            raise NativeLinuxQualificationOperatorV2Error(
                "operator implementation changed during preflight"
            )
        record = NativeLinuxQualificationPreflightV2(
            request_digest=request.request_digest,
            candidate_digest=prepared.candidate.candidate_digest,
            operator_implementation_digest=current_implementation,
            runtime_closure_review_digest=(
                prepared.closure_review.runtime_closure_review_digest
            ),
            operational_corpus_input_archive_digest=prepared.corpus_archive.archive_digest,
            operational_corpus_digest=prepared.corpus_archive.corpus_digest,
            execution_roots=request.execution_roots,
            qualification_root=request.qualification_root,
            publication_directory=request.publication_directory,
        ).with_digest()
    except BaseException as exc:
        primary = exc
    close_error = _close_prepared_roots(prepared)
    if primary is not None:
        raise primary
    if close_error is not None:
        raise NativeLinuxQualificationOperatorV2Error(
            "preflight root descriptors could not be closed safely"
        ) from close_error
    assert record is not None
    return record


def _artifact(
    name: str, payload: bytes, *, role: str
) -> NativeLinuxQualificationOutputArtifactV2:
    return NativeLinuxQualificationOutputArtifactV2(
        relative_path=name,
        role=role,
        payload_digest=sha256_digest(payload),
        size_bytes=len(payload),
    )


def _require_report_matches_candidate(
    candidate: NativeLinuxVerifierCandidateV2,
    report: VerificationQualificationReportV2,
) -> None:
    expected = {
        "profile_digest": candidate.profile.profile_digest,
        "assurance_tier": candidate.profile.assurance_tier,
        "operating_system": candidate.profile.operating_system,
        "architecture": candidate.profile.architecture,
        "isolation_backend": candidate.profile.isolation_backend,
        "deployment_configuration_digest": candidate.deployment_configuration_digest,
        "environment_manifest_digest": candidate.environment_manifest.environment_manifest_digest,
        "toolchain_manifest_digest": candidate.environment_manifest.toolchain_manifest_digest,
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
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification report identity is invalid"
        ) from exc
    for field, wanted in expected.items():
        if getattr(report, field) != wanted:
            raise NativeLinuxQualificationOperatorV2Error(
                f"qualification report {field} differs from the recaptured candidate"
            )


def _reread_and_replay_qualification(
    payload: bytes,
    expected: QualificationBundleArchiveV2,
    candidate: NativeLinuxVerifierCandidateV2,
) -> tuple[QualificationBundleArchiveV2, VerificationQualificationReportV2]:
    retained = QualificationBundleArchiveV2(
        archive_bytes=payload,
        archive_digest=sha256_digest(payload),
        manifest_digest=expected.manifest_digest,
        bundle_kind=LINUX_QUALIFICATION_BUNDLE_KIND_V2,
        size_bytes=len(payload),
    )
    if (
        retained.archive_digest != expected.archive_digest
        or retained.manifest_digest != expected.manifest_digest
        or retained.bundle_kind != LINUX_QUALIFICATION_BUNDLE_KIND_V2
        or retained.archive_bytes != expected.archive_bytes
    ):
        raise NativeLinuxQualificationOperatorV2Error(
            "persisted qualification archive differs from the live export"
        )
    bundle = import_linux_qualification_bundle_archive_v2(retained)
    report = review_qualification_bundle_v2(bundle)
    _require_report_matches_candidate(candidate, report)
    return retained, report


def _parse_output_manifest_payload(
    payload: bytes,
) -> NativeLinuxQualificationOutputManifestV2:
    decoded = _decode_canonical_object(
        payload,
        maximum=MAX_NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
        label="native Linux qualification output manifest",
    )
    try:
        manifest = NativeLinuxQualificationOutputManifestV2.from_dict(decoded)
        manifest.require_valid_digest()
    except Exception as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification publication manifest is invalid"
        ) from exc
    if type(manifest) is not NativeLinuxQualificationOutputManifestV2:
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification publication manifest type was substituted"
        )
    return manifest


def _parse_native_candidate_payload(payload: bytes) -> NativeLinuxVerifierCandidateV2:
    try:
        candidate = parse_verifier_candidate_v2(payload)
    except Exception as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "retained native Linux candidate is invalid"
        ) from exc
    if type(candidate) is not NativeLinuxVerifierCandidateV2:
        raise NativeLinuxQualificationOperatorV2Error(
            "retained candidate is not native Linux V2"
        )
    return candidate


def _same_corpus_archive(
    left: OperationalQualificationCorpusInputArchiveV2,
    right: OperationalQualificationCorpusInputArchiveV2,
) -> bool:
    return (
        left.archive_bytes == right.archive_bytes
        and left.archive_digest == right.archive_digest
        and left.corpus_digest == right.corpus_digest
        and left.size_bytes == right.size_bytes
    )


def _parse_retained_pre_manifest_evidence(
    payloads: dict[str, bytes],
    *,
    expected_archive: QualificationBundleArchiveV2,
    expected_corpus: tuple[
        OperationalQualificationCorpusInputArchiveV2,
        OperationalQualificationCorpusBundleV2,
    ]
    | None = None,
) -> tuple[
    NativeLinuxQualificationRequestV2,
    NativePreControlRuntimeClosureReviewV2,
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusBundleV2,
    NativeLinuxVerifierCandidateV2,
    QualificationBundleArchiveV2,
    VerificationQualificationReportV2,
]:
    request = _parse_request_payload(payloads[_REQUEST_FILE])
    closure = _parse_runtime_closure_review_payload(payloads[_CLOSURE_REVIEW_FILE])
    try:
        if expected_corpus is None:
            corpus_archive, corpus_bundle = (
                load_operational_qualification_corpus_input_archive_v2(
                    payloads[_CORPUS_ARCHIVE_FILE]
                )
            )
        else:
            corpus_archive, corpus_bundle = expected_corpus
            if (
                type(corpus_archive)
                is not OperationalQualificationCorpusInputArchiveV2
                or type(corpus_bundle)
                is not OperationalQualificationCorpusBundleV2
                or payloads[_CORPUS_ARCHIVE_FILE] != corpus_archive.archive_bytes
            ):
                raise NativeLinuxQualificationOperatorV2Error(
                    "retained operational corpus differs from the reviewed input"
                )
    except Exception as exc:
        raise NativeLinuxQualificationOperatorV2Error(
            "retained operational corpus input is invalid"
        ) from exc
    candidate = _parse_native_candidate_payload(payloads[_CANDIDATE_FILE])
    retained_archive, report = _reread_and_replay_qualification(
        payloads[_QUALIFICATION_ARCHIVE_FILE], expected_archive, candidate
    )
    expected_candidate = _require_review_and_request_match(
        request, closure, corpus_archive, corpus_bundle
    )
    if candidate != expected_candidate:
        raise NativeLinuxQualificationOperatorV2Error(
            "retained candidate differs from the reviewed request"
        )
    return (
        request,
        closure,
        corpus_archive,
        corpus_bundle,
        candidate,
        retained_archive,
        report,
    )


def run_native_linux_qualification_v2(
    request: NativeLinuxQualificationRequestV2,
) -> NativeLinuxQualificationOutputManifestV2:
    """Run, replay, recapture, and durably publish authority-inert evidence."""

    prepared = _prepare_native_linux_qualification_v2(request)
    publication: _PinnedDirectoryV2 | None = None
    manifest: NativeLinuxQualificationOutputManifestV2 | None = None
    manifest_identity: tuple[int, ...] | None = None
    completion_publication = _CompletionPublicationStateV2()
    primary: BaseException | None = None
    try:
        publication = _create_pinned_publication_directory(
            Path(request.publication_directory)
        )
        candidate_payload = verifier_candidate_v2_bytes(prepared.candidate)
        _write_publication_member(
            publication,
            _REQUEST_FILE,
            prepared.request_payload,
            maximum=MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES,
            label="retained qualification request",
        )
        _write_publication_member(
            publication,
            _CLOSURE_REVIEW_FILE,
            prepared.closure_review_payload,
            maximum=MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
            label="retained runtime-closure review",
        )
        _write_publication_member(
            publication,
            _CORPUS_ARCHIVE_FILE,
            prepared.corpus_archive.archive_bytes,
            maximum=MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
            label="retained operational corpus input",
        )
        _write_publication_member(
            publication,
            _CANDIDATE_FILE,
            candidate_payload,
            maximum=MAX_VERIFIER_CANDIDATE_V2_BYTES,
            label="retained native Linux candidate",
        )

        archive = run_and_export_native_linux_qualification_evidence_v2(
            candidate=prepared.candidate,
            executor=prepared.executor,  # type: ignore[arg-type]
            qualification_root=Path(request.qualification_root),
            operational_corpus_bundle=prepared.corpus_bundle,
            archive_path=None,
        )
        _write_publication_member(
            publication,
            _QUALIFICATION_ARCHIVE_FILE,
            archive.archive_bytes,
            maximum=MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
            label="retained qualification archive",
        )

        # Re-observe the exact runtime, roots, and external inputs before the
        # sole positive completion record is allowed to exist.
        _capture_expected_candidate(prepared)
        _require_pinned_directory_stable(
            prepared.qualification_root_handle, require_empty=True
        )
        for handle in prepared.execution_root_handles:
            _require_pinned_directory_stable(handle)
        reread_closure_payload, reread_closure_raw = _read_private_path(
            Path(request.runtime_closure_review_path),
            maximum=MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
            label="native runtime-closure review",
            parser=None,
        )
        reread_corpus_payload, reread_corpus_raw = _read_private_path(
            Path(request.operational_corpus_input_archive_path),
            maximum=MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
            label="operational corpus input archive",
            parser=None,
        )
        if (
            reread_closure_raw is not None
            or reread_closure_payload != prepared.closure_review_payload
            or reread_corpus_raw is not None
            or reread_corpus_payload != prepared.corpus_archive.archive_bytes
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "operator input records changed during qualification"
            )

        current_implementation = (
            native_linux_qualification_operator_v2_implementation_digest()
        )
        if current_implementation != request.operator_implementation_digest:
            raise NativeLinuxQualificationOperatorV2Error(
                "operator implementation changed during qualification"
            )

        payloads, identities = _load_publication_snapshot(
            publication, completed=False
        )
        (
            retained_request,
            retained_closure,
            retained_corpus,
            _retained_corpus_bundle,
            retained_candidate,
            retained_archive,
            report,
        ) = _parse_retained_pre_manifest_evidence(
            payloads,
            expected_archive=archive,
            expected_corpus=(
                prepared.corpus_archive,
                prepared.corpus_bundle,
            ),
        )
        if (
            retained_request != request
            or retained_closure != prepared.closure_review
            or not _same_corpus_archive(retained_corpus, prepared.corpus_archive)
            or retained_candidate != prepared.candidate
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "retained pre-manifest evidence differs from the live run inputs"
            )
        if (
            native_linux_qualification_operator_v2_implementation_digest()
            != current_implementation
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "operator implementation changed while reviewing retained evidence"
            )
        _require_publication_snapshot_stable(
            publication,
            identities,
            set(_COMPLETED_PUBLICATION_NAMES - {_OUTPUT_MANIFEST_FILE}),
        )

        artifacts = tuple(
            sorted(
                (
                    _artifact(_REQUEST_FILE, payloads[_REQUEST_FILE], role="request"),
                    _artifact(
                        _CLOSURE_REVIEW_FILE,
                        payloads[_CLOSURE_REVIEW_FILE],
                        role="runtime-closure-review",
                    ),
                    _artifact(
                        _CORPUS_ARCHIVE_FILE,
                        payloads[_CORPUS_ARCHIVE_FILE],
                        role="operational-corpus-input",
                    ),
                    _artifact(
                        _CANDIDATE_FILE,
                        payloads[_CANDIDATE_FILE],
                        role="candidate",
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
        manifest = NativeLinuxQualificationOutputManifestV2(
            request_digest=request.request_digest,
            candidate_digest=retained_candidate.candidate_digest,
            operator_implementation_digest=current_implementation,
            runtime_closure_review_digest=(
                prepared.closure_review.runtime_closure_review_digest
            ),
            operational_corpus_input_archive_digest=prepared.corpus_archive.archive_digest,
            operational_corpus_digest=prepared.corpus_archive.corpus_digest,
            qualification_archive_digest=retained_archive.archive_digest,
            qualification_archive_manifest_digest=retained_archive.manifest_digest,
            qualification_report_digest=report.report_digest,
            execution_roots=request.execution_roots,
            qualification_root=request.qualification_root,
            artifacts=artifacts,
        ).with_digest()
        manifest_payload = canonical_json_bytes(manifest.to_dict())

        def require_commit_boundary_stable() -> None:
            # These live/custody assertions cannot be reconstructed from the
            # package alone. Recheck them inside the mode-gated helper at the
            # last point before the manifest becomes reader-positive.
            _capture_expected_candidate(prepared)
            _require_pinned_directory_stable(
                prepared.qualification_root_handle,
                require_empty=True,
            )
            for handle in prepared.execution_root_handles:
                _require_pinned_directory_stable(handle)
            closure_payload, closure_raw = _read_private_path(
                Path(request.runtime_closure_review_path),
                maximum=MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES,
                label="native runtime-closure review",
                parser=None,
            )
            corpus_payload, corpus_raw = _read_private_path(
                Path(request.operational_corpus_input_archive_path),
                maximum=MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
                label="operational corpus input archive",
                parser=None,
            )
            if (
                closure_raw is not None
                or closure_payload != prepared.closure_review_payload
                or corpus_raw is not None
                or corpus_payload != prepared.corpus_archive.archive_bytes
            ):
                raise NativeLinuxQualificationOperatorV2Error(
                    "operator inputs changed at the completion commit boundary"
                )
            _require_precommit_snapshot_stable(
                publication,
                identities,
                len(manifest_payload),
            )
            if (
                native_linux_qualification_operator_v2_implementation_digest()
                != current_implementation
            ):
                raise NativeLinuxQualificationOperatorV2Error(
                    "operator implementation changed at the completion commit boundary"
                )

        manifest_identity = _publish_completion_member(
            publication,
            manifest_payload,
            publication_state=completion_publication,
            precommit_check=require_commit_boundary_stable,
        )
        if manifest_identity != completion_publication.manifest_identity:
            raise NativeLinuxQualificationOperatorV2Error(
                "completion publication returned an inconsistent identity"
            )
        retained_manifest_payload, retained_manifest_identity = (
            _read_publication_member(
                publication,
                _OUTPUT_MANIFEST_FILE,
                maximum=MAX_NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES,
                label="qualification publication completion manifest",
            )
        )
        if (
            retained_manifest_identity != manifest_identity
            or retained_manifest_payload != manifest_payload
            or _parse_output_manifest_payload(retained_manifest_payload) != manifest
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "completion manifest differs from the reviewed publication"
            )
        complete_identities = dict(identities)
        complete_identities[_OUTPUT_MANIFEST_FILE] = retained_manifest_identity
        _require_publication_snapshot_stable(
            publication,
            complete_identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
        _require_pinned_directory_stable(
            prepared.qualification_root_handle, require_empty=True
        )
        for handle in prepared.execution_root_handles:
            _require_pinned_directory_stable(handle)
        if (
            native_linux_qualification_operator_v2_implementation_digest()
            != current_implementation
        ):
            raise NativeLinuxQualificationOperatorV2Error(
                "operator implementation changed during manifest publication"
            )
        os.fsync(publication.directory_descriptor)
        os.fsync(publication.parent_descriptor)
        _require_publication_snapshot_stable(
            publication,
            complete_identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
    except BaseException as exc:
        primary = exc

    publication_close_error: OSError | None = None
    try:
        if publication is not None:
            publication_close_error = _close_pinned_directory(publication)
    except BaseException as exc:
        if primary is None:
            primary = exc
    roots_close_error: OSError | None = None
    try:
        roots_close_error = _close_prepared_roots(prepared)
    except BaseException as exc:
        if primary is None:
            primary = exc
    close_error = publication_close_error or roots_close_error
    if primary is None and close_error is not None:
        primary = NativeLinuxQualificationOperatorV2Error(
            "qualification operator descriptors could not be closed safely; "
            "its completion manifest is preserved and must be independently verified"
        )
        primary.__cause__ = close_error

    published_manifest_identity = completion_publication.manifest_identity
    if primary is not None and published_manifest_identity is not None:
        commit_cause = primary
        primary = NativeLinuxQualificationOperatorV2Error(
            "qualification failed after its completion commit; the manifest "
            "was preserved and requires independent verification"
        )
        primary.__cause__ = commit_cause
    if primary is not None:
        raise primary
    if manifest is None or published_manifest_identity is None:
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification operator completed without an exact manifest"
        )
    return manifest


def verify_native_linux_qualification_output_v2(
    publication_directory: Path,
) -> NativeLinuxQualificationOutputManifestV2:
    """Reopen a completed output directory and replay its retained evidence."""

    publication = _open_pinned_directory(
        publication_directory,
        label="qualification publication directory",
        require_empty=False,
    )
    primary: BaseException | None = None
    verified: NativeLinuxQualificationOutputManifestV2 | None = None
    try:
        payloads, identities = _load_publication_snapshot(
            publication, completed=True
        )
        manifest = _parse_output_manifest_payload(payloads[_OUTPUT_MANIFEST_FILE])
        expected_archive = QualificationBundleArchiveV2(
            archive_bytes=payloads[_QUALIFICATION_ARCHIVE_FILE],
            archive_digest=sha256_digest(payloads[_QUALIFICATION_ARCHIVE_FILE]),
            manifest_digest=manifest.qualification_archive_manifest_digest,
            bundle_kind=LINUX_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=len(payloads[_QUALIFICATION_ARCHIVE_FILE]),
        )
        (
            request,
            closure,
            corpus_archive,
            _corpus_bundle,
            candidate,
            qualification,
            report,
        ) = _parse_retained_pre_manifest_evidence(
            payloads, expected_archive=expected_archive
        )
        actual_artifacts = tuple(
            sorted(
                (
                    _artifact(_REQUEST_FILE, payloads[_REQUEST_FILE], role="request"),
                    _artifact(
                        _CLOSURE_REVIEW_FILE,
                        payloads[_CLOSURE_REVIEW_FILE],
                        role="runtime-closure-review",
                    ),
                    _artifact(
                        _CORPUS_ARCHIVE_FILE,
                        payloads[_CORPUS_ARCHIVE_FILE],
                        role="operational-corpus-input",
                    ),
                    _artifact(
                        _CANDIDATE_FILE,
                        payloads[_CANDIDATE_FILE],
                        role="candidate",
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
        if actual_artifacts != manifest.artifacts:
            raise NativeLinuxQualificationOperatorV2Error(
                "qualification publication artifact inventory changed"
            )
        manifest_expected = {
            "request_digest": request.request_digest,
            "candidate_digest": candidate.candidate_digest,
            "operator_implementation_digest": request.operator_implementation_digest,
            "runtime_closure_review_digest": closure.runtime_closure_review_digest,
            "operational_corpus_input_archive_digest": corpus_archive.archive_digest,
            "operational_corpus_digest": corpus_archive.corpus_digest,
            "qualification_archive_digest": qualification.archive_digest,
            "qualification_archive_manifest_digest": qualification.manifest_digest,
            "qualification_report_digest": report.report_digest,
            "execution_roots": request.execution_roots,
            "qualification_root": request.qualification_root,
        }
        for field, wanted in manifest_expected.items():
            if getattr(manifest, field) != wanted:
                raise NativeLinuxQualificationOperatorV2Error(
                    f"qualification publication manifest {field} differs from retained evidence"
                )
        _require_publication_snapshot_stable(
            publication,
            identities,
            set(_COMPLETED_PUBLICATION_NAMES),
        )
        verified = manifest
    except BaseException as exc:
        primary = exc
    close_error = _close_pinned_directory(publication)
    if primary is not None:
        raise primary
    if close_error is not None:
        raise NativeLinuxQualificationOperatorV2Error(
            "qualification publication descriptors could not be closed safely"
        ) from close_error
    assert verified is not None
    return verified


__all__ = [
    "MAX_NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_BYTES",
    "MAX_NATIVE_LINUX_QUALIFICATION_REQUEST_V2_BYTES",
    "MAX_NATIVE_RUNTIME_CLOSURE_REVIEW_INPUT_V2_BYTES",
    "NATIVE_LINUX_QUALIFICATION_OUTPUT_MANIFEST_V2_RECORD_TYPE",
    "NATIVE_LINUX_QUALIFICATION_PREFLIGHT_V2_RECORD_TYPE",
    "NATIVE_LINUX_QUALIFICATION_REQUEST_V2_RECORD_TYPE",
    "NativeLinuxQualificationCriticalFileV2",
    "NativeLinuxQualificationOperatorV2Error",
    "NativeLinuxQualificationOutputArtifactV2",
    "NativeLinuxQualificationOutputManifestV2",
    "NativeLinuxQualificationPreflightV2",
    "NativeLinuxQualificationRequestV2",
    "create_native_linux_qualification_request_v2",
    "native_linux_qualification_operator_v2_implementation_digest",
    "native_linux_qualification_request_v2_bytes",
    "native_runtime_closure_review_v2_bytes",
    "preflight_native_linux_qualification_v2",
    "read_native_linux_qualification_request_v2",
    "read_native_runtime_closure_review_v2",
    "run_native_linux_qualification_v2",
    "verify_native_linux_qualification_output_v2",
    "write_native_linux_qualification_request_v2",
    "write_native_runtime_closure_review_v2",
]
