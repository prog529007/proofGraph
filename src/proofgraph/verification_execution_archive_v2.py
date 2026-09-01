"""Durable, journal-gated reopen of production V3/V4 execution evidence.

The live verifier runtimes deliberately use process-local identity seals.  A
digest-valid ``RawVerifierExecutionV2`` or semantic receipt is therefore not
authority merely because it can be parsed after a coordinator restart.

This module supplies the missing persistence boundary without weakening those
factories:

* export accepts only currently live, deeply verified V3/V4 issuances;
* the deterministic archive retains every raw input/output/process byte and
  every semantic/context record needed to derive the receipts again;
* parse is authority-inert;
* reopen requires the exact archive digest in an explicitly supplied external
  journal allowlist and re-resolves every authority chain historically; and
* reopen returns distinct, process-sealed durable snapshot types.  The live
  issuance factories continue to reject reconstructed raw records.

The external allowlist is a trust premise, just like enabled-approval authority
state.  It must come from an authenticated, append-only
journal or checkpoint outside the archive itself.  For a Mac-hosted Linux VM,
the commitment also preserves the fact that the source VM snapshot was live-
validated at export time.  This baseline format retains the bridged raw record
and source snapshot digest, but not the complete VM transport object, so the
archive alone cannot independently re-review that lower transport layer.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import json
from pathlib import Path, PurePosixPath
import re
import threading
from types import MappingProxyType
from typing import Any, ClassVar, Final
import weakref

from .bundle import VerifiedReproductionBundle, verify_bundle
from .canonical import (
    CanonicalizationError,
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .graph import DependencyClosure
from .models import (
    AcceptancePolicy,
    Artifact,
    AuditRecord,
    AuditStatus,
    ClosureRouteSubject,
    ReproducerEntry,
    ReproductionRecord,
    ScopeRef,
    StrictModel,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorWorkflowSpec,
)
from .reproduction_v2 import BundleCommandV2
from .reproduction_v3 import (
    ReproductionExecutionRecordV4,
    ReproductionIssuanceV3,
    _derive as _derive_reproduction,
    _require_context as _require_reproduction_context,
    _require_issued_issuance as _require_reproduction_issuance,
    _verify_issuance as _verify_reproduction_issuance,
)
from .verification_authority import (
    ActiveVerifierV2,
    VerifierAssuranceTier,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
)
from .verification_execution_v2 import (
    AuditExecutionIssuanceV2,
    AuditExecutionRecordV2,
    ValidationExecutionIssuanceV2,
    ValidatorExecutionRecordV2,
    VerifierResultSourceV2,
    _audit_issuance_content_digest,
    _derive_audit_issuance,
    _derive_validation_issuance,
    _entry_for,
    _is_positive_validation_result,
    _require_audit_issuance,
    _require_audit_semantics,
    _require_exact_model,
    _require_validation_issuance,
    _validation_issuance_content_digest,
)
from .verification_execution_journal_v2 import (
    TrustedExecutionEvidenceJournalStateV2,
    VerificationExecutionJournalV2Error,
    require_trusted_execution_evidence_journal_state_v2,
)
from .verification_runtime_v2 import (
    LOCAL_LINUX_EXECUTION_ORIGIN_V2,
    MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
    NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
    RawVerifierExecutionV2,
    _review_archived_raw_execution_v2,
    require_runtime_issued_raw_execution,
)


EXECUTION_EVIDENCE_ARCHIVE_V2_RECORD_TYPE: Final = (
    "proofgraph.execution-evidence-archive/3"
)
EXECUTION_EVIDENCE_ARCHIVE_V2_PROFILE: Final = (
    "proofgraph.execution-evidence-archive-format/3"
)
EXECUTION_EVIDENCE_RAW_RECORD_V2: Final = (
    "proofgraph.archived-raw-verifier-execution/3"
)
EXECUTION_EVIDENCE_VALIDATION_RECORD_V2: Final = (
    "proofgraph.archived-validation-execution/3"
)
EXECUTION_EVIDENCE_AUDIT_RECORD_V2: Final = (
    "proofgraph.archived-audit-execution/3"
)
EXECUTION_EVIDENCE_REPRODUCTION_RECORD_V4: Final = (
    "proofgraph.archived-reproduction-execution/4"
)
EXECUTION_EVIDENCE_ARCHIVE_MAGIC: Final = (
    b"PROOFGRAPH-EXECUTION-EVIDENCE-ARCHIVE-V3\n"
)
EXECUTION_EVIDENCE_ARCHIVE_REVIEW_PROFILE: Final = (
    "proofgraph.execution-evidence-archive-review/3"
)

_MAX_ARCHIVE_BYTES: Final = 2 * 1024 * 1024 * 1024
_MAX_MANIFEST_BYTES: Final = 16 * 1024 * 1024
_MAX_RECORD_BYTES: Final = 64 * 1024 * 1024
_MAX_ENTRY_BYTES: Final = 1024 * 1024 * 1024
_MAX_ENTRIES: Final = 32768
_MAX_JSON_DEPTH: Final = 64
_LENGTH_BYTES: Final = 8
_PATH_RE = re.compile(r"\A[a-z0-9][a-z0-9_./-]{0,254}\Z")
_ENTRY_ROLES: Final = frozenset({"blob", "raw", "validation", "audit", "reproduction"})
_RAW_SOURCE_VALIDATION_BY_ORIGIN: Final = MappingProxyType(
    {
        LOCAL_LINUX_EXECUTION_ORIGIN_V2: "runtime-factory-live",
        MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2: (
            "mac-vm-runtime-factory-live-at-export"
        ),
        NATIVE_DARWIN_EXECUTION_ORIGIN_V2: (
            "native-darwin-runtime-factory-live"
        ),
    }
)


class VerificationExecutionArchiveV2Error(IntegrityError):
    """Durable execution evidence is malformed, untrusted, or misbound."""


def verification_execution_archive_v2_implementation_digest() -> str:
    """Identify the exact durable reviewer source closure."""

    root = Path(__file__).resolve().parent
    names = (
        "bundle.py",
        "canonical.py",
        "executor_darwin_v2.py",
        "executor_v2.py",
        "errors.py",
        "graph.py",
        "interfaces.py",
        "models.py",
        "policy.py",
        "reproduction_v2.py",
        "reproduction_v3.py",
        "verification_authority.py",
        "verification_authority_state_v2.py",
        "verification_deployment_review_v2.py",
        "verification_environment_v2.py",
        "verification_execution_archive_v2.py",
        "verification_execution_journal_v2.py",
        "verification_execution_v2.py",
        "verification_native_darwin_deployment_v2.py",
        "verification_native_darwin_environment_v2.py",
        "verification_reproducer_binding_v2.py",
        "verification_runtime_v2.py",
        "verification_vm_runtime_v2.py",
    )
    try:
        sources = {name: sha256_digest((root / name).read_bytes()) for name in names}
    except OSError as exc:
        raise VerificationExecutionArchiveV2Error(
            "durable execution reviewer source closure is unavailable"
        ) from exc
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": EXECUTION_EVIDENCE_ARCHIVE_REVIEW_PROFILE,
                "source_digests": sources,
            }
        )
    )


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _digest(value: object, field: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise VerificationExecutionArchiveV2Error(
            f"{field} must be a canonical SHA-256 digest"
        ) from exc


def _archive_path(value: object, field: str) -> str:
    if type(value) is not str or _PATH_RE.fullmatch(value) is None:
        raise VerificationExecutionArchiveV2Error(
            f"{field} must be a bounded canonical archive path"
        )
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise VerificationExecutionArchiveV2Error(
            f"{field} must be a normalized relative archive path"
        )
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionEvidenceArchiveEntryV2(StrictModel):
    """One exact payload segment named by the archive manifest."""

    path: str
    role: str
    payload_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _archive_path(self.path, f"{name}.path")
        if self.role not in _ENTRY_ROLES:
            raise _schema_error(f"{name}.role", "is not a closed entry role")
        try:
            validate_digest(self.payload_digest)
        except (TypeError, ValueError) as exc:
            raise _schema_error(
                f"{name}.payload_digest", "must be a canonical digest"
            ) from exc
        if (
            type(self.size_bytes) is not int
            or self.size_bytes < 0
            or self.size_bytes > _MAX_ENTRY_BYTES
        ):
            raise _schema_error(f"{name}.size_bytes", "exceeds its hard boundary")
        if self.role != "blob" and self.size_bytes > _MAX_RECORD_BYTES:
            raise _schema_error(f"{name}.size_bytes", "exceeds the record boundary")
        if self.role == "blob":
            expected = f"blobs/sha256/{self.payload_digest.removeprefix('sha256:')}"
            if self.path != expected:
                raise _schema_error(f"{name}.path", "is not content-addressed")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionEvidenceArchiveManifestV2(StrictModel):
    """Canonical inventory and authority-inert declaration for one archive."""

    IDENTITY_FIELD: ClassVar[str] = "manifest_digest"

    schema_version: int = SCHEMA_VERSION
    manifest_digest: str = ""
    record_type: str = EXECUTION_EVIDENCE_ARCHIVE_V2_RECORD_TYPE
    format_profile: str = EXECUTION_EVIDENCE_ARCHIVE_V2_PROFILE
    reviewer_implementation_digest: str
    raw_record_paths: tuple[str, ...]
    validation_record_paths: tuple[str, ...]
    audit_record_paths: tuple[str, ...]
    reproduction_record_paths: tuple[str, ...]
    entries: tuple[ExecutionEvidenceArchiveEntryV2, ...]
    authority_effect: str = "none"
    external_journal_commitment_required: bool = True
    mac_vm_source_revalidation: str = "live-export-attestation-only"

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != EXECUTION_EVIDENCE_ARCHIVE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "has the wrong generation")
        if self.format_profile != EXECUTION_EVIDENCE_ARCHIVE_V2_PROFILE:
            raise _schema_error(f"{name}.format_profile", "has the wrong profile")
        if self.manifest_digest:
            try:
                validate_digest(self.manifest_digest)
            except (TypeError, ValueError) as exc:
                raise _schema_error(
                    f"{name}.manifest_digest", "must be a canonical digest"
                ) from exc
        try:
            validate_digest(self.reviewer_implementation_digest)
        except (TypeError, ValueError) as exc:
            raise _schema_error(
                f"{name}.reviewer_implementation_digest",
                "must be a canonical digest",
            ) from exc
        path_groups = (
            (self.raw_record_paths, "raw", "records/raw/"),
            (self.validation_record_paths, "validation", "records/validation/"),
            (self.audit_record_paths, "audit", "records/audit/"),
            (self.reproduction_record_paths, "reproduction", "records/reproduction/"),
        )
        for paths, _role, prefix in path_groups:
            if type(paths) is not tuple or paths != tuple(sorted(set(paths))):
                raise _schema_error(f"{name}", "record paths must be sorted and unique")
            for path in paths:
                _archive_path(path, f"{name} record path")
                if not path.startswith(prefix) or not path.endswith(".json"):
                    raise _schema_error(f"{name}", "record path has the wrong namespace")
        if not any(paths for paths, _role, _prefix in path_groups):
            raise _schema_error(name, "must retain at least one issuance")
        if type(self.entries) is not tuple or not self.entries:
            raise _schema_error(f"{name}.entries", "must be a nonempty inventory")
        if len(self.entries) > _MAX_ENTRIES:
            raise _schema_error(f"{name}.entries", "exceeds its hard count boundary")
        paths = tuple(item.path for item in self.entries)
        if paths != tuple(sorted(set(paths))):
            raise _schema_error(f"{name}.entries", "must be sorted without duplicates")
        by_path = {item.path: item for item in self.entries}
        referenced: set[str] = set()
        for record_paths, role, _prefix in path_groups:
            for path in record_paths:
                referenced.add(path)
                if path not in by_path or by_path[path].role != role:
                    raise _schema_error(f"{name}.entries", "mislabels a record entry")
        nonblobs = {item.path for item in self.entries if item.role != "blob"}
        if nonblobs != referenced:
            raise _schema_error(f"{name}.entries", "contains an unreferenced record")
        if self.authority_effect != "none":
            raise _schema_error(f"{name}.authority_effect", "must remain none")
        if self.external_journal_commitment_required is not True:
            raise _schema_error(name, "must require external journal trust")
        if self.mac_vm_source_revalidation != "live-export-attestation-only":
            raise _schema_error(name, "misstates the Mac source-evidence boundary")


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True)
class ExecutionEvidenceArchiveV2:
    """Authority-inert exact bytes for one deterministic evidence archive."""

    archive_bytes: bytes
    archive_digest: str
    manifest: ExecutionEvidenceArchiveManifestV2
    entries: Mapping[str, bytes]

    def __post_init__(self) -> None:
        if type(self.archive_bytes) is not bytes:
            raise VerificationExecutionArchiveV2Error(
                "execution evidence archive must be exact bytes"
            )
        _digest(self.archive_digest, "archive_digest")
        if sha256_digest(self.archive_bytes) != self.archive_digest:
            raise VerificationExecutionArchiveV2Error(
                "archive digest differs from its exact bytes"
            )
        if type(self.manifest) is not ExecutionEvidenceArchiveManifestV2:
            raise VerificationExecutionArchiveV2Error(
                "archive manifest has the wrong exact type"
            )
        self.manifest.require_valid_digest()
        if not isinstance(self.entries, Mapping):
            raise VerificationExecutionArchiveV2Error(
                "archive entry index must be a mapping"
            )


@dataclass(frozen=True, slots=True)
class _LiveExportedArchiveSealV2:
    reference: weakref.ReferenceType[ExecutionEvidenceArchiveV2]
    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    archive_bytes_identity: int
    manifest_identity: int
    entries_identity: int
    entry_payload_identities: tuple[tuple[str, int], ...]


_LIVE_EXPORTED_ARCHIVE_LOCK = threading.Lock()
_LIVE_EXPORTED_ARCHIVES: dict[int, _LiveExportedArchiveSealV2] = {}


def _duplicate_rejecting_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _require_bounded_json_depth(payload: bytes, label: str) -> None:
    """Reject pathological nesting before invoking recursive JSON machinery."""

    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # double quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # left brace/bracket
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise VerificationExecutionArchiveV2Error(
                    f"{label} exceeds its JSON nesting boundary"
                )
        elif byte in (0x7D, 0x5D):  # right brace/bracket
            depth -= 1
            if depth < 0:
                raise VerificationExecutionArchiveV2Error(
                    f"{label} is not strict UTF-8 JSON"
                )


def _exact_json(payload: bytes, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or len(payload) > _MAX_RECORD_BYTES:
        raise VerificationExecutionArchiveV2Error(f"{label} exceeds its byte boundary")
    _require_bounded_json_depth(payload, label)
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_duplicate_rejecting_object,
            parse_constant=_reject_nonfinite,
        )
    except (
        UnicodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise VerificationExecutionArchiveV2Error(
            f"{label} is not strict UTF-8 JSON"
        ) from exc
    if type(decoded) is not dict:
        raise VerificationExecutionArchiveV2Error(
            f"{label} is not one canonical JSON object"
        )
    try:
        canonical = canonical_json_bytes(decoded)
    except (CanonicalizationError, OverflowError, RecursionError) as exc:
        raise VerificationExecutionArchiveV2Error(
            f"{label} is not one canonical JSON object"
        ) from exc
    if canonical != payload:
        raise VerificationExecutionArchiveV2Error(
            f"{label} is not one canonical JSON object"
        )
    return decoded


def _encode_archive(
    manifest: ExecutionEvidenceArchiveManifestV2,
    entries: Mapping[str, bytes],
) -> bytes:
    manifest_bytes = canonical_json_bytes(manifest.to_dict())
    if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
        raise VerificationExecutionArchiveV2Error("archive manifest is excessive")
    segments = [
        EXECUTION_EVIDENCE_ARCHIVE_MAGIC,
        len(manifest_bytes).to_bytes(_LENGTH_BYTES, "big"),
        manifest_bytes,
    ]
    total_size = sum(len(segment) for segment in segments)
    for entry in manifest.entries:
        payload = entries.get(entry.path)
        if type(payload) is not bytes:
            raise VerificationExecutionArchiveV2Error(
                f"archive entry {entry.path!r} is unavailable"
            )
        if len(payload) != entry.size_bytes or sha256_digest(payload) != entry.payload_digest:
            raise VerificationExecutionArchiveV2Error(
                f"archive entry {entry.path!r} differs from its inventory"
            )
        total_size += len(payload)
        if total_size > _MAX_ARCHIVE_BYTES:
            raise VerificationExecutionArchiveV2Error("archive exceeds its hard boundary")
        segments.append(payload)
    return b"".join(segments)


def parse_execution_evidence_archive_v2(
    archive_bytes: bytes,
) -> ExecutionEvidenceArchiveV2:
    """Strictly parse an archive without creating any execution authority."""

    return _parse_execution_evidence_archive_v2(
        archive_bytes,
        precomputed_archive_digest=None,
    )


def _parse_execution_evidence_archive_v2(
    archive_bytes: bytes,
    *,
    precomputed_archive_digest: str | None,
) -> ExecutionEvidenceArchiveV2:
    if type(archive_bytes) is not bytes:
        raise VerificationExecutionArchiveV2Error("archive must be exact bytes")
    if len(archive_bytes) > _MAX_ARCHIVE_BYTES:
        raise VerificationExecutionArchiveV2Error("archive exceeds its hard boundary")
    prefix = len(EXECUTION_EVIDENCE_ARCHIVE_MAGIC)
    if not archive_bytes.startswith(EXECUTION_EVIDENCE_ARCHIVE_MAGIC):
        raise VerificationExecutionArchiveV2Error("archive magic is invalid")
    if len(archive_bytes) < prefix + _LENGTH_BYTES:
        raise VerificationExecutionArchiveV2Error("archive header is truncated")
    manifest_size = int.from_bytes(
        archive_bytes[prefix : prefix + _LENGTH_BYTES], "big"
    )
    if manifest_size <= 0 or manifest_size > _MAX_MANIFEST_BYTES:
        raise VerificationExecutionArchiveV2Error("archive manifest size is invalid")
    cursor = prefix + _LENGTH_BYTES
    end = cursor + manifest_size
    if end > len(archive_bytes):
        raise VerificationExecutionArchiveV2Error("archive manifest is truncated")
    manifest_value = _exact_json(archive_bytes[cursor:end], "archive manifest")
    try:
        manifest = ExecutionEvidenceArchiveManifestV2.from_dict(manifest_value)
        manifest.require_valid_digest()
    except Exception as exc:
        raise VerificationExecutionArchiveV2Error("archive manifest is invalid") from exc
    if manifest.reviewer_implementation_digest != (
        verification_execution_archive_v2_implementation_digest()
    ):
        raise VerificationExecutionArchiveV2Error(
            "archive was produced for another durable reviewer implementation"
        )
    cursor = end
    entries: dict[str, bytes] = {}
    for entry in manifest.entries:
        next_cursor = cursor + entry.size_bytes
        if next_cursor > len(archive_bytes):
            raise VerificationExecutionArchiveV2Error(
                f"archive entry {entry.path!r} is truncated"
            )
        payload = archive_bytes[cursor:next_cursor]
        if sha256_digest(payload) != entry.payload_digest:
            raise VerificationExecutionArchiveV2Error(
                f"archive entry {entry.path!r} has the wrong digest"
            )
        entries[entry.path] = payload
        cursor = next_cursor
    if cursor != len(archive_bytes):
        raise VerificationExecutionArchiveV2Error("archive has trailing bytes")
    return ExecutionEvidenceArchiveV2(
        archive_bytes=archive_bytes,
        archive_digest=(
            sha256_digest(archive_bytes)
            if precomputed_archive_digest is None
            else _digest(precomputed_archive_digest, "precomputed archive digest")
        ),
        manifest=manifest,
        entries=MappingProxyType(entries),
    )


def _register_live_exported_execution_evidence_archive_v2(
    archive: ExecutionEvidenceArchiveV2,
) -> ExecutionEvidenceArchiveV2:
    """Seal the exact result of one live issuance export in this process."""

    identity = id(archive)

    def discard(reference: weakref.ReferenceType[ExecutionEvidenceArchiveV2]) -> None:
        with _LIVE_EXPORTED_ARCHIVE_LOCK:
            current = _LIVE_EXPORTED_ARCHIVES.get(identity)
            if current is not None and current.reference is reference:
                del _LIVE_EXPORTED_ARCHIVES[identity]

    reference = weakref.ref(archive, discard)
    seal = _LiveExportedArchiveSealV2(
        reference=reference,
        archive_digest=archive.archive_digest,
        manifest_digest=archive.manifest.manifest_digest,
        reviewer_implementation_digest=(
            archive.manifest.reviewer_implementation_digest
        ),
        archive_bytes_identity=id(archive.archive_bytes),
        manifest_identity=id(archive.manifest),
        entries_identity=id(archive.entries),
        entry_payload_identities=tuple(
            (path, id(payload)) for path, payload in sorted(archive.entries.items())
        ),
    )
    with _LIVE_EXPORTED_ARCHIVE_LOCK:
        existing = _LIVE_EXPORTED_ARCHIVES.get(identity)
        if existing is not None and existing.reference() is not None:
            raise VerificationExecutionArchiveV2Error(
                "execution evidence archive identity is already registered"
            )
        _LIVE_EXPORTED_ARCHIVES[identity] = seal
    return archive


def require_live_exported_execution_evidence_archive_v2(
    archive: object,
) -> ExecutionEvidenceArchiveV2:
    """Require the still-live exact result of the issuance-export factory.

    Valid canonical bytes, a matching digest, or an equal parsed archive are
    intentionally insufficient.  This capability exists only long enough for
    the coordinator to durably journal the export produced from live sealed
    validator/audit/reproduction issuances.
    """

    if type(archive) is not ExecutionEvidenceArchiveV2:
        raise VerificationExecutionArchiveV2Error(
            "journal commitment requires an exact live-exported archive"
        )
    with _LIVE_EXPORTED_ARCHIVE_LOCK:
        seal = _LIVE_EXPORTED_ARCHIVES.get(id(archive))
        if seal is None or seal.reference() is not archive:
            raise VerificationExecutionArchiveV2Error(
                "archive was not exported from live execution issuances"
            )
        expected = (
            seal.archive_digest,
            seal.manifest_digest,
            seal.reviewer_implementation_digest,
            seal.archive_bytes_identity,
            seal.manifest_identity,
            seal.entries_identity,
            seal.entry_payload_identities,
        )
    observed = (
        archive.archive_digest,
        archive.manifest.manifest_digest,
        archive.manifest.reviewer_implementation_digest,
        id(archive.archive_bytes),
        id(archive.manifest),
        id(archive.entries),
        tuple((path, id(payload)) for path, payload in sorted(archive.entries.items())),
    )
    if observed != expected:
        raise VerificationExecutionArchiveV2Error(
            "live-exported archive differs from its process-local seal"
        )
    reparsed = _parse_execution_evidence_archive_v2(
        archive.archive_bytes,
        precomputed_archive_digest=archive.archive_digest,
    )
    if (
        reparsed.archive_digest != archive.archive_digest
        or reparsed.manifest != archive.manifest
        or dict(reparsed.entries) != dict(archive.entries)
    ):
        raise VerificationExecutionArchiveV2Error(
            "live-exported archive no longer matches its canonical bytes"
        )
    return archive


class _ArchiveBuilder:
    def __init__(self) -> None:
        self.entries: dict[str, tuple[str, bytes]] = {}

    def add(self, path: str, role: str, payload: bytes) -> str:
        _archive_path(path, "archive entry path")
        if role not in _ENTRY_ROLES:
            raise VerificationExecutionArchiveV2Error("archive entry role is invalid")
        if type(payload) is not bytes:
            raise VerificationExecutionArchiveV2Error("archive payload must be bytes")
        if len(payload) > _MAX_ENTRY_BYTES or (
            role != "blob" and len(payload) > _MAX_RECORD_BYTES
        ):
            raise VerificationExecutionArchiveV2Error("archive payload is excessive")
        existing = self.entries.get(path)
        candidate = (role, payload)
        if existing is not None and existing != candidate:
            raise VerificationExecutionArchiveV2Error(
                f"conflicting archive content at {path!r}"
            )
        self.entries[path] = candidate
        if len(self.entries) > _MAX_ENTRIES:
            raise VerificationExecutionArchiveV2Error(
                "archive exceeds its hard entry-count boundary"
            )
        return path

    def blob(self, payload: bytes) -> str:
        if type(payload) is not bytes:
            raise VerificationExecutionArchiveV2Error("blob payload must be bytes")
        digest = sha256_digest(payload)
        path = f"blobs/sha256/{digest.removeprefix('sha256:')}"
        self.add(path, "blob", payload)
        return digest

    def record(self, path: str, role: str, value: Mapping[str, Any]) -> str:
        return self.add(path, role, canonical_json_bytes(dict(value)))


def _record_path(namespace: str, digest: str) -> str:
    _digest(digest, f"{namespace} record digest")
    return f"records/{namespace}/{digest.removeprefix('sha256:')}.json"


def _raw_source_validation(execution_origin: object) -> str:
    try:
        return _RAW_SOURCE_VALIDATION_BY_ORIGIN[execution_origin]  # type: ignore[index]
    except (KeyError, TypeError) as exc:
        raise VerificationExecutionArchiveV2Error(
            "raw execution has an unsupported source-validation origin"
        ) from exc


def _raw_archive_record(
    builder: _ArchiveBuilder,
    raw_value: RawVerifierExecutionV2,
) -> str:
    raw = require_runtime_issued_raw_execution(raw_value)
    for item in (*raw.inputs, *raw.outputs):
        builder.blob(item.payload)
    builder.blob(raw.stdout)
    builder.blob(raw.stderr)
    path = _record_path("raw", raw.snapshot_digest)
    builder.record(
        path,
        "raw",
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": EXECUTION_EVIDENCE_RAW_RECORD_V2,
            "snapshot_digest": raw.snapshot_digest,
            "identity": raw.identity_object(),
            "source_validation": _raw_source_validation(raw.execution_origin),
        },
    )
    return path


def _materialize_iterable(value: object, label: str) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes, Mapping)):
        raise VerificationExecutionArchiveV2Error(f"{label} must be an iterable")
    try:
        return tuple(value)  # type: ignore[arg-type]
    except TypeError as exc:
        raise VerificationExecutionArchiveV2Error(
            f"{label} must be an iterable"
        ) from exc


def build_execution_evidence_archive_v2(
    *,
    validation_issuances: Iterable[ValidationExecutionIssuanceV2] = (),
    audit_issuances: Iterable[AuditExecutionIssuanceV2] = (),
    reproduction_issuances: Iterable[ReproductionIssuanceV3] = (),
) -> ExecutionEvidenceArchiveV2:
    """Export currently live issuances into one deterministic archive.

    The returned digest has no authority until an external journal durably
    commits it.  Callers must perform that commitment while the factory-issued
    objects supplied here are still live.
    """

    validations = _materialize_iterable(validation_issuances, "validation issuances")
    audits = _materialize_iterable(audit_issuances, "audit issuances")
    reproductions = _materialize_iterable(
        reproduction_issuances, "reproduction issuances"
    )
    if not (validations or audits or reproductions):
        raise VerificationExecutionArchiveV2Error(
            "execution evidence archive must contain at least one issuance"
        )
    builder = _ArchiveBuilder()
    raw_paths: dict[str, str] = {}
    validation_paths: dict[str, str] = {}
    audit_paths: dict[str, str] = {}
    reproduction_paths: dict[str, str] = {}

    def add_raw(raw: RawVerifierExecutionV2) -> None:
        checked = require_runtime_issued_raw_execution(raw)
        path = _raw_archive_record(builder, checked)
        existing = raw_paths.setdefault(checked.snapshot_digest, path)
        if existing != path:
            raise VerificationExecutionArchiveV2Error(
                "one raw digest resolved to conflicting archive records"
            )

    for candidate in validations:
        issuance = _require_validation_issuance(candidate)
        key = issuance.validation_record.digest
        if key in validation_paths:
            raise VerificationExecutionArchiveV2Error(
                "duplicate validation issuance in archive"
            )
        for raw in issuance.raw_executions:
            add_raw(raw)
        semantic = tuple(builder.blob(item) for item in issuance.semantic_result_bytes)
        envelope = builder.blob(issuance.artifact_envelope_bytes)
        artifact_payload = builder.blob(issuance.artifact_payload_bytes)
        path = _record_path("validation", key)
        builder.record(
            path,
            "validation",
            {
                "schema_version": SCHEMA_VERSION,
                "record_type": EXECUTION_EVIDENCE_VALIDATION_RECORD_V2,
                "issuance_content_digest": _validation_issuance_content_digest(
                    issuance
                ),
                "validation_record": issuance.validation_record.to_dict(),
                "execution_records": [
                    item.to_dict() for item in issuance.execution_records
                ],
                "raw_execution_digests": [
                    item.snapshot_digest for item in issuance.raw_executions
                ],
                "active_profile_digests": [
                    item.profile.profile_digest for item in issuance.active_verifiers
                ],
                "active_approval_digests": [
                    item.approval.approval_digest
                    for item in issuance.active_verifiers
                ],
                "result_sources": [item.to_dict() for item in issuance.result_sources],
                "semantic_result_blob_digests": list(semantic),
                "artifact": issuance.artifact.to_dict(),
                "artifact_envelope_blob_digest": envelope,
                "artifact_payload_blob_digest": artifact_payload,
                "logical_scope": issuance.logical_scope.to_dict(),
                "policy": issuance.policy.to_dict(),
                "registry": issuance.registry.to_dict(),
                "entry": issuance.entry.to_dict(),
                "workflow_spec": issuance.workflow_spec.to_dict(),
                "command_specs": [item.to_dict() for item in issuance.command_specs],
                "capability": issuance.capability,
            },
        )
        validation_paths[key] = path

    for candidate in audits:
        issuance = _require_audit_issuance(candidate)
        key = issuance.audit_record.digest
        if key in audit_paths:
            raise VerificationExecutionArchiveV2Error(
                "duplicate audit issuance in archive"
            )
        add_raw(issuance.raw_execution)
        semantic = builder.blob(issuance.semantic_result_bytes)
        subject_envelope = builder.blob(issuance.audited_subject_envelope_bytes)
        path = _record_path("audit", key)
        builder.record(
            path,
            "audit",
            {
                "schema_version": SCHEMA_VERSION,
                "record_type": EXECUTION_EVIDENCE_AUDIT_RECORD_V2,
                "issuance_content_digest": _audit_issuance_content_digest(issuance),
                "audit_record": issuance.audit_record.to_dict(),
                "execution_record": issuance.execution_record.to_dict(),
                "raw_execution_digest": issuance.raw_execution.snapshot_digest,
                "active_profile_digest": issuance.active_verifier.profile.profile_digest,
                "active_approval_digest": (
                    issuance.active_verifier.approval.approval_digest
                ),
                "result_source": issuance.result_source.to_dict(),
                "semantic_result_blob_digest": semantic,
                "audited_subject": issuance.audited_subject.to_dict(),
                "audited_subject_envelope_blob_digest": subject_envelope,
                "policy": issuance.policy.to_dict(),
                "registry": issuance.registry.to_dict(),
                "entry": issuance.entry.to_dict(),
                "workflow_spec": issuance.workflow_spec.to_dict(),
                "command_spec": issuance.command_spec.to_dict(),
                "capability": issuance.capability,
            },
        )
        audit_paths[key] = path

    for candidate in reproductions:
        issuance = _require_reproduction_issuance(candidate)
        _verify_reproduction_issuance(issuance)
        key = issuance.reproduction_record.digest
        if key in reproduction_paths:
            raise VerificationExecutionArchiveV2Error(
                "duplicate reproduction issuance in archive"
            )
        add_raw(issuance.raw_execution)
        bundle_blob = builder.blob(issuance.bundle.archive_bytes)
        byte_fields = {
            "request_blob_digest": builder.blob(issuance.request_bytes),
            "result_blob_digest": builder.blob(issuance.result_bytes),
            "semantic_stdout_blob_digest": builder.blob(issuance.semantic_stdout),
            "semantic_stderr_blob_digest": builder.blob(issuance.semantic_stderr),
            "environment_blob_digest": builder.blob(issuance.environment_bytes),
            "log_blob_digest": builder.blob(issuance.log_bytes),
            "output_manifest_blob_digest": builder.blob(
                issuance.output_manifest_bytes
            ),
        }
        output_items = [
            {"role": role, "payload_blob_digest": builder.blob(payload)}
            for role, payload in issuance.output_items
        ]
        path = _record_path("reproduction", key)
        builder.record(
            path,
            "reproduction",
            {
                "schema_version": SCHEMA_VERSION,
                "record_type": EXECUTION_EVIDENCE_REPRODUCTION_RECORD_V4,
                "reproduction_record": issuance.reproduction_record.to_dict(),
                "execution_record": issuance.execution_record.to_dict(),
                "raw_execution_digest": issuance.raw_execution.snapshot_digest,
                "active_profile_digest": issuance.active_verifier.profile.profile_digest,
                "active_approval_digest": (
                    issuance.active_verifier.approval.approval_digest
                ),
                "bundle_blob_digest": bundle_blob,
                "command": issuance.command.to_dict(),
                "route_subject": issuance.route_subject.to_dict(),
                "policy": issuance.policy.to_dict(),
                "registry": issuance.registry.to_dict(),
                "entry": issuance.entry.to_dict(),
                **byte_fields,
                "output_items": output_items,
            },
        )
        reproduction_paths[key] = path

    entry_models = tuple(
        ExecutionEvidenceArchiveEntryV2(
            path=path,
            role=role,
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
        )
        for path, (role, payload) in sorted(builder.entries.items())
    )
    manifest = ExecutionEvidenceArchiveManifestV2(
        reviewer_implementation_digest=(
            verification_execution_archive_v2_implementation_digest()
        ),
        raw_record_paths=tuple(sorted(raw_paths.values())),
        validation_record_paths=tuple(sorted(validation_paths.values())),
        audit_record_paths=tuple(sorted(audit_paths.values())),
        reproduction_record_paths=tuple(sorted(reproduction_paths.values())),
        entries=entry_models,
    ).with_digest()
    payloads = MappingProxyType(
        {path: payload for path, (_role, payload) in builder.entries.items()}
    )
    archive_bytes = _encode_archive(manifest, payloads)
    archive = parse_execution_evidence_archive_v2(archive_bytes)
    return _register_live_exported_execution_evidence_archive_v2(archive)


def _model(expected: type[Any], value: object, label: str) -> Any:
    if type(value) is not dict:
        raise VerificationExecutionArchiveV2Error(
            f"{label} must be one exact canonical record"
        )
    try:
        record = expected.from_dict(value)
        if issubclass(expected, StrictModel) and expected.IDENTITY_FIELD is not None:
            record.require_valid_digest()
        if record.to_dict() != value:
            raise ValueError("record changed during round trip")
    except Exception as exc:
        raise VerificationExecutionArchiveV2Error(f"{label} is invalid") from exc
    return record


def _exact_array(value: object, label: str) -> list[Any]:
    if type(value) is not list:
        raise VerificationExecutionArchiveV2Error(f"{label} must be an exact array")
    return value


def _exact_text(value: object, label: str) -> str:
    if type(value) is not str or not value or value != value.strip() or "\x00" in value:
        raise VerificationExecutionArchiveV2Error(
            f"{label} must be nonempty canonical text"
        )
    return value


def _blob_path(digest: str) -> str:
    _digest(digest, "blob digest")
    return f"blobs/sha256/{digest.removeprefix('sha256:')}"


class _ArchiveReader:
    def __init__(self, archive: ExecutionEvidenceArchiveV2) -> None:
        self.archive = archive
        self.used_paths: set[str] = set()
        self.entries_by_path = {
            item.path: item for item in self.archive.manifest.entries
        }
        if len(self.entries_by_path) != len(self.archive.manifest.entries):
            raise VerificationExecutionArchiveV2Error(
                "archive manifest entry index is ambiguous"
            )
        self.validated_blob_paths: set[str] = set()

    def record(self, path: str, role: str) -> dict[str, Any]:
        entry = self.entries_by_path.get(path)
        if entry is None or entry.role != role:
            raise VerificationExecutionArchiveV2Error(
                f"archive record {path!r} is missing or mislabelled"
            )
        self.used_paths.add(path)
        return _exact_json(self.archive.entries[path], f"archive record {path!r}")

    def blob(self, digest_value: object, label: str) -> bytes:
        digest = _digest(digest_value, label)
        path = _blob_path(digest)
        entry = self.entries_by_path.get(path)
        if entry is None or entry.role != "blob":
            raise VerificationExecutionArchiveV2Error(
                f"{label} names an unavailable archive blob"
            )
        payload = self.archive.entries[path]
        if path not in self.validated_blob_paths and sha256_digest(payload) != digest:
            raise VerificationExecutionArchiveV2Error(
                f"{label} differs from its exact archive bytes"
            )
        self.validated_blob_paths.add(path)
        self.used_paths.add(path)
        return payload

    def require_no_unreferenced_entries(self) -> None:
        expected = {item.path for item in self.archive.manifest.entries}
        if self.used_paths != expected:
            raise VerificationExecutionArchiveV2Error(
                "archive contains missing or unreferenced records/blobs"
            )


def _review_raw_records(
    reader: _ArchiveReader,
) -> dict[str, RawVerifierExecutionV2]:
    result: dict[str, RawVerifierExecutionV2] = {}
    for path in reader.archive.manifest.raw_record_paths:
        value = reader.record(path, "raw")
        if set(value) != {
            "schema_version",
            "record_type",
            "snapshot_digest",
            "identity",
            "source_validation",
        }:
            raise VerificationExecutionArchiveV2Error(
                "archived raw record has missing or extra fields"
            )
        if (
            value["schema_version"] != SCHEMA_VERSION
            or value["record_type"] != EXECUTION_EVIDENCE_RAW_RECORD_V2
        ):
            raise VerificationExecutionArchiveV2Error(
                "archived raw record has the wrong generation"
            )
        snapshot_digest = _digest(value["snapshot_digest"], "raw snapshot digest")
        if path != _record_path("raw", snapshot_digest):
            raise VerificationExecutionArchiveV2Error(
                "raw archive path differs from its snapshot identity"
            )
        identity = value["identity"]
        if type(identity) is not dict:
            raise VerificationExecutionArchiveV2Error(
                "archived raw identity must be an exact object"
            )
        input_payloads: dict[str, bytes] = {}
        output_payloads: dict[str, bytes] = {}
        for field, target in (("inputs", input_payloads), ("outputs", output_payloads)):
            items = _exact_array(identity.get(field), f"raw {field}")
            if len(items) > _MAX_ENTRIES:
                raise VerificationExecutionArchiveV2Error(
                    f"raw {field} exceeds its hard count boundary"
                )
            for item in items:
                if type(item) is not dict:
                    raise VerificationExecutionArchiveV2Error(
                        f"raw {field} contains an invalid identity"
                    )
                relative_path = _exact_text(
                    item.get("relative_path"), f"raw {field} path"
                )
                target[relative_path] = reader.blob(
                    item.get("payload_digest"), f"raw {field} payload"
                )
        try:
            raw = _review_archived_raw_execution_v2(
                snapshot_digest=snapshot_digest,
                identity_object=identity,
                input_payloads=MappingProxyType(input_payloads),
                output_payloads=MappingProxyType(output_payloads),
                stdout=reader.blob(identity.get("stdout_digest"), "raw stdout"),
                stderr=reader.blob(identity.get("stderr_digest"), "raw stderr"),
            )
        except VerificationExecutionArchiveV2Error:
            raise
        except Exception as exc:
            raise VerificationExecutionArchiveV2Error(
                "archived raw execution failed exact schema/content review"
            ) from exc
        expected_source = _raw_source_validation(raw.execution_origin)
        if value["source_validation"] != expected_source:
            raise VerificationExecutionArchiveV2Error(
                "raw source-validation declaration is inconsistent"
            )
        if snapshot_digest in result:
            raise VerificationExecutionArchiveV2Error(
                "archive contains duplicate raw execution identities"
            )
        result[snapshot_digest] = raw
    return result


def _historical_active(
    raw: RawVerifierExecutionV2,
    resolver: VerifierAuthorityResolverV2,
) -> ActiveVerifierV2:
    if raw.execution_origin == LOCAL_LINUX_EXECUTION_ORIGIN_V2:
        operating_system = VerifierOperatingSystem.LINUX
        architecture = raw.capability_report.machine
    elif raw.execution_origin == NATIVE_DARWIN_EXECUTION_ORIGIN_V2:
        operating_system = VerifierOperatingSystem.DARWIN
        architecture = raw.capability_report.machine
    elif raw.execution_origin == MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2:
        operating_system = VerifierOperatingSystem.DARWIN
        architecture = raw.host_architecture
        if type(architecture) is not str:
            raise VerificationExecutionArchiveV2Error(
                "Mac raw execution omits its host architecture"
            )
    else:
        raise VerificationExecutionArchiveV2Error(
            "raw execution has an unsupported origin"
        )
    try:
        active = resolver.resolve_historical(
            raw.approval_digest,
            evidence_issued_at=raw.authority_timestamp,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=raw.certification_scope_digest,
            operating_system=operating_system,
            architecture=architecture,
            isolation_backend=raw.isolation_backend,
            deployment_configuration_digest=raw.deployment_configuration_digest,
            environment_manifest_digest=raw.environment_manifest_digest,
            run_configuration_digest=raw.run_configuration_digest,
        )
    except Exception as exc:
        raise VerificationExecutionArchiveV2Error(
            "archived raw execution does not resolve against external historical authority"
        ) from exc
    return active


@dataclass(frozen=True, slots=True)
class _DurableValidationEvidenceV2:
    validation_record: ValidationRecord
    execution_records: tuple[ValidatorExecutionRecordV2, ...]
    semantic_result_bytes: tuple[bytes, ...]
    artifact: Artifact
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ValidatorEntry
    capability: str
    content_digest: str


@dataclass(frozen=True, slots=True)
class _DurableAuditEvidenceV2:
    audit_record: AuditRecord
    execution_record: AuditExecutionRecordV2
    semantic_result_bytes: bytes
    audited_subject: DependencyClosure
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ValidatorEntry
    capability: str
    content_digest: str


@dataclass(frozen=True, slots=True)
class _DurableReproductionEvidenceV4:
    reproduction_record: ReproductionRecord
    execution_record: ReproductionExecutionRecordV4
    bundle: VerifiedReproductionBundle
    command: BundleCommandV2
    route_subject: ClosureRouteSubject
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ReproducerEntry
    content_digest: str


def _validation_durable_digest(value: _DurableValidationEvidenceV2) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.durable-validation-evidence/3",
                "validation_record": value.validation_record.to_dict(),
                "execution_records": [item.to_dict() for item in value.execution_records],
                "semantic_result_digests": [
                    sha256_digest(item) for item in value.semantic_result_bytes
                ],
                "artifact": value.artifact.to_dict(),
                "policy": value.policy.to_dict(),
                "registry": value.registry.to_dict(),
                "entry": value.entry.to_dict(),
                "capability": value.capability,
            }
        )
    )


def _audit_durable_digest(value: _DurableAuditEvidenceV2) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.durable-audit-evidence/3",
                "audit_record": value.audit_record.to_dict(),
                "execution_record": value.execution_record.to_dict(),
                "semantic_result_digest": sha256_digest(value.semantic_result_bytes),
                "audited_subject": value.audited_subject.to_dict(),
                "policy": value.policy.to_dict(),
                "registry": value.registry.to_dict(),
                "entry": value.entry.to_dict(),
                "capability": value.capability,
            }
        )
    )


def _reproduction_durable_digest(value: _DurableReproductionEvidenceV4) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.durable-reproduction-evidence/4",
                "reproduction_record": value.reproduction_record.to_dict(),
                "execution_record": value.execution_record.to_dict(),
                "bundle_digest": value.bundle.bundle_digest,
                "bundle_archive_digest": sha256_digest(value.bundle.archive_bytes),
                "command": value.command.to_dict(),
                "route_subject": value.route_subject.to_dict(),
                "policy": value.policy.to_dict(),
                "registry": value.registry.to_dict(),
                "entry": value.entry.to_dict(),
            }
        )
    )


def _archived_validation_issuance_digest(
    *,
    validation_record: ValidationRecord,
    execution_records: tuple[ValidatorExecutionRecordV2, ...],
    raw_executions: tuple[RawVerifierExecutionV2, ...],
    active_verifiers: tuple[ActiveVerifierV2, ...],
    result_sources: tuple[VerifierResultSourceV2, ...],
    semantic_result_bytes: tuple[bytes, ...],
    artifact: Artifact,
    artifact_envelope_bytes: bytes,
    artifact_payload_bytes: bytes,
    logical_scope: ScopeRef,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ValidatorEntry,
    workflow_spec: ValidatorWorkflowSpec,
    command_specs: tuple[ValidatorCommandSpec, ...],
    capability: str,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.validation-execution-issuance-seal/3",
                "validation_record": validation_record.to_dict(),
                "execution_records": [item.to_dict() for item in execution_records],
                "raw_execution_digests": [
                    item.snapshot_digest for item in raw_executions
                ],
                "active_profile_digests": [
                    item.profile.profile_digest for item in active_verifiers
                ],
                "active_approval_digests": [
                    item.approval.approval_digest for item in active_verifiers
                ],
                "result_sources": [item.to_dict() for item in result_sources],
                "semantic_result_digests": [
                    sha256_digest(item) for item in semantic_result_bytes
                ],
                "artifact": artifact.to_dict(),
                "artifact_envelope_digest": sha256_digest(artifact_envelope_bytes),
                "artifact_payload_digest": sha256_digest(artifact_payload_bytes),
                "logical_scope": logical_scope.to_dict(),
                "policy": policy.to_dict(),
                "registry": registry.to_dict(),
                "entry": entry.to_dict(),
                "workflow_spec": workflow_spec.to_dict(),
                "command_specs": [item.to_dict() for item in command_specs],
                "capability": capability,
            }
        )
    )


def _archived_audit_issuance_digest(
    *,
    audit_record: AuditRecord,
    execution_record: AuditExecutionRecordV2,
    raw_execution: RawVerifierExecutionV2,
    active_verifier: ActiveVerifierV2,
    result_source: VerifierResultSourceV2,
    semantic_result_bytes: bytes,
    audited_subject: DependencyClosure,
    audited_subject_envelope_bytes: bytes,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ValidatorEntry,
    workflow_spec: ValidatorWorkflowSpec,
    command_spec: ValidatorCommandSpec,
    capability: str,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.audit-execution-issuance-seal/3",
                "audit_record": audit_record.to_dict(),
                "execution_record": execution_record.to_dict(),
                "raw_execution_digest": raw_execution.snapshot_digest,
                "active_profile_digest": active_verifier.profile.profile_digest,
                "active_approval_digest": (
                    active_verifier.approval.approval_digest
                ),
                "result_source": result_source.to_dict(),
                "semantic_result_digest": sha256_digest(semantic_result_bytes),
                "audited_subject": audited_subject.to_dict(),
                "audited_subject_envelope_digest": sha256_digest(
                    audited_subject_envelope_bytes
                ),
                "policy": policy.to_dict(),
                "registry": registry.to_dict(),
                "entry": entry.to_dict(),
                "workflow_spec": workflow_spec.to_dict(),
                "command_spec": command_spec.to_dict(),
                "capability": capability,
            }
        )
    )


def _raws_and_actives(
    digests: object,
    *,
    raws: Mapping[str, RawVerifierExecutionV2],
    resolver: VerifierAuthorityResolverV2,
    label: str,
) -> tuple[tuple[RawVerifierExecutionV2, ...], tuple[ActiveVerifierV2, ...]]:
    values = _exact_array(digests, label)
    selected: list[RawVerifierExecutionV2] = []
    active: list[ActiveVerifierV2] = []
    seen: set[str] = set()
    for value in values:
        digest = _digest(value, label)
        if digest in seen:
            raise VerificationExecutionArchiveV2Error(
                f"{label} contains a duplicate raw execution"
            )
        seen.add(digest)
        try:
            raw = raws[digest]
        except KeyError as exc:
            raise VerificationExecutionArchiveV2Error(
                f"{label} names an unavailable raw execution"
            ) from exc
        selected.append(raw)
        active.append(_historical_active(raw, resolver))
    return tuple(selected), tuple(active)


def _review_validation_records(
    reader: _ArchiveReader,
    *,
    raws: Mapping[str, RawVerifierExecutionV2],
    resolver: VerifierAuthorityResolverV2,
    raw_references: dict[str, int],
) -> tuple[_DurableValidationEvidenceV2, ...]:
    reviewed: list[_DurableValidationEvidenceV2] = []
    expected_keys = {
        "schema_version",
        "record_type",
        "issuance_content_digest",
        "validation_record",
        "execution_records",
        "raw_execution_digests",
        "active_profile_digests",
        "active_approval_digests",
        "result_sources",
        "semantic_result_blob_digests",
        "artifact",
        "artifact_envelope_blob_digest",
        "artifact_payload_blob_digest",
        "logical_scope",
        "policy",
        "registry",
        "entry",
        "workflow_spec",
        "command_specs",
        "capability",
    }
    for path in reader.archive.manifest.validation_record_paths:
        value = reader.record(path, "validation")
        if set(value) != expected_keys or (
            value["schema_version"] != SCHEMA_VERSION
            or value["record_type"] != EXECUTION_EVIDENCE_VALIDATION_RECORD_V2
        ):
            raise VerificationExecutionArchiveV2Error(
                "archived validation record has an inexact schema"
            )
        stored_record = _model(
            ValidationRecord, value["validation_record"], "validation record"
        )
        if path != _record_path("validation", stored_record.digest):
            raise VerificationExecutionArchiveV2Error(
                "validation archive path differs from its record identity"
            )
        stored_receipts = tuple(
            _model(ValidatorExecutionRecordV2, item, "validator execution receipt")
            for item in _exact_array(value["execution_records"], "execution records")
        )
        selected_raws, actives = _raws_and_actives(
            value["raw_execution_digests"],
            raws=raws,
            resolver=resolver,
            label="validation raw executions",
        )
        for raw in selected_raws:
            raw_references[raw.snapshot_digest] += 1
        profile_digests = tuple(
            _digest(item, "validation active profile")
            for item in _exact_array(
                value["active_profile_digests"], "active profile digests"
            )
        )
        approval_digests = tuple(
            _digest(item, "validation active approval")
            for item in _exact_array(
                value["active_approval_digests"], "active approval digests"
            )
        )
        if profile_digests != tuple(item.profile.profile_digest for item in actives):
            raise VerificationExecutionArchiveV2Error(
                "validation active profiles differ from historical authority"
            )
        if approval_digests != tuple(
            item.approval.approval_digest for item in actives
        ):
            raise VerificationExecutionArchiveV2Error(
                "validation approvals differ from historical authority"
            )
        result_sources = tuple(
            _model(VerifierResultSourceV2, item, "validation result source")
            for item in _exact_array(value["result_sources"], "result sources")
        )
        semantic_bytes = tuple(
            reader.blob(item, "validation semantic result")
            for item in _exact_array(
                value["semantic_result_blob_digests"], "semantic result blobs"
            )
        )
        artifact = _model(Artifact, value["artifact"], "validation Artifact")
        logical_scope = _model(ScopeRef, value["logical_scope"], "logical scope")
        policy = _model(AcceptancePolicy, value["policy"], "validation policy")
        registry = _model(ValidatorRegistry, value["registry"], "validator registry")
        stored_entry = _model(ValidatorEntry, value["entry"], "validator entry")
        workflow = _model(
            ValidatorWorkflowSpec, value["workflow_spec"], "validator workflow"
        )
        specs = tuple(
            _model(ValidatorCommandSpec, item, "validator command spec")
            for item in _exact_array(value["command_specs"], "command specs")
        )
        capability = _exact_text(value["capability"], "validation capability")
        artifact_envelope = reader.blob(
            value["artifact_envelope_blob_digest"], "artifact envelope"
        )
        artifact_payload = reader.blob(
            value["artifact_payload_blob_digest"], "artifact payload"
        )
        try:
            derived = _derive_validation_issuance(
                raw_executions=selected_raws,
                active_verifiers=actives,
                result_sources=result_sources,
                artifact=artifact,
                logical_scope=logical_scope,
                policy=policy,
                registry=registry,
                capability=capability,
                workflow_spec=workflow,
                command_specs=specs,
                _archived_review=True,
            )
        except Exception as exc:
            raise VerificationExecutionArchiveV2Error(
                "archived validation failed full semantic re-derivation"
            ) from exc
        (
            derived_record,
            derived_receipts,
            derived_semantic,
            derived_entry,
            derived_workflow,
            derived_specs,
            derived_artifact,
            derived_envelope,
            derived_payload,
        ) = derived
        if (
            stored_record != derived_record
            or stored_receipts != derived_receipts
            or semantic_bytes != derived_semantic
            or stored_entry != derived_entry
            or workflow != derived_workflow
            or specs != derived_specs
            or artifact != derived_artifact
            or artifact_envelope != derived_envelope
            or artifact_payload != derived_payload
        ):
            raise VerificationExecutionArchiveV2Error(
                "archived validation differs from its fully re-derived evidence"
            )
        issuance_digest = _archived_validation_issuance_digest(
            validation_record=stored_record,
            execution_records=stored_receipts,
            raw_executions=selected_raws,
            active_verifiers=actives,
            result_sources=result_sources,
            semantic_result_bytes=semantic_bytes,
            artifact=artifact,
            artifact_envelope_bytes=artifact_envelope,
            artifact_payload_bytes=artifact_payload,
            logical_scope=logical_scope,
            policy=policy,
            registry=registry,
            entry=stored_entry,
            workflow_spec=workflow,
            command_specs=specs,
            capability=capability,
        )
        if value["issuance_content_digest"] != issuance_digest:
            raise VerificationExecutionArchiveV2Error(
                "archived validation differs from its live issuance seal"
            )
        durable = _DurableValidationEvidenceV2(
            validation_record=stored_record,
            execution_records=stored_receipts,
            semantic_result_bytes=semantic_bytes,
            artifact=artifact,
            policy=policy,
            registry=registry,
            entry=stored_entry,
            capability=capability,
            content_digest="",
        )
        reviewed.append(replace(durable, content_digest=_validation_durable_digest(durable)))
    return tuple(reviewed)


def _review_audit_records(
    reader: _ArchiveReader,
    *,
    raws: Mapping[str, RawVerifierExecutionV2],
    resolver: VerifierAuthorityResolverV2,
    raw_references: dict[str, int],
) -> tuple[_DurableAuditEvidenceV2, ...]:
    reviewed: list[_DurableAuditEvidenceV2] = []
    expected_keys = {
        "schema_version",
        "record_type",
        "issuance_content_digest",
        "audit_record",
        "execution_record",
        "raw_execution_digest",
        "active_profile_digest",
        "active_approval_digest",
        "result_source",
        "semantic_result_blob_digest",
        "audited_subject",
        "audited_subject_envelope_blob_digest",
        "policy",
        "registry",
        "entry",
        "workflow_spec",
        "command_spec",
        "capability",
    }
    for path in reader.archive.manifest.audit_record_paths:
        value = reader.record(path, "audit")
        if set(value) != expected_keys or (
            value["schema_version"] != SCHEMA_VERSION
            or value["record_type"] != EXECUTION_EVIDENCE_AUDIT_RECORD_V2
        ):
            raise VerificationExecutionArchiveV2Error(
                "archived audit record has an inexact schema"
            )
        stored_record = _model(AuditRecord, value["audit_record"], "audit record")
        if path != _record_path("audit", stored_record.digest):
            raise VerificationExecutionArchiveV2Error(
                "audit archive path differs from its record identity"
            )
        stored_receipt = _model(
            AuditExecutionRecordV2, value["execution_record"], "audit receipt"
        )
        selected_raws, actives = _raws_and_actives(
            [value["raw_execution_digest"]],
            raws=raws,
            resolver=resolver,
            label="audit raw execution",
        )
        raw = selected_raws[0]
        active = actives[0]
        raw_references[raw.snapshot_digest] += 1
        if value["active_profile_digest"] != active.profile.profile_digest:
            raise VerificationExecutionArchiveV2Error(
                "audit profile differs from historical authority"
            )
        if value["active_approval_digest"] != (
            active.approval.approval_digest
        ):
            raise VerificationExecutionArchiveV2Error(
                "audit approval differs from historical authority"
            )
        result_source = _model(
            VerifierResultSourceV2, value["result_source"], "audit result source"
        )
        semantic_bytes = reader.blob(
            value["semantic_result_blob_digest"], "audit semantic result"
        )
        audited_subject = _model(
            DependencyClosure, value["audited_subject"], "audited dependency closure"
        )
        subject_envelope = reader.blob(
            value["audited_subject_envelope_blob_digest"], "audit subject envelope"
        )
        policy = _model(AcceptancePolicy, value["policy"], "audit policy")
        registry = _model(ValidatorRegistry, value["registry"], "audit registry")
        stored_entry = _model(ValidatorEntry, value["entry"], "auditor entry")
        workflow = _model(
            ValidatorWorkflowSpec, value["workflow_spec"], "auditor workflow"
        )
        spec = _model(
            ValidatorCommandSpec, value["command_spec"], "auditor command spec"
        )
        capability = _exact_text(value["capability"], "audit capability")
        try:
            derived = _derive_audit_issuance(
                raw_execution=raw,
                active_verifier=active,
                result_source=result_source,
                audited_subject=audited_subject,
                policy=policy,
                registry=registry,
                capability=capability,
                workflow_spec=workflow,
                command_spec=spec,
                _archived_review=True,
            )
        except Exception as exc:
            raise VerificationExecutionArchiveV2Error(
                "archived audit failed full semantic re-derivation"
            ) from exc
        (
            derived_record,
            derived_receipt,
            derived_semantic,
            derived_entry,
            derived_workflow,
            derived_spec,
            derived_subject,
            derived_subject_envelope,
        ) = derived
        if (
            stored_record != derived_record
            or stored_receipt != derived_receipt
            or semantic_bytes != derived_semantic
            or stored_entry != derived_entry
            or workflow != derived_workflow
            or spec != derived_spec
            or audited_subject != derived_subject
            or subject_envelope != derived_subject_envelope
        ):
            raise VerificationExecutionArchiveV2Error(
                "archived audit differs from its fully re-derived evidence"
            )
        issuance_digest = _archived_audit_issuance_digest(
            audit_record=stored_record,
            execution_record=stored_receipt,
            raw_execution=raw,
            active_verifier=active,
            result_source=result_source,
            semantic_result_bytes=semantic_bytes,
            audited_subject=audited_subject,
            audited_subject_envelope_bytes=subject_envelope,
            policy=policy,
            registry=registry,
            entry=stored_entry,
            workflow_spec=workflow,
            command_spec=spec,
            capability=capability,
        )
        if value["issuance_content_digest"] != issuance_digest:
            raise VerificationExecutionArchiveV2Error(
                "archived audit differs from its live issuance seal"
            )
        durable = _DurableAuditEvidenceV2(
            audit_record=stored_record,
            execution_record=stored_receipt,
            semantic_result_bytes=semantic_bytes,
            audited_subject=audited_subject,
            policy=policy,
            registry=registry,
            entry=stored_entry,
            capability=capability,
            content_digest="",
        )
        reviewed.append(replace(durable, content_digest=_audit_durable_digest(durable)))
    return tuple(reviewed)


def _review_reproduction_records(
    reader: _ArchiveReader,
    *,
    raws: Mapping[str, RawVerifierExecutionV2],
    resolver: VerifierAuthorityResolverV2,
    raw_references: dict[str, int],
) -> tuple[_DurableReproductionEvidenceV4, ...]:
    reviewed: list[_DurableReproductionEvidenceV4] = []
    expected_keys = {
        "schema_version",
        "record_type",
        "reproduction_record",
        "execution_record",
        "raw_execution_digest",
        "active_profile_digest",
        "active_approval_digest",
        "bundle_blob_digest",
        "command",
        "route_subject",
        "policy",
        "registry",
        "entry",
        "request_blob_digest",
        "result_blob_digest",
        "semantic_stdout_blob_digest",
        "semantic_stderr_blob_digest",
        "environment_blob_digest",
        "log_blob_digest",
        "output_manifest_blob_digest",
        "output_items",
    }
    for path in reader.archive.manifest.reproduction_record_paths:
        value = reader.record(path, "reproduction")
        if set(value) != expected_keys or (
            value["schema_version"] != SCHEMA_VERSION
            or value["record_type"] != EXECUTION_EVIDENCE_REPRODUCTION_RECORD_V4
        ):
            raise VerificationExecutionArchiveV2Error(
                "archived reproduction record has an inexact schema"
            )
        stored_record = _model(
            ReproductionRecord, value["reproduction_record"], "reproduction record"
        )
        if path != _record_path("reproduction", stored_record.digest):
            raise VerificationExecutionArchiveV2Error(
                "reproduction archive path differs from its record identity"
            )
        stored_receipt = _model(
            ReproductionExecutionRecordV4,
            value["execution_record"],
            "reproduction execution receipt",
        )
        selected_raws, actives = _raws_and_actives(
            [value["raw_execution_digest"]],
            raws=raws,
            resolver=resolver,
            label="reproduction raw execution",
        )
        raw = selected_raws[0]
        active = actives[0]
        raw_references[raw.snapshot_digest] += 1
        if value["active_profile_digest"] != active.profile.profile_digest:
            raise VerificationExecutionArchiveV2Error(
                "reproduction profile differs from historical authority"
            )
        if value["active_approval_digest"] != (
            active.approval.approval_digest
        ):
            raise VerificationExecutionArchiveV2Error(
                "reproduction approval differs from historical authority"
            )
        bundle_bytes = reader.blob(value["bundle_blob_digest"], "reproduction bundle")
        try:
            bundle = verify_bundle(bundle_bytes)
        except Exception as exc:
            raise VerificationExecutionArchiveV2Error(
                "archived reproduction bundle is invalid"
            ) from exc
        command = _model(BundleCommandV2, value["command"], "reproduction command")
        route = _model(
            ClosureRouteSubject, value["route_subject"], "reproduction route subject"
        )
        policy = _model(AcceptancePolicy, value["policy"], "reproduction policy")
        registry = _model(ValidatorRegistry, value["registry"], "reproduction registry")
        entry = _model(ReproducerEntry, value["entry"], "reproducer entry")
        retained = {
            "request": reader.blob(value["request_blob_digest"], "reproduction request"),
            "result": reader.blob(value["result_blob_digest"], "reproduction result"),
            "semantic_stdout": reader.blob(
                value["semantic_stdout_blob_digest"], "reproduction semantic stdout"
            ),
            "semantic_stderr": reader.blob(
                value["semantic_stderr_blob_digest"], "reproduction semantic stderr"
            ),
            "environment": reader.blob(
                value["environment_blob_digest"], "reproduction environment"
            ),
            "log": reader.blob(value["log_blob_digest"], "reproduction log"),
            "output_manifest": reader.blob(
                value["output_manifest_blob_digest"], "reproduction output manifest"
            ),
        }
        output_items: list[tuple[str, bytes]] = []
        for item in _exact_array(value["output_items"], "reproduction outputs"):
            if type(item) is not dict or set(item) != {
                "role",
                "payload_blob_digest",
            }:
                raise VerificationExecutionArchiveV2Error(
                    "reproduction output has an inexact schema"
                )
            output_items.append(
                (
                    _exact_text(item["role"], "reproduction output role"),
                    reader.blob(
                        item["payload_blob_digest"], "reproduction output payload"
                    ),
                )
            )
        try:
            context = _require_reproduction_context(
                bundle=bundle,
                command=command,
                route_subject=route,
                problem_manifest_digest=route.problem_manifest_digest,
                policy=policy,
                registry=registry,
                entry=entry,
            )
            derived = _derive_reproduction(
                active_verifier=active,
                raw_execution=raw,
                context=context,
                _archived_review=True,
            )
        except Exception as exc:
            raise VerificationExecutionArchiveV2Error(
                "archived reproduction failed full semantic re-derivation"
            ) from exc
        if (
            stored_record != derived.reproduction_record
            or stored_receipt != derived.execution_record
            or retained["request"] != derived.request_bytes
            or retained["result"] != derived.result_bytes
            or retained["semantic_stdout"] != derived.semantic_stdout
            or retained["semantic_stderr"] != derived.semantic_stderr
            or tuple(output_items) != derived.output_items
            or retained["environment"] != derived.environment_bytes
            or retained["log"] != derived.log_bytes
            or retained["output_manifest"] != derived.output_manifest_bytes
        ):
            raise VerificationExecutionArchiveV2Error(
                "archived reproduction differs from its fully re-derived evidence"
            )
        durable = _DurableReproductionEvidenceV4(
            reproduction_record=stored_record,
            execution_record=stored_receipt,
            bundle=bundle,
            command=command,
            route_subject=route,
            policy=policy,
            registry=registry,
            entry=entry,
            content_digest="",
        )
        reviewed.append(
            replace(durable, content_digest=_reproduction_durable_digest(durable))
        )
    return tuple(reviewed)


_DURABLE_SNAPSHOT_TOKEN = object()


@dataclass(frozen=True, slots=True)
class _DurableSnapshotSeal:
    reference: weakref.ReferenceType[Any]
    kind: str
    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    mapping_identity: int
    keys: tuple[str, ...]
    entry_identities: tuple[int, ...]
    content_digests: tuple[str, ...]


_DURABLE_SNAPSHOT_LOCK = threading.Lock()
_DURABLE_SNAPSHOTS: dict[int, _DurableSnapshotSeal] = {}


def _register_durable_snapshot(snapshot: Any, kind: str, mapping: Mapping[str, Any]) -> Any:
    identity = id(snapshot)

    def discard(reference: weakref.ReferenceType[Any]) -> None:
        with _DURABLE_SNAPSHOT_LOCK:
            current = _DURABLE_SNAPSHOTS.get(identity)
            if current is not None and current.reference is reference:
                del _DURABLE_SNAPSHOTS[identity]

    reference = weakref.ref(snapshot, discard)
    keys = tuple(mapping)
    seal = _DurableSnapshotSeal(
        reference=reference,
        kind=kind,
        archive_digest=snapshot.archive_digest,
        manifest_digest=snapshot.manifest_digest,
        reviewer_implementation_digest=snapshot.reviewer_implementation_digest,
        mapping_identity=id(mapping),
        keys=keys,
        entry_identities=tuple(id(mapping[key]) for key in keys),
        content_digests=tuple(mapping[key].content_digest for key in keys),
    )
    with _DURABLE_SNAPSHOT_LOCK:
        existing = _DURABLE_SNAPSHOTS.get(identity)
        if existing is not None and existing.reference() is not None:
            raise VerificationExecutionArchiveV2Error(
                "durable snapshot identity collision"
            )
        _DURABLE_SNAPSHOTS[identity] = seal
    return snapshot


def _require_durable_snapshot(
    value: object,
    expected: type[Any],
    kind: str,
    mapping: Mapping[str, Any],
) -> Any:
    if type(value) is not expected:
        raise VerificationExecutionArchiveV2Error(
            f"durable {kind} requires its exact reviewed snapshot generation"
        )
    with _DURABLE_SNAPSHOT_LOCK:
        seal = _DURABLE_SNAPSHOTS.get(id(value))
    if seal is None or seal.reference() is not value or seal.kind != kind:
        raise VerificationExecutionArchiveV2Error(
            f"durable {kind} snapshot was not issued by the journal reviewer"
        )
    keys = tuple(mapping)
    if (
        seal.archive_digest != value.archive_digest
        or seal.manifest_digest != value.manifest_digest
        or seal.reviewer_implementation_digest
        != value.reviewer_implementation_digest
        or id(mapping) != seal.mapping_identity
        or keys != seal.keys
        or tuple(id(mapping[key]) for key in keys) != seal.entry_identities
        or tuple(mapping[key].content_digest for key in keys) != seal.content_digests
    ):
        raise VerificationExecutionArchiveV2Error(
            f"durable {kind} snapshot was mutated"
        )
    for entry in mapping.values():
        if kind == "validation":
            expected_digest = _validation_durable_digest(entry)
        elif kind == "audit":
            expected_digest = _audit_durable_digest(entry)
        else:
            expected_digest = _reproduction_durable_digest(entry)
        if entry.content_digest != expected_digest:
            raise VerificationExecutionArchiveV2Error(
                f"durable {kind} snapshot content was mutated"
            )
    return value


def _digest_tuple(value: object, label: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise VerificationExecutionArchiveV2Error(f"{label} must be an exact tuple")
    return tuple(_digest(item, label) for item in value)


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class DurableValidationExecutionSnapshotV2:
    """Journal-reviewed validation resolver that can be reopened after restart."""

    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    _entries: Mapping[str, _DurableValidationEvidenceV2]

    def __init__(
        self,
        *,
        _factory_token: object,
        archive_digest: str,
        manifest_digest: str,
        reviewer_implementation_digest: str,
        entries: Mapping[str, _DurableValidationEvidenceV2],
    ) -> None:
        if _factory_token is not _DURABLE_SNAPSHOT_TOKEN:
            raise TypeError(
                "DurableValidationExecutionSnapshotV2 requires journal review"
            )
        object.__setattr__(self, "archive_digest", archive_digest)
        object.__setattr__(self, "manifest_digest", manifest_digest)
        object.__setattr__(
            self, "reviewer_implementation_digest", reviewer_implementation_digest
        )
        object.__setattr__(self, "_entries", MappingProxyType(dict(entries)))

    def _require(self) -> "DurableValidationExecutionSnapshotV2":
        return _require_durable_snapshot(
            self, type(self), "validation", self._entries
        )

    def executions_for(
        self, validation_record_digest: str
    ) -> tuple[ValidatorExecutionRecordV2, ...]:
        self._require()
        digest = _digest(validation_record_digest, "validation_record_digest")
        entry = self._entries.get(digest)
        return () if entry is None else entry.execution_records

    def result_bytes(self, execution: ValidatorExecutionRecordV2) -> bytes:
        self._require()
        if type(execution) is not ValidatorExecutionRecordV2:
            raise VerificationExecutionArchiveV2Error(
                "durable validation rejects a wrong-generation receipt"
            )
        execution.require_valid_digest()
        for entry in self._entries.values():
            for receipt, payload in zip(
                entry.execution_records, entry.semantic_result_bytes, strict=True
            ):
                if receipt.execution_digest == execution.execution_digest:
                    if receipt != execution:
                        raise VerificationExecutionArchiveV2Error(
                            "durable validation receipt has conflicting content"
                        )
                    if (
                        sha256_digest(payload) != receipt.semantic_result_digest
                        or len(payload) != receipt.semantic_result_size_bytes
                    ):
                        raise VerificationExecutionArchiveV2Error(
                            "durable validation result bytes differ from receipt"
                        )
                    return payload
        raise VerificationExecutionArchiveV2Error(
            "durable validation receipt has no retained semantic bytes"
        )

    def require_chain(
        self,
        record: ValidationRecord,
        *,
        artifact: Artifact,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        expected_execution_digests: tuple[str, ...],
        profile_digest: str,
        approval_digests: tuple[str, ...],
        run_configuration_digests: tuple[str, ...],
    ) -> tuple[ValidatorExecutionRecordV2, ...]:
        self._require()
        checked_record = _require_exact_model(record, ValidationRecord, "validation record")
        checked_artifact = _require_exact_model(artifact, Artifact, "artifact")
        expected_profile = _digest(profile_digest, "profile_digest")
        expected_receipts = _digest_tuple(
            expected_execution_digests, "expected_execution_digests"
        )
        expected_approvals = _digest_tuple(approval_digests, "approval_digests")
        expected_configs = _digest_tuple(
            run_configuration_digests, "run_configuration_digests"
        )
        if not expected_receipts:
            raise VerificationExecutionArchiveV2Error(
                "durable validation requires explicit execution digests"
            )
        resolved_entry = _entry_for(
            policy=policy, registry=registry, capability=capability
        )
        entry = self._entries.get(checked_record.digest)
        if entry is None:
            raise VerificationExecutionArchiveV2Error(
                "ValidationRecord has no journal-reviewed execution evidence"
            )
        if (
            entry.validation_record != checked_record
            or entry.artifact != checked_artifact
            or checked_record.artifact_digest != checked_artifact.artifact_digest
            or checked_record.acceptance_policy_digest != policy.digest
            or entry.policy != policy
            or entry.registry != registry
            or entry.entry != resolved_entry
            or entry.capability != capability
            or checked_record.validator_digest != resolved_entry.validator_digest
            or checked_record.toolchain_digest != resolved_entry.toolchain_digest
        ):
            raise VerificationExecutionArchiveV2Error(
                "durable validation differs from its policy, Artifact, or validator"
            )
        final_protocol = entry.execution_records[-1].result_protocol
        if not _is_positive_validation_result(checked_record.result, final_protocol):
            raise VerificationExecutionArchiveV2Error(
                "durable validation semantic result is not affirmative"
            )
        receipts = entry.execution_records
        if tuple(item.execution_digest for item in receipts) != expected_receipts:
            raise VerificationExecutionArchiveV2Error(
                "durable validation execution digests differ from closure binding"
            )
        if any(item.run.profile_digest != expected_profile for item in receipts):
            raise VerificationExecutionArchiveV2Error(
                "durable validation uses another verifier profile"
            )
        if tuple(item.run.approval_digest for item in receipts) != expected_approvals:
            raise VerificationExecutionArchiveV2Error(
                "durable validation uses another approval sequence"
            )
        if tuple(
            item.run.run_configuration_digest for item in receipts
        ) != expected_configs:
            raise VerificationExecutionArchiveV2Error(
                "durable validation uses another run configuration sequence"
            )
        if not len(receipts) == len(expected_approvals) == len(expected_configs):
            raise VerificationExecutionArchiveV2Error(
                "durable validation binding arrays have inconsistent lengths"
            )
        return receipts


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class DurableAuditExecutionSnapshotV2:
    """Journal-reviewed audit resolver that can be reopened after restart."""

    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    _entries: Mapping[str, _DurableAuditEvidenceV2]

    def __init__(
        self,
        *,
        _factory_token: object,
        archive_digest: str,
        manifest_digest: str,
        reviewer_implementation_digest: str,
        entries: Mapping[str, _DurableAuditEvidenceV2],
    ) -> None:
        if _factory_token is not _DURABLE_SNAPSHOT_TOKEN:
            raise TypeError("DurableAuditExecutionSnapshotV2 requires journal review")
        object.__setattr__(self, "archive_digest", archive_digest)
        object.__setattr__(self, "manifest_digest", manifest_digest)
        object.__setattr__(
            self, "reviewer_implementation_digest", reviewer_implementation_digest
        )
        object.__setattr__(self, "_entries", MappingProxyType(dict(entries)))

    def _require(self) -> "DurableAuditExecutionSnapshotV2":
        return _require_durable_snapshot(self, type(self), "audit", self._entries)

    def execution_for(self, audit_record_digest: str) -> AuditExecutionRecordV2 | None:
        self._require()
        digest = _digest(audit_record_digest, "audit_record_digest")
        entry = self._entries.get(digest)
        return None if entry is None else entry.execution_record

    def result_bytes(self, execution: AuditExecutionRecordV2) -> bytes:
        self._require()
        if type(execution) is not AuditExecutionRecordV2:
            raise VerificationExecutionArchiveV2Error(
                "durable audit rejects a wrong-generation receipt"
            )
        execution.require_valid_digest()
        for entry in self._entries.values():
            if entry.execution_record.execution_digest == execution.execution_digest:
                if entry.execution_record != execution:
                    raise VerificationExecutionArchiveV2Error(
                        "durable audit receipt has conflicting content"
                    )
                payload = entry.semantic_result_bytes
                if (
                    sha256_digest(payload) != execution.semantic_result_digest
                    or len(payload) != execution.semantic_result_size_bytes
                ):
                    raise VerificationExecutionArchiveV2Error(
                        "durable audit result bytes differ from receipt"
                    )
                return payload
        raise VerificationExecutionArchiveV2Error(
            "durable audit receipt has no retained semantic bytes"
        )

    def require_execution(
        self,
        record: AuditRecord,
        *,
        audited_subject: DependencyClosure,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        expected_execution_digest: str,
        profile_digest: str,
        approval_digest: str,
        run_configuration_digest: str,
    ) -> AuditExecutionRecordV2:
        self._require()
        checked_record = _require_exact_model(record, AuditRecord, "audit record")
        checked_subject = _require_exact_model(
            audited_subject, DependencyClosure, "audited subject"
        )
        expected = (
            _digest(expected_execution_digest, "expected_execution_digest"),
            _digest(profile_digest, "profile_digest"),
            _digest(approval_digest, "approval_digest"),
            _digest(run_configuration_digest, "run_configuration_digest"),
        )
        resolved_entry = _entry_for(
            policy=policy, registry=registry, capability=capability
        )
        entry = self._entries.get(checked_record.digest)
        if entry is None:
            raise VerificationExecutionArchiveV2Error(
                "AuditRecord has no journal-reviewed execution evidence"
            )
        if (
            entry.audit_record != checked_record
            or entry.audited_subject != checked_subject
            or checked_record.subject_digest != checked_subject.digest
            or checked_record.acceptance_policy_digest != policy.digest
            or entry.policy != policy
            or entry.registry != registry
            or entry.entry != resolved_entry
            or entry.capability != capability
            or checked_record.auditor_digest != resolved_entry.validator_digest
            or checked_record.toolchain_digest != resolved_entry.toolchain_digest
        ):
            raise VerificationExecutionArchiveV2Error(
                "durable audit differs from its policy, subject, or auditor"
            )
        _require_audit_semantics(
            checked_record.result,
            checked_record.check_results,
            checked_record.findings,
        )
        if checked_record.result is not AuditStatus.AUDITED:
            raise VerificationExecutionArchiveV2Error(
                "durable audit semantic result did not pass"
            )
        receipt = entry.execution_record
        actual = (
            receipt.execution_digest,
            receipt.run.profile_digest,
            receipt.run.approval_digest,
            receipt.run.run_configuration_digest,
        )
        if actual != expected:
            raise VerificationExecutionArchiveV2Error(
                "durable audit differs from its closure authority binding"
            )
        return receipt


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class DurableReproductionExecutionSnapshotV4:
    """Journal-reviewed reproduction resolver that survives coordinator restart."""

    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    _entries: Mapping[str, _DurableReproductionEvidenceV4]

    def __init__(
        self,
        *,
        _factory_token: object,
        archive_digest: str,
        manifest_digest: str,
        reviewer_implementation_digest: str,
        entries: Mapping[str, _DurableReproductionEvidenceV4],
    ) -> None:
        if _factory_token is not _DURABLE_SNAPSHOT_TOKEN:
            raise TypeError(
                "DurableReproductionExecutionSnapshotV4 requires journal review"
            )
        object.__setattr__(self, "archive_digest", archive_digest)
        object.__setattr__(self, "manifest_digest", manifest_digest)
        object.__setattr__(
            self, "reviewer_implementation_digest", reviewer_implementation_digest
        )
        object.__setattr__(self, "_entries", MappingProxyType(dict(entries)))

    def _require(self) -> "DurableReproductionExecutionSnapshotV4":
        return _require_durable_snapshot(
            self, type(self), "reproduction", self._entries
        )

    def receipts_for(
        self, reproduction_record_digest: str
    ) -> tuple[ReproductionExecutionRecordV4, ...]:
        self._require()
        digest = _digest(reproduction_record_digest, "reproduction_record_digest")
        entry = self._entries.get(digest)
        return () if entry is None else (entry.execution_record,)

    def lookup(self, reproduction_record_digest: str) -> ReproductionExecutionRecordV4:
        receipts = self.receipts_for(reproduction_record_digest)
        if len(receipts) != 1:
            raise VerificationExecutionArchiveV2Error(
                "reproduction record does not resolve to one durable receipt"
            )
        return receipts[0]

    def require_execution(
        self,
        record: ReproductionRecord,
        *,
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        bundle: VerifiedReproductionBundle,
        command: BundleCommandV2,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
    ) -> ReproductionExecutionRecordV4:
        self._require()
        checked_record = _require_exact_model(
            record, ReproductionRecord, "reproduction record"
        )
        durable = self._entries.get(checked_record.digest)
        if durable is None:
            raise VerificationExecutionArchiveV2Error(
                "reproduction record has no journal-reviewed execution evidence"
            )
        expected = _require_reproduction_context(
            bundle=bundle,
            command=command,
            route_subject=route_subject,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=entry,
        )
        if (
            durable.reproduction_record != checked_record
            or durable.bundle != expected.bundle
            or durable.command != expected.command
            or durable.route_subject != expected.route_subject
            or durable.policy != expected.policy
            or durable.registry != expected.registry
            or durable.entry != expected.entry
        ):
            raise VerificationExecutionArchiveV2Error(
                "durable reproduction differs from its exact requested context"
            )
        durable.execution_record.require_valid_digest()
        return durable.execution_record


@dataclass(frozen=True, slots=True)
class DurableExecutionEvidenceV2:
    """Three durable resolvers rooted in one trusted journal commitment."""

    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    validation_snapshot: DurableValidationExecutionSnapshotV2
    audit_snapshot: DurableAuditExecutionSnapshotV2
    reproduction_snapshot: DurableReproductionExecutionSnapshotV4
    authority_effect: str = "reviewed-execution-resolution-only"

    def __post_init__(self) -> None:
        _digest(self.archive_digest, "durable archive_digest")
        _digest(self.manifest_digest, "durable manifest_digest")
        _digest(
            self.reviewer_implementation_digest,
            "durable reviewer_implementation_digest",
        )
        for value, expected in (
            (self.validation_snapshot, DurableValidationExecutionSnapshotV2),
            (self.audit_snapshot, DurableAuditExecutionSnapshotV2),
            (self.reproduction_snapshot, DurableReproductionExecutionSnapshotV4),
        ):
            if type(value) is not expected:
                raise VerificationExecutionArchiveV2Error(
                    "durable resolver set has the wrong snapshot generation"
                )
            if (
                value.archive_digest != self.archive_digest
                or value.manifest_digest != self.manifest_digest
                or value.reviewer_implementation_digest
                != self.reviewer_implementation_digest
            ):
                raise VerificationExecutionArchiveV2Error(
                    "durable resolver set is not rooted in one exact archive"
                )
            value._require()
        if self.authority_effect != "reviewed-execution-resolution-only":
            raise VerificationExecutionArchiveV2Error(
                "durable evidence cannot create approval, authority state, or closure"
            )


def reopen_execution_evidence_archive_v2(
    archive_bytes: bytes,
    *,
    trusted_journal_state: TrustedExecutionEvidenceJournalStateV2,
    authority_resolver: VerifierAuthorityResolverV2,
) -> DurableExecutionEvidenceV2:
    """Reopen exact evidence under authenticated, process-sealed journal state.

    Merely parsing the archive or supplying its digest is insufficient.  The
    journal state must have been issued by complete HMAC-chain verification
    against an independently retained latest checkpoint.  The authority
    resolver must likewise carry the externally trusted enabled-approval and
    revocation state applicable to historical evidence.
    """

    if type(archive_bytes) is not bytes:
        raise VerificationExecutionArchiveV2Error("archive must be exact bytes")
    if len(archive_bytes) > _MAX_ARCHIVE_BYTES:
        raise VerificationExecutionArchiveV2Error("archive exceeds its hard boundary")
    candidate_archive_digest = sha256_digest(archive_bytes)
    try:
        trusted = require_trusted_execution_evidence_journal_state_v2(
            trusted_journal_state
        )
        binding = trusted.binding_for_archive_digest(candidate_archive_digest)
    except VerificationExecutionJournalV2Error as exc:
        raise VerificationExecutionArchiveV2Error(
            "durable review requires exact authenticated journal state"
        ) from exc
    if binding is None:
        raise VerificationExecutionArchiveV2Error(
            "archive digest is absent from the authenticated execution-evidence journal"
        )
    if type(authority_resolver) is not VerifierAuthorityResolverV2:
        raise VerificationExecutionArchiveV2Error(
            "durable review requires an exact VerifierAuthorityResolverV2"
        )
    archive = _parse_execution_evidence_archive_v2(
        archive_bytes,
        precomputed_archive_digest=candidate_archive_digest,
    )
    if archive.archive_digest != candidate_archive_digest:
        raise VerificationExecutionArchiveV2Error(
            "parsed archive identity differs from its trusted journal identity"
        )
    try:
        trusted.require_archive_binding(
            archive_digest=archive.archive_digest,
            manifest_digest=archive.manifest.manifest_digest,
            reviewer_implementation_digest=(
                archive.manifest.reviewer_implementation_digest
            ),
        )
    except VerificationExecutionJournalV2Error as exc:
        raise VerificationExecutionArchiveV2Error(
            "archive manifest or reviewer differs from its authenticated journal binding"
        ) from exc
    reader = _ArchiveReader(archive)
    raws = _review_raw_records(reader)
    raw_references = {digest: 0 for digest in raws}
    validations = _review_validation_records(
        reader,
        raws=raws,
        resolver=authority_resolver,
        raw_references=raw_references,
    )
    audits = _review_audit_records(
        reader,
        raws=raws,
        resolver=authority_resolver,
        raw_references=raw_references,
    )
    reproductions = _review_reproduction_records(
        reader,
        raws=raws,
        resolver=authority_resolver,
        raw_references=raw_references,
    )
    if any(count != 1 for count in raw_references.values()):
        raise VerificationExecutionArchiveV2Error(
            "every archived raw execution must support exactly one retained issuance"
        )
    reader.require_no_unreferenced_entries()

    validation_index = {item.validation_record.digest: item for item in validations}
    audit_index = {item.audit_record.digest: item for item in audits}
    reproduction_index = {
        item.reproduction_record.digest: item for item in reproductions
    }
    if (
        len(validation_index) != len(validations)
        or len(audit_index) != len(audits)
        or len(reproduction_index) != len(reproductions)
    ):
        raise VerificationExecutionArchiveV2Error(
            "durable evidence contains duplicate semantic record identities"
        )
    reviewer_digest = archive.manifest.reviewer_implementation_digest
    manifest_digest = archive.manifest.manifest_digest
    validation_snapshot = DurableValidationExecutionSnapshotV2(
        _factory_token=_DURABLE_SNAPSHOT_TOKEN,
        archive_digest=archive.archive_digest,
        manifest_digest=manifest_digest,
        reviewer_implementation_digest=reviewer_digest,
        entries=validation_index,
    )
    audit_snapshot = DurableAuditExecutionSnapshotV2(
        _factory_token=_DURABLE_SNAPSHOT_TOKEN,
        archive_digest=archive.archive_digest,
        manifest_digest=manifest_digest,
        reviewer_implementation_digest=reviewer_digest,
        entries=audit_index,
    )
    reproduction_snapshot = DurableReproductionExecutionSnapshotV4(
        _factory_token=_DURABLE_SNAPSHOT_TOKEN,
        archive_digest=archive.archive_digest,
        manifest_digest=manifest_digest,
        reviewer_implementation_digest=reviewer_digest,
        entries=reproduction_index,
    )
    _register_durable_snapshot(
        validation_snapshot, "validation", validation_snapshot._entries
    )
    _register_durable_snapshot(audit_snapshot, "audit", audit_snapshot._entries)
    _register_durable_snapshot(
        reproduction_snapshot, "reproduction", reproduction_snapshot._entries
    )
    return DurableExecutionEvidenceV2(
        archive_digest=archive.archive_digest,
        manifest_digest=archive.manifest.manifest_digest,
        reviewer_implementation_digest=reviewer_digest,
        validation_snapshot=validation_snapshot,
        audit_snapshot=audit_snapshot,
        reproduction_snapshot=reproduction_snapshot,
    )


def require_durable_reproduction_v3_eligible(
    record: ReproductionRecord,
    *,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    bundle: VerifiedReproductionBundle,
    command: BundleCommandV2,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    execution_resolver: DurableReproductionExecutionSnapshotV4,
) -> ReproducerEntry:
    """Adapt a journaled V4 execution snapshot to reproduction/3 eligibility."""

    if type(execution_resolver) is not DurableReproductionExecutionSnapshotV4:
        raise VerificationExecutionArchiveV2Error(
            "durable reproduction requires its exact reviewed snapshot"
        )
    selected_record = _require_exact_model(
        record, ReproductionRecord, "reproduction record"
    )
    selected_registry = _require_exact_model(registry, ValidatorRegistry, "registry")
    matches = tuple(
        entry
        for entry in selected_registry.reproducer_entries
        if entry.level is selected_record.level
        and entry.runner_digest == selected_record.runner_digest
        and entry.toolchain_digest == selected_record.toolchain_digest
        and entry.allowed_command_digests.count(selected_record.command_digest) == 1
    )
    if len(matches) != 1:
        raise VerificationExecutionArchiveV2Error(
            "reproduction record does not resolve to one frozen reproducer"
        )
    selected_entry = matches[0]
    execution_resolver.require_execution(
        selected_record,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        bundle=bundle,
        command=command,
        policy=policy,
        registry=selected_registry,
        entry=selected_entry,
    )
    return selected_entry


__all__ = [
    "EXECUTION_EVIDENCE_ARCHIVE_V2_PROFILE",
    "EXECUTION_EVIDENCE_ARCHIVE_V2_RECORD_TYPE",
    "DurableAuditExecutionSnapshotV2",
    "DurableExecutionEvidenceV2",
    "DurableReproductionExecutionSnapshotV4",
    "DurableValidationExecutionSnapshotV2",
    "ExecutionEvidenceArchiveEntryV2",
    "ExecutionEvidenceArchiveManifestV2",
    "ExecutionEvidenceArchiveV2",
    "VerificationExecutionArchiveV2Error",
    "build_execution_evidence_archive_v2",
    "parse_execution_evidence_archive_v2",
    "reopen_execution_evidence_archive_v2",
    "require_durable_reproduction_v3_eligible",
    "require_live_exported_execution_evidence_archive_v2",
    "verification_execution_archive_v2_implementation_digest",
]
