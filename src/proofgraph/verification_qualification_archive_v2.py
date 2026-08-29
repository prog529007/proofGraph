"""Deterministic, authority-inert archives for verifier qualification evidence.

Qualification harnesses deliberately return exact in-memory bundle types.  This
module supplies the separate persistence boundary: a normalized, uncompressed
USTAR inventory whose JSON records and arbitrary evidence blobs remain distinct
files.  Import re-runs the applicable qualification reviewer, but never enters
the imported object in either harness's same-process issuance registry.

The format is intentionally narrow.  It accepts only the byte representation
emitted here: regular files, fixed metadata, canonical ordering, one canonical
manifest, canonical JSON records, and an exact content-addressed blob set.  It
does not extract paths or create a deployment review, approval, authority-state
transition, or claim authority.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import stat
from typing import ClassVar, Final

from ._verification_filesystem_safety_v2 import (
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
from .verification_qualification_v2 import (
    QualificationEvidenceBlobV2,
    QualificationProbeEvidenceV2,
    QualificationStructuralEvidenceV2,
    VerificationQualificationBundleV2,
    VerificationQualificationReportV2,
    review_qualification_bundle_v2,
)
from .verification_vm_qualification_v2 import (
    MacHostedLinuxVMQualificationBundleV2,
    MacHostedLinuxVMQualificationProbeEvidenceV2,
    MacHostedLinuxVMQualificationReportV2,
    MacHostedLinuxVMQualificationStructuralEvidenceV2,
    review_mac_hosted_linux_vm_qualification_bundle_v2,
)
from .verification_native_darwin_qualification_v2 import (
    NativeDarwinQualificationBundleV2,
    NativeDarwinQualificationProbeEvidenceV2,
    NativeDarwinQualificationReportV2,
    NativeDarwinQualificationStructuralEvidenceV2,
    review_native_darwin_qualification_bundle_v2,
)


QUALIFICATION_BUNDLE_ARCHIVE_V2_RECORD_TYPE: Final = (
    "proofgraph.verifier-qualification-bundle-archive/2"
)
LINUX_QUALIFICATION_BUNDLE_KIND_V2: Final = "linux-native-v2"
MAC_VM_QUALIFICATION_BUNDLE_KIND_V2: Final = "darwin-hosted-linux-vm-v2"
NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2: Final = "darwin-native-v2"

_MANIFEST_PATH: Final = "manifest.json"
_REPORT_PATH: Final = "records/report.json"
_USTAR_BLOCK_SIZE: Final = 512
_USTAR_END_SIZE: Final = 2 * _USTAR_BLOCK_SIZE
_MAX_ARCHIVE_ENTRIES: Final = 2048
_MAX_JSON_RECORD_BYTES: Final = 8 * 1024 * 1024
_MAX_MEMBER_BYTES: Final = 1024 * 1024 * 1024
_MAX_RETAINED_PAYLOAD_BYTES: Final = 1024 * 1024 * 1024

# The qualification reviewers cap retained blobs at 1 GiB.  This additional
# allowance covers canonical records, USTAR headers, padding, and the manifest.
MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES: Final = (
    _MAX_RETAINED_PAYLOAD_BYTES + 64 * 1024 * 1024
)

_ENTRY_ROLES: Final = frozenset({"blob", "probe", "report", "structural"})
_BUNDLE_KINDS: Final = frozenset(
    {
        LINUX_QUALIFICATION_BUNDLE_KIND_V2,
        MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
        NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
    }
)


class VerificationQualificationArchiveV2Error(IntegrityError):
    """A qualification archive is malformed, excessive, or misbound."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_archive_path(value: object, *, field: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise _schema_error(field, "must be a nonempty canonical POSIX path")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must contain ASCII bytes only") from exc
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or value != path.as_posix()
        or any(part in {"", ".", ".."} for part in value.split("/"))
        or len(encoded) > 99
    ):
        raise _schema_error(field, "must be a normalized safe relative path")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class QualificationArchiveEntryV2(StrictModel):
    """One exact non-manifest member in a qualification archive."""

    path: str
    role: str
    payload_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_archive_path(self.path, field=f"{name}.path")
        if self.role not in _ENTRY_ROLES:
            raise _schema_error(f"{name}.role", "is not a closed archive role")
        try:
            validate_digest(self.payload_digest)
        except (TypeError, ValueError) as exc:
            raise _schema_error(
                f"{name}.payload_digest", "must be a canonical SHA-256 digest"
            ) from exc
        if (
            type(self.size_bytes) is not int
            or self.size_bytes < 0
            or self.size_bytes > _MAX_MEMBER_BYTES
        ):
            raise _schema_error(f"{name}.size_bytes", "exceeds its hard boundary")


@dataclass(frozen=True, slots=True, kw_only=True)
class QualificationBundleArchiveManifestV2(StrictModel):
    """Canonical root inventory for one authority-inert qualification bundle."""

    IDENTITY_FIELD: ClassVar[str] = "manifest_digest"

    schema_version: int = SCHEMA_VERSION
    manifest_digest: str = ""
    record_type: str = QUALIFICATION_BUNDLE_ARCHIVE_V2_RECORD_TYPE
    bundle_kind: str
    report_path: str
    probe_paths: tuple[str, ...]
    structural_paths: tuple[str, ...]
    entries: tuple[QualificationArchiveEntryV2, ...]
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != QUALIFICATION_BUNDLE_ARCHIVE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        if self.bundle_kind not in _BUNDLE_KINDS:
            raise _schema_error(f"{name}.bundle_kind", "is not a closed bundle kind")
        if self.manifest_digest != "":
            try:
                validate_digest(self.manifest_digest)
            except (TypeError, ValueError) as exc:
                raise _schema_error(
                    f"{name}.manifest_digest",
                    "must be a canonical SHA-256 digest",
                ) from exc
        if self.report_path != _REPORT_PATH:
            raise _schema_error(f"{name}.report_path", "is not the fixed report path")
        if type(self.probe_paths) is not tuple or not self.probe_paths:
            raise _schema_error(f"{name}.probe_paths", "must be a nonempty exact array")
        if type(self.structural_paths) is not tuple or not self.structural_paths:
            raise _schema_error(
                f"{name}.structural_paths", "must be a nonempty exact array"
            )
        if len(self.probe_paths) + len(self.structural_paths) > _MAX_ARCHIVE_ENTRIES:
            raise _schema_error(f"{name}", "contains too many evidence records")
        expected_probe_paths = tuple(
            f"records/probe/{index:04d}.json"
            for index in range(len(self.probe_paths))
        )
        expected_structural_paths = tuple(
            f"records/structural/{index:04d}.json"
            for index in range(len(self.structural_paths))
        )
        if self.probe_paths != expected_probe_paths:
            raise _schema_error(f"{name}.probe_paths", "is not canonically indexed")
        if self.structural_paths != expected_structural_paths:
            raise _schema_error(
                f"{name}.structural_paths", "is not canonically indexed"
            )
        if type(self.entries) is not tuple or not self.entries:
            raise _schema_error(f"{name}.entries", "must be a nonempty exact inventory")
        if len(self.entries) > _MAX_ARCHIVE_ENTRIES:
            raise _schema_error(f"{name}.entries", "exceeds its hard count boundary")
        if any(type(item) is not QualificationArchiveEntryV2 for item in self.entries):
            raise _schema_error(f"{name}.entries", "contains an inexact entry type")
        entry_paths = tuple(item.path for item in self.entries)
        if entry_paths != tuple(sorted(set(entry_paths))):
            raise _schema_error(
                f"{name}.entries", "must be path-sorted without duplicates"
            )
        referenced_record_paths = {
            self.report_path,
            *self.probe_paths,
            *self.structural_paths,
        }
        by_path = {item.path: item for item in self.entries}
        if not referenced_record_paths.issubset(by_path):
            raise _schema_error(f"{name}.entries", "omits a referenced record")
        if by_path[self.report_path].role != "report":
            raise _schema_error(f"{name}.entries", "mislabels the report")
        if any(by_path[path].role != "probe" for path in self.probe_paths):
            raise _schema_error(f"{name}.entries", "mislabels probe evidence")
        if any(
            by_path[path].role != "structural" for path in self.structural_paths
        ):
            raise _schema_error(f"{name}.entries", "mislabels structural evidence")
        for entry in self.entries:
            if entry.path in referenced_record_paths:
                if entry.size_bytes > _MAX_JSON_RECORD_BYTES:
                    raise _schema_error(
                        f"{name}.entries", "contains an excessive JSON record"
                    )
                continue
            if entry.role != "blob":
                raise _schema_error(f"{name}.entries", "contains an unreferenced record")
            expected_blob_path = f"blobs/sha256/{entry.payload_digest.removeprefix('sha256:')}"
            if entry.path != expected_blob_path:
                raise _schema_error(
                    f"{name}.entries", "contains a noncanonical blob path"
                )
        if self.authority_effect != "none":
            raise _schema_error(f"{name}.authority_effect", "must remain none")
        if self.qualification_created or self.approval_created or self.activation_created:
            raise _schema_error(f"{name}", "cannot manufacture authority records")


@dataclass(frozen=True, slots=True, eq=False)
class QualificationBundleArchiveV2:
    """Exact archive bytes and their two useful content identities."""

    archive_bytes: bytes
    archive_digest: str
    manifest_digest: str
    bundle_kind: str
    size_bytes: int

    def __post_init__(self) -> None:
        if type(self.archive_bytes) is not bytes:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive payload must be exact bytes"
            )
        try:
            validate_digest(self.archive_digest)
            validate_digest(self.manifest_digest)
        except (TypeError, ValueError) as exc:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive identity is invalid"
            ) from exc
        if self.bundle_kind not in _BUNDLE_KINDS:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive bundle kind is invalid"
            )
        if type(self.size_bytes) is not int or self.size_bytes != len(self.archive_bytes):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive size differs from its exact bytes"
            )
        if self.size_bytes > MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive exceeds its hard byte boundary"
            )
        if sha256_digest(self.archive_bytes) != self.archive_digest:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive digest differs from its exact bytes"
            )


def _octal_field(value: int, width: int) -> bytes:
    if type(value) is not int or value < 0:
        raise VerificationQualificationArchiveV2Error("USTAR numeric value is invalid")
    encoded = f"{value:0{width - 1}o}".encode("ascii")
    if len(encoded) != width - 1:
        raise VerificationQualificationArchiveV2Error(
            "USTAR numeric value exceeds its field"
        )
    return encoded + b"\0"


def _ustar_header(path: str, size: int) -> bytes:
    _require_archive_path(path, field="USTAR member path")
    name = path.encode("ascii")
    header = bytearray(_USTAR_BLOCK_SIZE)
    header[0 : len(name)] = name
    header[100:108] = _octal_field(0o444, 8)
    header[108:116] = _octal_field(0, 8)
    header[116:124] = _octal_field(0, 8)
    header[124:136] = _octal_field(size, 12)
    header[136:148] = _octal_field(0, 12)
    header[148:156] = b"        "
    header[156:157] = b"0"
    header[257:263] = b"ustar\0"
    header[263:265] = b"00"
    checksum = sum(header)
    checksum_field = f"{checksum:06o}".encode("ascii") + b"\0 "
    if len(checksum_field) != 8:
        raise VerificationQualificationArchiveV2Error("USTAR checksum overflow")
    header[148:156] = checksum_field
    return bytes(header)


def _encode_ustar(entries: tuple[tuple[str, bytes], ...]) -> bytes:
    if type(entries) is not tuple or not entries or len(entries) > _MAX_ARCHIVE_ENTRIES + 1:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive entry inventory is invalid"
        )
    paths = tuple(path for path, _payload in entries)
    if paths[0] != _MANIFEST_PATH or paths[1:] != tuple(sorted(set(paths[1:]))):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive entries are not in canonical order"
        )
    if len(set(paths)) != len(paths):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive contains duplicate entries"
        )
    output = bytearray()
    for path, payload in entries:
        _require_archive_path(path, field="USTAR member path")
        if type(payload) is not bytes or len(payload) > _MAX_MEMBER_BYTES:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive member exceeds its byte boundary"
            )
        output.extend(_ustar_header(path, len(payload)))
        output.extend(payload)
        padding = (-len(payload)) % _USTAR_BLOCK_SIZE
        if padding:
            output.extend(b"\0" * padding)
        if len(output) + _USTAR_END_SIZE > MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive exceeds its hard byte boundary"
            )
    output.extend(b"\0" * _USTAR_END_SIZE)
    return bytes(output)


def _decode_name(field: bytes) -> str:
    terminator = field.find(b"\0")
    if terminator <= 0 or any(field[terminator:]):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive has a noncanonical member name"
        )
    try:
        value = field[:terminator].decode("ascii")
    except UnicodeDecodeError as exc:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive member name is not ASCII"
        ) from exc
    try:
        return _require_archive_path(value, field="USTAR member path")
    except SchemaValidationError as exc:
        raise VerificationQualificationArchiveV2Error(str(exc)) from exc


def _decode_size(field: bytes) -> int:
    if len(field) != 12 or field[-1:] != b"\0":
        raise VerificationQualificationArchiveV2Error(
            "qualification archive has a noncanonical member size"
        )
    digits = field[:-1]
    if len(digits) != 11 or any(byte < 0x30 or byte > 0x37 for byte in digits):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive has a noncanonical member size"
        )
    size = int(digits, 8)
    if size > _MAX_MEMBER_BYTES or _octal_field(size, 12) != field:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive member exceeds its byte boundary"
        )
    return size


def _decode_ustar(payload: bytes) -> tuple[tuple[str, bytes], ...]:
    if type(payload) is not bytes:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive input must be exact bytes"
        )
    if (
        len(payload) < _USTAR_BLOCK_SIZE * 3
        or len(payload) % _USTAR_BLOCK_SIZE
        or len(payload) > MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES
    ):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive size or framing is invalid"
        )
    entries: list[tuple[str, bytes]] = []
    offset = 0
    while True:
        header = payload[offset : offset + _USTAR_BLOCK_SIZE]
        if header == b"\0" * _USTAR_BLOCK_SIZE:
            if (
                len(payload) - offset != _USTAR_END_SIZE
                or any(memoryview(payload)[offset:])
            ):
                raise VerificationQualificationArchiveV2Error(
                    "qualification archive has noncanonical trailing blocks"
                )
            break
        if len(entries) >= _MAX_ARCHIVE_ENTRIES + 1:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive exceeds its entry-count boundary"
            )
        path = _decode_name(header[:100])
        size = _decode_size(header[124:136])
        if header != _ustar_header(path, size):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive member metadata is not normalized USTAR"
            )
        content_start = offset + _USTAR_BLOCK_SIZE
        content_end = content_start + size
        padded_end = content_start + (
            (size + _USTAR_BLOCK_SIZE - 1) // _USTAR_BLOCK_SIZE
        ) * _USTAR_BLOCK_SIZE
        if padded_end + _USTAR_END_SIZE > len(payload):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive member exceeds its framing"
            )
        if any(payload[content_end:padded_end]):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive has nonzero member padding"
            )
        entries.append((path, payload[content_start:content_end]))
        offset = padded_end
    if not entries or entries[0][0] != _MANIFEST_PATH:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive does not begin with its exact manifest"
        )
    paths = tuple(path for path, _content in entries)
    if (
        len(set(paths)) != len(paths)
        or paths[1:] != tuple(sorted(paths[1:]))
        or _MANIFEST_PATH in paths[1:]
    ):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive entries are duplicated or reordered"
        )
    return tuple(entries)


def _bounded_int(value: str) -> int:
    if len(value) > 20:
        raise ValueError("integer exceeds qualification JSON boundary")
    return int(value)


def _bounded_float(value: str) -> float:
    if len(value) > 64:
        raise ValueError("number exceeds qualification JSON boundary")
    return float(value)


def _object_without_duplicate_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate qualification JSON object key")
        result[key] = value
    return result


def _require_json_shape(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > 200_000 or depth > 64:
            raise VerificationQualificationArchiveV2Error(
                "qualification JSON exceeds its structural boundary"
            )
        if isinstance(current, dict):
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in current)


def _decode_canonical_json(payload: bytes, *, label: str) -> dict[str, object]:
    if type(payload) is not bytes or len(payload) > _MAX_JSON_RECORD_BYTES:
        raise VerificationQualificationArchiveV2Error(
            f"{label} exceeds its canonical JSON byte boundary"
        )
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_object_without_duplicate_keys,
            parse_int=_bounded_int,
            parse_float=_bounded_float,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"forbidden JSON constant {value}")
            ),
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise VerificationQualificationArchiveV2Error(
            f"{label} is not strict canonical JSON"
        ) from exc
    if type(decoded) is not dict:
        raise VerificationQualificationArchiveV2Error(
            f"{label} must be a canonical JSON object"
        )
    _require_json_shape(decoded)
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError, RecursionError) as exc:
        raise VerificationQualificationArchiveV2Error(
            f"{label} is not canonical JSON"
        ) from exc
    if canonical != payload:
        raise VerificationQualificationArchiveV2Error(
            f"{label} is not encoded canonically"
        )
    return decoded


def _entry(path: str, role: str, payload: bytes) -> QualificationArchiveEntryV2:
    return QualificationArchiveEntryV2(
        path=path,
        role=role,
        payload_digest=sha256_digest(payload),
        size_bytes=len(payload),
    )


def _bundle_payloads(
    bundle: VerificationQualificationBundleV2
    | MacHostedLinuxVMQualificationBundleV2
    | NativeDarwinQualificationBundleV2,
) -> tuple[str, tuple[str, ...], tuple[str, ...], dict[str, tuple[str, bytes]]]:
    if type(bundle) is VerificationQualificationBundleV2:
        review_qualification_bundle_v2(bundle)
        bundle_kind = LINUX_QUALIFICATION_BUNDLE_KIND_V2
    elif type(bundle) is MacHostedLinuxVMQualificationBundleV2:
        review_mac_hosted_linux_vm_qualification_bundle_v2(bundle)
        bundle_kind = MAC_VM_QUALIFICATION_BUNDLE_KIND_V2
    elif type(bundle) is NativeDarwinQualificationBundleV2:
        review_native_darwin_qualification_bundle_v2(bundle)
        bundle_kind = NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2
    else:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive export requires an exact supported bundle type"
        )
    probe_paths = tuple(
        f"records/probe/{index:04d}.json"
        for index in range(len(bundle.probe_evidence))
    )
    structural_paths = tuple(
        f"records/structural/{index:04d}.json"
        for index in range(len(bundle.structural_evidence))
    )
    payloads: dict[str, tuple[str, bytes]] = {
        _REPORT_PATH: ("report", canonical_json_bytes(bundle.report.to_dict()))
    }
    payloads.update(
        {
            path: ("probe", canonical_json_bytes(record.to_dict()))
            for path, record in zip(probe_paths, bundle.probe_evidence, strict=True)
        }
    )
    payloads.update(
        {
            path: ("structural", canonical_json_bytes(record.to_dict()))
            for path, record in zip(
                structural_paths, bundle.structural_evidence, strict=True
            )
        }
    )
    for blob in bundle.blobs:
        path = f"blobs/sha256/{blob.payload_digest.removeprefix('sha256:')}"
        if path in payloads:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive path collision detected"
            )
        payloads[path] = ("blob", blob.payload)
    return bundle_kind, probe_paths, structural_paths, payloads


def export_qualification_bundle_archive_v2(
    bundle: VerificationQualificationBundleV2
    | MacHostedLinuxVMQualificationBundleV2
    | NativeDarwinQualificationBundleV2,
) -> QualificationBundleArchiveV2:
    """Serialize a reviewed bundle without granting it any new authority."""

    try:
        bundle_kind, probe_paths, structural_paths, payloads = _bundle_payloads(bundle)
        inventory = tuple(
            _entry(path, role, payload)
            for path, (role, payload) in sorted(payloads.items())
        )
        manifest = QualificationBundleArchiveManifestV2(
            bundle_kind=bundle_kind,
            report_path=_REPORT_PATH,
            probe_paths=probe_paths,
            structural_paths=structural_paths,
            entries=inventory,
        ).with_digest()
        manifest_bytes = canonical_json_bytes(manifest.to_dict())
        archive_bytes = _encode_ustar(
            (
                (_MANIFEST_PATH, manifest_bytes),
                *tuple(
                    (path, payload)
                    for path, (_role, payload) in sorted(payloads.items())
                ),
            )
        )
    except VerificationQualificationArchiveV2Error:
        raise
    except Exception as exc:
        raise VerificationQualificationArchiveV2Error(
            "qualification bundle cannot be exported safely"
        ) from exc
    return QualificationBundleArchiveV2(
        archive_bytes=archive_bytes,
        archive_digest=sha256_digest(archive_bytes),
        manifest_digest=manifest.manifest_digest,
        bundle_kind=bundle_kind,
        size_bytes=len(archive_bytes),
    )


def _parse_manifest(payload: bytes) -> QualificationBundleArchiveManifestV2:
    decoded = _decode_canonical_json(payload, label="qualification archive manifest")
    try:
        return QualificationBundleArchiveManifestV2.from_dict(decoded)
    except Exception as exc:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive manifest is invalid"
        ) from exc


def _require_exact_inventory(
    manifest: QualificationBundleArchiveManifestV2,
    members: tuple[tuple[str, bytes], ...],
) -> dict[str, bytes]:
    member_map = dict(members[1:])
    expected_paths = tuple(entry.path for entry in manifest.entries)
    if tuple(sorted(member_map)) != expected_paths:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive members are missing, extra, or substituted"
        )
    aggregate_blob_bytes = 0
    for entry in manifest.entries:
        payload = member_map[entry.path]
        if len(payload) != entry.size_bytes or sha256_digest(payload) != entry.payload_digest:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive member differs from its inventory"
            )
        if entry.role == "blob":
            aggregate_blob_bytes += len(payload)
    if aggregate_blob_bytes > _MAX_RETAINED_PAYLOAD_BYTES:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive retained blobs exceed their aggregate boundary"
        )
    return member_map


def _parse_record(record_type: type[StrictModel], payload: bytes, *, label: str):
    decoded = _decode_canonical_json(payload, label=label)
    try:
        return record_type.from_dict(decoded)
    except Exception as exc:
        raise VerificationQualificationArchiveV2Error(
            f"{label} does not reconstruct its exact record type"
        ) from exc


def _require_identity_blob_bounds(
    *,
    identity_blob_digests: tuple[str, ...],
    manifest: QualificationBundleArchiveManifestV2,
    members: dict[str, bytes],
) -> None:
    blobs_by_digest = {
        entry.payload_digest: members[entry.path]
        for entry in manifest.entries
        if entry.role == "blob"
    }
    for digest in identity_blob_digests:
        payload = blobs_by_digest.get(digest)
        if payload is None or len(payload) > _MAX_JSON_RECORD_BYTES:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive identity record is missing or excessive"
            )


def _import_linux_bundle(
    manifest: QualificationBundleArchiveManifestV2,
    members: dict[str, bytes],
) -> VerificationQualificationBundleV2:
    report = _parse_record(
        VerificationQualificationReportV2,
        members[manifest.report_path],
        label="Linux qualification report",
    )
    _require_identity_blob_bounds(
        identity_blob_digests=report.identity_blob_digests,
        manifest=manifest,
        members=members,
    )
    probes = tuple(
        _parse_record(
            QualificationProbeEvidenceV2,
            members[path],
            label=f"Linux qualification probe {index}",
        )
        for index, path in enumerate(manifest.probe_paths)
    )
    structural = tuple(
        _parse_record(
            QualificationStructuralEvidenceV2,
            members[path],
            label=f"Linux qualification structural record {index}",
        )
        for index, path in enumerate(manifest.structural_paths)
    )
    blobs = tuple(
        QualificationEvidenceBlobV2.capture(members[entry.path])
        for entry in manifest.entries
        if entry.role == "blob"
    )
    bundle = VerificationQualificationBundleV2(
        report=report,
        probe_evidence=probes,
        structural_evidence=structural,
        blobs=tuple(sorted(blobs, key=lambda item: item.payload_digest)),
    )
    try:
        review_qualification_bundle_v2(bundle)
    except Exception as exc:
        raise VerificationQualificationArchiveV2Error(
            "imported Linux qualification bundle failed exact review"
        ) from exc
    return bundle


def _import_mac_vm_bundle(
    manifest: QualificationBundleArchiveManifestV2,
    members: dict[str, bytes],
) -> MacHostedLinuxVMQualificationBundleV2:
    report = _parse_record(
        MacHostedLinuxVMQualificationReportV2,
        members[manifest.report_path],
        label="Mac/Linux-VM qualification report",
    )
    _require_identity_blob_bounds(
        identity_blob_digests=report.identity_blob_digests,
        manifest=manifest,
        members=members,
    )
    probes = tuple(
        _parse_record(
            MacHostedLinuxVMQualificationProbeEvidenceV2,
            members[path],
            label=f"Mac/Linux-VM qualification probe {index}",
        )
        for index, path in enumerate(manifest.probe_paths)
    )
    structural = tuple(
        _parse_record(
            MacHostedLinuxVMQualificationStructuralEvidenceV2,
            members[path],
            label=f"Mac/Linux-VM qualification structural record {index}",
        )
        for index, path in enumerate(manifest.structural_paths)
    )
    blobs = tuple(
        QualificationEvidenceBlobV2.capture(members[entry.path])
        for entry in manifest.entries
        if entry.role == "blob"
    )
    bundle = MacHostedLinuxVMQualificationBundleV2(
        report=report,
        probe_evidence=probes,
        structural_evidence=structural,
        blobs=tuple(sorted(blobs, key=lambda item: item.payload_digest)),
    )
    try:
        review_mac_hosted_linux_vm_qualification_bundle_v2(bundle)
    except Exception as exc:
        raise VerificationQualificationArchiveV2Error(
            "imported Mac/Linux-VM qualification bundle failed exact review"
        ) from exc
    return bundle


def _import_native_darwin_bundle(
    manifest: QualificationBundleArchiveManifestV2,
    members: dict[str, bytes],
) -> NativeDarwinQualificationBundleV2:
    report = _parse_record(
        NativeDarwinQualificationReportV2,
        members[manifest.report_path],
        label="native Darwin qualification report",
    )
    _require_identity_blob_bounds(
        identity_blob_digests=report.identity_blob_digests,
        manifest=manifest,
        members=members,
    )
    probes = tuple(
        _parse_record(
            NativeDarwinQualificationProbeEvidenceV2,
            members[path],
            label=f"native Darwin qualification probe {index}",
        )
        for index, path in enumerate(manifest.probe_paths)
    )
    structural = tuple(
        _parse_record(
            NativeDarwinQualificationStructuralEvidenceV2,
            members[path],
            label=f"native Darwin qualification structural record {index}",
        )
        for index, path in enumerate(manifest.structural_paths)
    )
    blobs = tuple(
        QualificationEvidenceBlobV2.capture(members[entry.path])
        for entry in manifest.entries
        if entry.role == "blob"
    )
    bundle = NativeDarwinQualificationBundleV2(
        report=report,
        probe_evidence=probes,
        structural_evidence=structural,
        blobs=tuple(sorted(blobs, key=lambda item: item.payload_digest)),
    )
    try:
        review_native_darwin_qualification_bundle_v2(bundle)
    except Exception as exc:
        raise VerificationQualificationArchiveV2Error(
            "imported native Darwin qualification bundle failed exact review"
        ) from exc
    return bundle


def _import_archive_bytes(
    archive_bytes: bytes,
    *,
    expected_kind: str | None,
) -> tuple[
    QualificationBundleArchiveManifestV2,
    VerificationQualificationBundleV2
    | MacHostedLinuxVMQualificationBundleV2
    | NativeDarwinQualificationBundleV2,
]:
    members = _decode_ustar(archive_bytes)
    manifest = _parse_manifest(members[0][1])
    if expected_kind is not None and manifest.bundle_kind != expected_kind:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive kind differs from the required kind"
        )
    member_map = _require_exact_inventory(manifest, members)
    if manifest.bundle_kind == LINUX_QUALIFICATION_BUNDLE_KIND_V2:
        bundle = _import_linux_bundle(manifest, member_map)
    elif manifest.bundle_kind == MAC_VM_QUALIFICATION_BUNDLE_KIND_V2:
        bundle = _import_mac_vm_bundle(manifest, member_map)
    elif manifest.bundle_kind == NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2:
        bundle = _import_native_darwin_bundle(manifest, member_map)
    else:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive has an unsupported bundle kind"
        )
    return manifest, bundle


def import_qualification_bundle_archive_v2(
    archive: bytes | QualificationBundleArchiveV2,
    *,
    expected_kind: str | None = None,
) -> (
    VerificationQualificationBundleV2
    | MacHostedLinuxVMQualificationBundleV2
    | NativeDarwinQualificationBundleV2
):
    """Strictly reconstruct and review a persisted qualification bundle.

    The returned object is independently reviewable but is intentionally not a
    same-process harness-issued object.  An external reviewer must still create
    a reviewed deployment; owner approval and authority-state enablement remain
    separate operations.
    """

    if expected_kind is not None and expected_kind not in _BUNDLE_KINDS:
        raise VerificationQualificationArchiveV2Error(
            "expected qualification archive kind is invalid"
        )
    wrapped = archive if type(archive) is QualificationBundleArchiveV2 else None
    if wrapped is not None:
        # Re-run wrapper validation in case hostile code bypassed frozen fields.
        try:
            archive = QualificationBundleArchiveV2(
                archive_bytes=wrapped.archive_bytes,
                archive_digest=wrapped.archive_digest,
                manifest_digest=wrapped.manifest_digest,
                bundle_kind=wrapped.bundle_kind,
                size_bytes=wrapped.size_bytes,
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive wrapper is forged or mutated"
            ) from exc
        archive_bytes = archive.archive_bytes
    elif type(archive) is bytes:
        archive_bytes = archive
    else:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive input must be exact bytes or an exact V2 wrapper"
        )
    manifest, bundle = _import_archive_bytes(
        archive_bytes,
        expected_kind=expected_kind,
    )
    if wrapped is not None and (
        wrapped.archive_digest != sha256_digest(archive_bytes)
        or wrapped.manifest_digest != manifest.manifest_digest
        or wrapped.bundle_kind != manifest.bundle_kind
        or wrapped.size_bytes != len(archive_bytes)
    ):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive wrapper differs from its canonical payload"
        )
    return bundle


def import_native_darwin_qualification_bundle_archive_v2(
    archive: bytes | QualificationBundleArchiveV2,
) -> NativeDarwinQualificationBundleV2:
    """Import only a native-Darwin V2 qualification package."""

    bundle = import_qualification_bundle_archive_v2(
        archive,
        expected_kind=NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
    )
    if type(bundle) is not NativeDarwinQualificationBundleV2:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive did not reconstruct a native Darwin bundle"
        )
    return bundle


def import_linux_qualification_bundle_archive_v2(
    archive: bytes | QualificationBundleArchiveV2,
) -> VerificationQualificationBundleV2:
    """Import only a native-Linux V2 qualification package."""

    bundle = import_qualification_bundle_archive_v2(
        archive, expected_kind=LINUX_QUALIFICATION_BUNDLE_KIND_V2
    )
    if type(bundle) is not VerificationQualificationBundleV2:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive did not reconstruct a Linux bundle"
        )
    return bundle


def import_mac_vm_qualification_bundle_archive_v2(
    archive: bytes | QualificationBundleArchiveV2,
) -> MacHostedLinuxVMQualificationBundleV2:
    """Import only a Darwin-hosted Linux-VM V2 qualification package."""

    bundle = import_qualification_bundle_archive_v2(
        archive, expected_kind=MAC_VM_QUALIFICATION_BUNDLE_KIND_V2
    )
    if type(bundle) is not MacHostedLinuxVMQualificationBundleV2:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive did not reconstruct a Mac/Linux-VM bundle"
        )
    return bundle


def _operator_archive_path(
    path: object,
) -> tuple[Path, str, os.stat_result]:
    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or ".." in path.parts
        or str(path).startswith("//")
    ):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive path must be one exact absolute Path"
        )
    if path.name in {"", ".", ".."}:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive path must name one file"
        )
    try:
        # Preserve the historical canonical-parent behavior (important on
        # Darwin, where /var is normally a system symlink), then pin and
        # revalidate the exact resolved directory for the whole operation.
        parent = path.parent.resolve(strict=True)
        parent_stat = os.stat(parent, follow_symlinks=False)
    except OSError as exc:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive parent directory is unavailable"
        ) from exc
    if not stat.S_ISDIR(parent_stat.st_mode):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive parent is not a directory"
        )
    return parent, path.name, parent_stat


def _parent_identity(observed: os.stat_result) -> tuple[int, ...]:
    return (
        observed.st_dev,
        observed.st_ino,
        observed.st_mode,
        observed.st_uid,
        observed.st_gid,
    )


def _require_safe_operator_parent(
    observed: os.stat_result,
    *,
    require_current_owner: bool,
) -> None:
    if (
        not stat.S_ISDIR(observed.st_mode)
        or observed.st_uid not in {0, os.geteuid()}
        or observed.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or (require_current_owner and observed.st_uid != os.geteuid())
    ):
        owner = (
            "current-user-owned and "
            if require_current_owner
            else "trusted and "
        )
        raise VerificationQualificationArchiveV2Error(
            f"qualification archive parent must be {owner}not shared-writable"
        )


def _open_operator_parent(
    path: object,
    *,
    require_current_owner: bool,
) -> tuple[Path, str, int, tuple[int, ...]]:
    parent, name, expected = _operator_archive_path(path)
    _require_safe_operator_parent(
        expected,
        require_current_owner=require_current_owner,
    )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(parent, flags)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="qualification archive parent",
        )
        observed = os.fstat(descriptor)
        _require_safe_operator_parent(
            observed,
            require_current_owner=require_current_owner,
        )
    except VerificationQualificationArchiveV2Error:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise
    except OSError as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise VerificationQualificationArchiveV2Error(
            "qualification archive parent directory cannot be opened safely"
        ) from exc
    if _parent_identity(observed) != _parent_identity(expected):
        os.close(descriptor)
        raise VerificationQualificationArchiveV2Error(
            "qualification archive parent identity changed while opening"
        )
    return parent, name, descriptor, _parent_identity(observed)


def _require_operator_parent_stable(
    parent: Path,
    descriptor: int,
    expected_identity: tuple[int, ...],
) -> None:
    _parent, _name, by_path = _operator_archive_path(parent / "check")
    try:
        by_descriptor = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="qualification archive parent",
        )
    except OSError as exc:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive parent became unavailable"
        ) from exc
    _require_safe_operator_parent(by_path, require_current_owner=False)
    _require_safe_operator_parent(by_descriptor, require_current_owner=False)
    if (
        _parent_identity(by_path) != expected_identity
        or _parent_identity(by_descriptor) != expected_identity
    ):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive parent path was substituted"
        )


def _stable_file_identity(observed: os.stat_result) -> tuple[int, ...]:
    return (
        observed.st_dev,
        observed.st_ino,
        observed.st_mode,
        observed.st_nlink,
        observed.st_uid,
        observed.st_gid,
        observed.st_size,
        observed.st_mtime_ns,
        observed.st_ctime_ns,
    )


def _require_safe_archive_file(
    observed: os.stat_result,
    *,
    expected_size: int | None = None,
) -> None:
    if (
        not stat.S_ISREG(observed.st_mode)
        or observed.st_uid not in {0, os.geteuid()}
        or observed.st_nlink != 1
        or stat.S_IMODE(observed.st_mode) != 0o400
        or not 0 < observed.st_size <= MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES
        or (expected_size is not None and observed.st_size != expected_size)
    ):
        raise VerificationQualificationArchiveV2Error(
            "qualification archive file must be one trusted-owner 0400 regular "
            "inode within bounds"
        )


def write_qualification_bundle_archive_v2(
    path: Path,
    archive: QualificationBundleArchiveV2,
) -> Path:
    """Exclusively publish one fully reviewed archive without overwriting.

    Mode ``0400`` is the commit gate.  A failure never retracts the reserved
    final pathname: pre-commit mode-``0600`` residue is intentionally invalid
    to readers, while a post-commit failure is reported as ambiguous.  This is
    persistence only and cannot create a deployment review or other authority.
    """

    if type(archive) is not QualificationBundleArchiveV2:
        raise VerificationQualificationArchiveV2Error(
            "archive writer requires an exact V2 archive wrapper"
        )
    # Re-run full import before publishing; hostile mutation of a frozen wrapper
    # must not turn the file helper into a way to persist unchecked bytes.
    import_qualification_bundle_archive_v2(archive)
    parent, name, parent_descriptor, parent_identity = _open_operator_parent(
        path,
        require_current_owner=True,
    )
    try:
        publish_mode_gated_file_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=archive.archive_bytes,
            maximum_bytes=MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES,
            label="qualification archive",
            require_parent_stable=lambda: _require_operator_parent_stable(
                parent,
                parent_descriptor,
                parent_identity,
            ),
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive commit outcome is ambiguous; the final "
                "target was preserved and requires independent review"
            ) from exc
        if exc.target_created:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive publication failed before commit; its "
                "mode-0600 incomplete target was preserved"
            ) from exc
        raise VerificationQualificationArchiveV2Error(
            "qualification archive target could not be published safely"
        ) from exc
    except (TypeError, ValueError) as exc:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive publication arguments are invalid"
        ) from exc
    finally:
        try:
            os.close(parent_descriptor)
        except OSError:
            # This read-only capability cannot change publication visibility.
            pass
    return parent / name


def read_qualification_bundle_archive_v2(path: Path) -> QualificationBundleArchiveV2:
    """Boundedly read, stability-check, reconstruct, and review one archive."""

    parent, name, parent_descriptor, parent_identity = _open_operator_parent(
        path,
        require_current_owner=False,
    )
    descriptor: int | None = None
    try:
        try:
            path_identity = os.stat(
                name,
                dir_fd=parent_descriptor,
                follow_symlinks=False,
            )
        except OSError as exc:
            raise VerificationQualificationArchiveV2Error(
                "qualification archive file is unavailable"
            ) from exc
        _require_safe_archive_file(path_identity)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="qualification archive",
        )
        before = os.fstat(descriptor)
        _require_safe_archive_file(before)
        if (
            (before.st_dev, before.st_ino)
            != (path_identity.st_dev, path_identity.st_ino)
        ):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive file identity or size is unsafe"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise VerificationQualificationArchiveV2Error(
                    "qualification archive file ended early"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive file grew while being read"
            )
        after = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="qualification archive",
        )
        if _stable_file_identity(before) != _stable_file_identity(after):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive file changed while being read"
            )
        archive_bytes = b"".join(chunks)
        manifest, _bundle = _import_archive_bytes(
            archive_bytes,
            expected_kind=None,
        )
        archive = QualificationBundleArchiveV2(
            archive_bytes=archive_bytes,
            archive_digest=sha256_digest(archive_bytes),
            manifest_digest=manifest.manifest_digest,
            bundle_kind=manifest.bundle_kind,
            size_bytes=len(archive_bytes),
        )
        final_named = os.stat(
            name,
            dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        if _stable_file_identity(final_named) != _stable_file_identity(after):
            raise VerificationQualificationArchiveV2Error(
                "qualification archive path changed while being parsed"
            )
        _require_operator_parent_stable(
            parent,
            parent_descriptor,
            parent_identity,
        )
        return archive
    except VerificationQualificationArchiveV2Error:
        raise
    except OSError as exc:
        raise VerificationQualificationArchiveV2Error(
            "qualification archive file could not be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.close(parent_descriptor)
        except OSError:
            pass


__all__ = [
    "LINUX_QUALIFICATION_BUNDLE_KIND_V2",
    "MAC_VM_QUALIFICATION_BUNDLE_KIND_V2",
    "NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2",
    "MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES",
    "QUALIFICATION_BUNDLE_ARCHIVE_V2_RECORD_TYPE",
    "QualificationArchiveEntryV2",
    "QualificationBundleArchiveManifestV2",
    "QualificationBundleArchiveV2",
    "VerificationQualificationArchiveV2Error",
    "export_qualification_bundle_archive_v2",
    "import_linux_qualification_bundle_archive_v2",
    "import_mac_vm_qualification_bundle_archive_v2",
    "import_native_darwin_qualification_bundle_archive_v2",
    "import_qualification_bundle_archive_v2",
    "read_qualification_bundle_archive_v2",
    "write_qualification_bundle_archive_v2",
]
