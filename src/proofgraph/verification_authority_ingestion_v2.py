"""Fail-closed persistence and operator ingestion for V2 authority records.

This module only reconstructs self-digesting records from canonical bytes.  A
record being present on disk is never a trust decision.  Resolver construction
therefore requires an exact authenticated complete-replacement authority-state
store supplied separately from all ingested records.
"""

from __future__ import annotations

from collections.abc import Iterable
import json
import os
from pathlib import Path
import secrets
import stat
from types import MappingProxyType
from typing import Any, Final, TypeAlias

from .canonical import canonical_json_bytes
from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .verification_authority import (
    VERIFIER_ACTIVATION_V2_RECORD_TYPE,
    VERIFIER_APPROVAL_V2_RECORD_TYPE,
    VERIFIER_PROFILE_V2_RECORD_TYPE,
    VERIFIER_QUALIFICATION_V2_RECORD_TYPE,
    VERIFIER_REVOCATION_V2_RECORD_TYPE,
    VerifierActivationV2,
    VerifierApprovalV2,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierProfileV2,
    VerifierQualificationV2,
    VerifierRevocationV2,
)
from .verification_deployment_review_v2 import ReviewedVerifierDeploymentV4
from .verification_authority_state_v2 import (
    TrustedVerifierAuthorityStateStoreV2,
    require_trusted_verifier_authority_state_store_v2,
)


MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES: Final = 64 * 1024
MAX_VERIFIER_AUTHORITY_RECORD_SET_V2_RECORDS: Final = 4096
MAX_VERIFIER_AUTHORITY_DEPLOYMENT_REVIEWS_V2: Final = 64
_MAX_JSON_DEPTH: Final = 12
_MAX_JSON_ITEMS: Final = 2048
_MAX_INTEGER_DIGITS: Final = 20
_READ_CHUNK_BYTES: Final = 64 * 1024


VerifierAuthorityRecordV2: TypeAlias = (
    VerifierProfileV2
    | VerifierQualificationV2
    | VerifierApprovalV2
    | VerifierActivationV2
    | VerifierRevocationV2
)
VerifierAuthorityRecordClassV2: TypeAlias = (
    type[VerifierProfileV2]
    | type[VerifierQualificationV2]
    | type[VerifierApprovalV2]
    | type[VerifierActivationV2]
    | type[VerifierRevocationV2]
)


_RECORD_CLASS_BY_TYPE = MappingProxyType(
    {
        VERIFIER_PROFILE_V2_RECORD_TYPE: VerifierProfileV2,
        VERIFIER_QUALIFICATION_V2_RECORD_TYPE: VerifierQualificationV2,
        VERIFIER_APPROVAL_V2_RECORD_TYPE: VerifierApprovalV2,
        VERIFIER_ACTIVATION_V2_RECORD_TYPE: VerifierActivationV2,
        VERIFIER_REVOCATION_V2_RECORD_TYPE: VerifierRevocationV2,
    }
)
_RECORD_TYPE_BY_CLASS = MappingProxyType(
    {
        record_class: record_type
        for record_type, record_class in _RECORD_CLASS_BY_TYPE.items()
    }
)


class VerificationAuthorityIngestionV2Error(VerifierAuthorityError):
    """An authority record could not be reconstructed or persisted safely."""


def _duplicate_rejecting_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate V2 authority-record JSON key")
        result[key] = value
    return result


def _bounded_integer(value: str) -> int:
    digits = value.removeprefix("-")
    if not digits or len(digits) > _MAX_INTEGER_DIGITS:
        raise ValueError("V2 authority-record integer exceeds its digit boundary")
    parsed = int(value)
    if not -(2**63) <= parsed <= 2**63 - 1:
        raise ValueError("V2 authority-record integer exceeds signed 64-bit range")
    return parsed


def _reject_float(value: str) -> float:
    raise ValueError(f"V2 authority-record JSON cannot contain float {value!r}")


def _reject_constant(value: str) -> None:
    raise ValueError(f"V2 authority-record JSON constant is invalid: {value!r}")


def _require_raw_json_bounds(payload: bytes) -> None:
    depth = 0
    structural_tokens = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # { [
            depth += 1
            structural_tokens += 1
            if depth > _MAX_JSON_DEPTH + 1:
                raise VerificationAuthorityIngestionV2Error(
                    "V2 authority-record JSON exceeds its depth boundary"
                )
        elif byte in (0x7D, 0x5D):  # } ]
            depth -= 1
            if depth < 0:
                raise VerificationAuthorityIngestionV2Error(
                    "V2 authority-record JSON has invalid structural order"
                )
        elif byte in (0x3A, 0x2C):  # : ,
            structural_tokens += 1
        if structural_tokens > 2 * _MAX_JSON_ITEMS:
            raise VerificationAuthorityIngestionV2Error(
                "V2 authority-record JSON exceeds its structural boundary"
            )


def _require_decoded_json_bounds(value: object) -> None:
    items = 0

    def visit(current: object, depth: int) -> None:
        nonlocal items
        if depth > _MAX_JSON_DEPTH:
            raise VerificationAuthorityIngestionV2Error(
                "V2 authority-record JSON exceeds its depth boundary"
            )
        items += 1
        if items > _MAX_JSON_ITEMS:
            raise VerificationAuthorityIngestionV2Error(
                "V2 authority-record JSON exceeds its item boundary"
            )
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str:
                    raise VerificationAuthorityIngestionV2Error(
                        "V2 authority-record JSON contains a non-string key"
                    )
                visit(item, depth + 1)
        elif type(current) is list:
            for item in current:
                visit(item, depth + 1)
        elif current is not None and type(current) not in (str, int, bool):
            raise VerificationAuthorityIngestionV2Error(
                "V2 authority-record JSON contains an unsupported scalar"
            )

    visit(value, 0)


def _require_record_class(
    value: object,
) -> VerifierAuthorityRecordClassV2:
    record_class = type(value)
    if record_class not in _RECORD_TYPE_BY_CLASS:
        raise VerificationAuthorityIngestionV2Error(
            "authority-record codec requires one exact supported V2 record"
        )
    return record_class  # type: ignore[return-value]


def verifier_authority_record_v2_bytes(record: VerifierAuthorityRecordV2) -> bytes:
    """Serialize one exact, valid V2 record as bounded canonical JSON."""

    record_class = _require_record_class(record)
    try:
        record.require_valid_digest()
        decoded = record.to_dict()
        rebuilt = record_class.from_dict(decoded)
        if type(rebuilt) is not record_class or rebuilt != record:
            raise VerificationAuthorityIngestionV2Error(
                "V2 authority record is not its exact canonical record"
            )
        _require_decoded_json_bounds(decoded)
        payload = canonical_json_bytes(decoded)
    except VerificationAuthorityIngestionV2Error:
        raise
    except Exception as exc:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority record cannot be serialized safely"
        ) from exc
    if not payload or len(payload) > MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority-record serialization exceeds its byte boundary"
        )
    return payload


def parse_verifier_authority_record_v2(
    payload: bytes,
    *,
    expected_type: VerifierAuthorityRecordClassV2 | None = None,
) -> VerifierAuthorityRecordV2:
    """Strictly parse one closed, self-digesting V2 authority record."""

    if expected_type is not None and not any(
        expected_type is record_class for record_class in _RECORD_TYPE_BY_CLASS
    ):
        raise VerificationAuthorityIngestionV2Error(
            "expected_type must be one exact supported V2 record class"
        )
    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES
    ):
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority-record payload is absent or excessive"
        )
    _require_raw_json_bounds(payload)
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_duplicate_rejecting_object,
            parse_int=_bounded_integer,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except (
        UnicodeError,
        json.JSONDecodeError,
        MemoryError,
        OverflowError,
        RecursionError,
        TypeError,
        ValueError,
    ) as exc:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority-record payload is not strict UTF-8 JSON"
        ) from exc
    _require_decoded_json_bounds(decoded)
    try:
        canonical = canonical_json_bytes(decoded)
    except Exception as exc:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority-record payload cannot be represented canonically"
        ) from exc
    if type(decoded) is not dict or canonical != payload:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority-record payload is not one canonical JSON object"
        )
    record_type = decoded.get("record_type")
    record_class = (
        _RECORD_CLASS_BY_TYPE.get(record_type)
        if type(record_type) is str
        else None
    )
    if record_class is None:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority-record type is unsupported"
        )
    if expected_type is not None and record_class is not expected_type:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority record does not have the expected exact type"
        )
    try:
        record = record_class.from_dict(decoded)
        record.require_valid_digest()
    except Exception as exc:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority record is malformed or has an invalid self-digest"
        ) from exc
    if type(record) is not record_class:
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority-record parser returned an inexact type"
        )
    return record


def _exact_absolute_path(value: object) -> Path:
    if (
        type(value) is not type(Path())
        or not value.is_absolute()
        or value.as_posix().startswith("//")
        or value.name in {"", ".", ".."}
        or ".." in value.parts
    ):
        raise VerificationAuthorityIngestionV2Error(
            "authority-record path must be one normalized absolute pathlib.Path"
        )
    return value


def _no_symlink_components(path: Path) -> os.stat_result:
    cursor = Path(path.anchor)
    try:
        metadata = os.lstat(cursor)
        for component in path.parts[1:]:
            cursor = cursor / component
            metadata = os.lstat(cursor)
            if stat.S_ISLNK(metadata.st_mode):
                raise VerificationAuthorityIngestionV2Error(
                    f"authority-record path contains a symbolic link: {cursor}"
                )
    except VerificationAuthorityIngestionV2Error:
        raise
    except OSError as exc:
        raise VerificationAuthorityIngestionV2Error(
            "authority-record parent path is unavailable"
        ) from exc
    return metadata


def _parent_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _file_identity(metadata: os.stat_result) -> tuple[int, ...]:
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


def _require_safe_parent(
    metadata: os.stat_result, *, require_current_owner: bool
) -> None:
    permitted_owners = {0, os.geteuid()}
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid not in permitted_owners
        or metadata.st_mode & 0o022
        or (require_current_owner and metadata.st_uid != os.geteuid())
    ):
        owner = "current-user-owned and " if require_current_owner else "trusted and "
        raise VerificationAuthorityIngestionV2Error(
            f"authority-record parent must be {owner}not shared-writable"
        )


def _open_parent(
    path_value: object, *, require_current_owner: bool
) -> tuple[Path, str, int, tuple[int, ...]]:
    path = _exact_absolute_path(path_value)
    expected = _no_symlink_components(path.parent)
    _require_safe_parent(expected, require_current_owner=require_current_owner)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path.parent, flags)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="authority-record parent",
        )
        observed = os.fstat(descriptor)
        _require_safe_parent(observed, require_current_owner=require_current_owner)
        if _parent_identity(observed) != _parent_identity(expected):
            raise VerificationAuthorityIngestionV2Error(
                "authority-record parent identity changed while opening"
            )
    except VerificationAuthorityIngestionV2Error:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise VerificationAuthorityIngestionV2Error(
            "authority-record parent cannot be opened safely"
        ) from exc
    return path, path.name, descriptor, _parent_identity(observed)


def _require_parent_stable(
    path: Path, descriptor: int, expected_identity: tuple[int, ...]
) -> None:
    by_path = _no_symlink_components(path.parent)
    try:
        by_descriptor = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="authority-record parent",
        )
    except OSError as exc:
        raise VerificationAuthorityIngestionV2Error(
            "authority-record parent identity became unavailable"
        ) from exc
    _require_safe_parent(by_path, require_current_owner=False)
    _require_safe_parent(by_descriptor, require_current_owner=False)
    if (
        _parent_identity(by_path) != expected_identity
        or _parent_identity(by_descriptor) != expected_identity
    ):
        raise VerificationAuthorityIngestionV2Error(
            "authority-record parent path was substituted"
        )


def _require_safe_file(
    metadata: os.stat_result, *, expected_size: int | None = None
) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or not 0 < metadata.st_size <= MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES
        or (expected_size is not None and metadata.st_size != expected_size)
    ):
        raise VerificationAuthorityIngestionV2Error(
            "authority-record file must be one trusted-owner 0400 regular inode "
            "within bounds"
        )


def _require_authority_record_payload_at_v2(
    parent_descriptor: int,
    name: str,
    descriptor: int,
    payload: bytes,
    *,
    expected_link_count: int,
) -> None:
    """Require one named descriptor to retain the exact frozen payload."""

    before_readback = os.fstat(descriptor)
    named_before_readback = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if (
        not stat.S_ISREG(before_readback.st_mode)
        or before_readback.st_uid != os.geteuid()
        or before_readback.st_nlink != expected_link_count
        or before_readback.st_size != len(payload)
        or stat.S_IMODE(before_readback.st_mode) != 0o400
        or _file_identity(named_before_readback) != _file_identity(before_readback)
    ):
        raise VerificationAuthorityIngestionV2Error(
            "written authority-record target has an unsafe identity"
        )
    os.lseek(descriptor, 0, os.SEEK_SET)
    offset = 0
    while offset < len(payload):
        chunk = os.read(
            descriptor,
            min(len(payload) - offset, _READ_CHUNK_BYTES),
        )
        if not chunk or chunk != payload[offset : offset + len(chunk)]:
            raise VerificationAuthorityIngestionV2Error(
                "authority-record payload readback differs from input"
            )
        offset += len(chunk)
    if os.read(descriptor, 1):
        raise VerificationAuthorityIngestionV2Error(
            "authority-record payload grew during readback"
        )
    after_readback = os.fstat(descriptor)
    named_after_readback = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if (
        _file_identity(after_readback) != _file_identity(before_readback)
        or _file_identity(named_after_readback) != _file_identity(after_readback)
    ):
        raise VerificationAuthorityIngestionV2Error(
            "authority-record target changed during payload readback"
        )


def _write_verifier_authority_record_at_v2(
    *,
    exact_path: Path,
    name: str,
    parent_descriptor: int,
    parent_identity: tuple[int, ...],
    payload: bytes,
) -> None:
    """Publish one record through a non-destructive mode-gated commit."""

    try:
        publish_mode_gated_file_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=payload,
            maximum_bytes=MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES,
            label="authority record",
            require_parent_stable=lambda: _require_parent_stable(
                exact_path,
                parent_descriptor,
                parent_identity,
            ),
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise VerificationAuthorityIngestionV2Error(
                "authority-record target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise VerificationAuthorityIngestionV2Error(
                "authority-record commit outcome is ambiguous; the final target "
                "was preserved and requires independent verification"
            ) from exc
        if exc.target_created:
            raise VerificationAuthorityIngestionV2Error(
                "authority-record publication failed before commit; its "
                "mode-0600 incomplete target was preserved"
            ) from exc
        raise VerificationAuthorityIngestionV2Error(
            "authority-record target could not be published safely"
        ) from exc


def write_verifier_authority_record_v2(
    path: Path, record: VerifierAuthorityRecordV2
) -> Path:
    """Atomically and durably publish one canonical mode-0400 record."""

    payload = verifier_authority_record_v2_bytes(record)
    exact_path, name, parent_descriptor, parent_identity = _open_parent(
        path, require_current_owner=True
    )
    try:
        _write_verifier_authority_record_at_v2(
            exact_path=exact_path,
            name=name,
            parent_descriptor=parent_descriptor,
            parent_identity=parent_identity,
            payload=payload,
        )
    finally:
        try:
            os.close(parent_descriptor)
        except OSError:
            # The helper has already completed every durability check or
            # preserved an explicitly incomplete/ambiguous final target. A
            # close error on this read-only directory capability cannot change
            # that outcome.
            pass
    return exact_path


def read_verifier_authority_record_v2(
    path: Path,
    *,
    expected_type: VerifierAuthorityRecordClassV2 | None = None,
) -> VerifierAuthorityRecordV2:
    """Boundedly read and stability-check one authority-inert record file."""

    exact_path, name, parent_descriptor, parent_identity = _open_parent(
        path, require_current_owner=False
    )
    descriptor: int | None = None
    try:
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        _require_safe_file(named)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="authority record",
        )
        before = os.fstat(descriptor)
        _require_safe_file(before)
        if (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino):
            raise VerificationAuthorityIngestionV2Error(
                "authority-record path changed while opening"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise VerificationAuthorityIngestionV2Error(
                    "authority-record file ended early"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerificationAuthorityIngestionV2Error(
                "authority-record file grew while being read"
            )
        after = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="authority record",
        )
        if _file_identity(before) != _file_identity(after):
            raise VerificationAuthorityIngestionV2Error(
                "authority-record file changed while being read"
            )
        record = parse_verifier_authority_record_v2(
            b"".join(chunks), expected_type=expected_type
        )
        final_named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        if _file_identity(final_named) != _file_identity(after):
            raise VerificationAuthorityIngestionV2Error(
                "authority-record path changed while being parsed"
            )
        _require_parent_stable(exact_path, parent_descriptor, parent_identity)
        return record
    except VerificationAuthorityIngestionV2Error:
        raise
    except OSError as exc:
        raise VerificationAuthorityIngestionV2Error(
            "authority-record file cannot be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                # These are read-only capabilities. Cleanup failure cannot
                # alter the already established authority-record bytes.
                pass
        try:
            os.close(parent_descriptor)
        except OSError:
            pass


def assemble_verifier_authority_resolver_v2(
    *,
    records: Iterable[VerifierAuthorityRecordV2],
    deployment_reviews: Iterable[ReviewedVerifierDeploymentV4],
    authority_state_store: TrustedVerifierAuthorityStateStoreV2,
) -> VerifierAuthorityResolverV2:
    """Assemble a resolver without deriving trust from ingested records.

    Approval, activation, and revocation records in ``records`` do not add
    their own digests to authority state.  The HMAC key used by the external
    writer is never accepted here and must remain in the trusted coordinator,
    outside workers, VMs, transports, requests, records, and archives.
    """

    exact_records = _bounded_inputs(
        records,
        field="records",
        maximum=MAX_VERIFIER_AUTHORITY_RECORD_SET_V2_RECORDS,
    )
    exact_reviews = _bounded_inputs(
        deployment_reviews,
        field="deployment_reviews",
        maximum=MAX_VERIFIER_AUTHORITY_DEPLOYMENT_REVIEWS_V2,
    )
    try:
        exact_authority_state_store = (
            require_trusted_verifier_authority_state_store_v2(
                authority_state_store
            )
        )
    except Exception as exc:
        raise VerificationAuthorityIngestionV2Error(
            "authority_state_store must be one exact authenticated store"
        ) from exc

    for review in exact_reviews:
        if type(review) is not ReviewedVerifierDeploymentV4:
            raise VerificationAuthorityIngestionV2Error(
                "deployment_reviews must contain exact reviewed deployments"
            )
        try:
            review.require_valid_digest()
            rebuilt = ReviewedVerifierDeploymentV4.from_dict(review.to_dict())
        except Exception as exc:
            raise VerificationAuthorityIngestionV2Error(
                "deployment_reviews contains a malformed reviewed deployment"
            ) from exc
        if type(rebuilt) is not ReviewedVerifierDeploymentV4 or rebuilt != review:
            raise VerificationAuthorityIngestionV2Error(
                "deployment_reviews contains a noncanonical reviewed deployment"
            )

    profiles: list[VerifierProfileV2] = []
    qualifications: list[VerifierQualificationV2] = []
    approvals: list[VerifierApprovalV2] = []
    activations: list[VerifierActivationV2] = []
    revocations: list[VerifierRevocationV2] = []
    collections = {
        VerifierProfileV2: profiles,
        VerifierQualificationV2: qualifications,
        VerifierApprovalV2: approvals,
        VerifierActivationV2: activations,
        VerifierRevocationV2: revocations,
    }
    for record in exact_records:
        record_class = _require_record_class(record)
        # Re-run the complete self-digest and exact-record checks before the
        # object crosses into resolver indexing.
        verifier_authority_record_v2_bytes(record)
        collections[record_class].append(record)  # type: ignore[arg-type]

    try:
        return VerifierAuthorityResolverV2(
            profiles=profiles,
            deployment_reviews=exact_reviews,
            qualifications=qualifications,
            approvals=approvals,
            activations=activations,
            revocations=revocations,
            authority_state_store=exact_authority_state_store,
        )
    except VerificationAuthorityIngestionV2Error:
        raise
    except Exception as exc:
        if isinstance(exc, VerifierAuthorityError):
            raise
        raise VerificationAuthorityIngestionV2Error(
            "V2 authority resolver inputs could not be assembled safely"
        ) from exc


def _bounded_inputs(
    values: object, *, field: str, maximum: int
) -> tuple[object, ...]:
    if isinstance(values, (str, bytes)):
        raise VerificationAuthorityIngestionV2Error(
            f"{field} must be a bounded iterable, not text or bytes"
        )
    try:
        iterator = iter(values)  # type: ignore[arg-type]
    except TypeError as exc:
        raise VerificationAuthorityIngestionV2Error(
            f"{field} must be a bounded iterable"
        ) from exc
    result: list[object] = []
    try:
        for value in iterator:
            if len(result) >= maximum:
                raise VerificationAuthorityIngestionV2Error(
                    f"{field} exceeds its input-count boundary"
                )
            result.append(value)
    except VerificationAuthorityIngestionV2Error:
        raise
    except Exception as exc:
        raise VerificationAuthorityIngestionV2Error(
            f"{field} could not be materialized safely"
        ) from exc
    return tuple(result)


__all__ = [
    "MAX_VERIFIER_AUTHORITY_DEPLOYMENT_REVIEWS_V2",
    "MAX_VERIFIER_AUTHORITY_RECORD_SET_V2_RECORDS",
    "MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES",
    "VerificationAuthorityIngestionV2Error",
    "VerifierAuthorityRecordClassV2",
    "VerifierAuthorityRecordV2",
    "assemble_verifier_authority_resolver_v2",
    "parse_verifier_authority_record_v2",
    "read_verifier_authority_record_v2",
    "verifier_authority_record_v2_bytes",
    "write_verifier_authority_record_v2",
]
