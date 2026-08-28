"""Authenticated append-only commitments for durable verifier evidence.

The execution-evidence archive format is deliberately authority-inert.  This
module supplies a separate coordinator-owned persistence boundary without
turning the research journal, a worker, or a transport into an authority
writer.

One journal is a canonical newline-delimited log containing an authenticated
header followed by an HMAC-authenticated digest chain.  Each entry commits the
exact execution archive, its manifest, and the reviewer implementation that
must re-review it.  The HMAC key is supplied by the caller for each operation,
must contain at least 256 bits, and is never serialized or retained by a
returned object.

Every append requires the exact authenticated checkpoint that describes the
current log.  This prevents known rollback and lost-update races.  A checkpoint
is detached from the log on purpose: rollback remains detectable only when the
operator retains the newest checkpoint in storage whose rollback boundary is
independent of the journal file.  Copying an old journal together with its old
checkpoint is not detectable by this module alone.

If a crash loses checkpoint handoff after one or more complete authenticated
entries reached the journal, explicit forward recovery can prove the retained
checkpoint at an exact record boundary and authenticate the complete chain to
EOF.  It never silently trims or accepts a partial tail.

Parsing a checkpoint or a journal creates no mathematical authority.  Only a
complete verification against an explicitly supplied trusted checkpoint emits
the process-sealed ``TrustedExecutionEvidenceJournalStateV2`` used for exact
archive-membership resolution.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import threading
from types import MappingProxyType
from typing import Any, Final
import weakref

from ._verification_filesystem_safety_v2 import (
    durable_sync_v2,
    require_no_extended_darwin_acl_v2,
)
from .canonical import (
    CanonicalizationError,
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError


EXECUTION_EVIDENCE_JOURNAL_V2_HEADER_RECORD_TYPE: Final = (
    "proofgraph.execution-evidence-journal-header/2"
)
EXECUTION_EVIDENCE_JOURNAL_V2_ENTRY_RECORD_TYPE: Final = (
    "proofgraph.execution-evidence-journal-entry/2"
)
EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_RECORD_TYPE: Final = (
    "proofgraph.execution-evidence-journal-checkpoint/2"
)
EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE: Final = (
    "proofgraph.execution-evidence-journal-format/2"
)
EXECUTION_EVIDENCE_JOURNAL_V2_AUTHENTICATION_ALGORITHM: Final = "hmac-sha256"
EXECUTION_EVIDENCE_JOURNAL_V2_SINGLE_WRITER_ROLE: Final = "coordinator"
EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT: Final = (
    "execution-evidence-membership-only"
)
EXECUTION_EVIDENCE_JOURNAL_V2_APPEND_PRECONDITION: Final = (
    "exact-authenticated-checkpoint"
)

_MAGIC_LINE: Final = b"PROOFGRAPH-EXECUTION-EVIDENCE-JOURNAL-V2"
EXECUTION_EVIDENCE_JOURNAL_V2_MAGIC: Final = _MAGIC_LINE + b"\n"

MAX_EXECUTION_EVIDENCE_JOURNAL_V2_BYTES: Final = 64 * 1024 * 1024
MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES: Final = 65_536
MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES: Final = 8 * 1024
MAX_EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_BYTES: Final = 8 * 1024
MAX_EXECUTION_EVIDENCE_JOURNAL_V2_JSON_DEPTH: Final = 12
MAX_EXECUTION_EVIDENCE_JOURNAL_V2_KEY_BYTES: Final = 4 * 1024
MIN_EXECUTION_EVIDENCE_JOURNAL_V2_KEY_BYTES: Final = 32
MAX_EXECUTION_EVIDENCE_JOURNAL_V2_PATH_BYTES: Final = 4 * 1024

_READ_CHUNK_BYTES: Final = 64 * 1024
_UINT64_MAX: Final = (1 << 63) - 1
_JOURNAL_ID_RE: Final = re.compile(r"\A[0-9a-f]{64}\Z")
_AUTHENTICATION_TAG_RE: Final = re.compile(r"\Ahmac-sha256:[0-9a-f]{64}\Z")
_HEADER_AUTHENTICATION_DOMAIN: Final = (
    b"proofgraph.execution-evidence-journal-header/2\x00"
)
_JOURNAL_KEY_DERIVATION_DOMAIN: Final = (
    b"proofgraph.execution-evidence-journal-key/2\x00"
)
_ENTRY_AUTHENTICATION_DOMAIN: Final = (
    b"proofgraph.execution-evidence-journal-entry/2\x00"
)
_CHECKPOINT_AUTHENTICATION_DOMAIN: Final = (
    b"proofgraph.execution-evidence-journal-checkpoint/2\x00"
)


class VerificationExecutionJournalV2Error(IntegrityError):
    """The evidence journal, checkpoint, key, or filesystem boundary is unsafe."""


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise VerificationExecutionJournalV2Error(
            f"{label} must be a canonical SHA-256 digest"
        ) from exc


def _journal_id(value: object, label: str = "journal_id") -> str:
    if (
        type(value) is not str
        or _JOURNAL_ID_RE.fullmatch(value) is None
        or value == "0" * 64
    ):
        raise VerificationExecutionJournalV2Error(
            f"{label} must be 64 lowercase hexadecimal characters and nonzero"
        )
    return value


def _authentication_tag(value: object, label: str) -> str:
    if type(value) is not str or _AUTHENTICATION_TAG_RE.fullmatch(value) is None:
        raise VerificationExecutionJournalV2Error(
            f"{label} must be a canonical HMAC-SHA256 tag"
        )
    return value


def _bounded_uint(value: object, label: str, maximum: int) -> int:
    if type(value) is not int or value < 0 or value > maximum:
        raise VerificationExecutionJournalV2Error(
            f"{label} must be a bounded nonnegative integer"
        )
    return value


def _authentication_key(value: object) -> bytes:
    if type(value) is not bytes:
        raise VerificationExecutionJournalV2Error(
            "journal authentication key must be exact bytes"
        )
    if not (
        MIN_EXECUTION_EVIDENCE_JOURNAL_V2_KEY_BYTES
        <= len(value)
        <= MAX_EXECUTION_EVIDENCE_JOURNAL_V2_KEY_BYTES
    ):
        raise VerificationExecutionJournalV2Error(
            "journal authentication key must contain between 32 and 4096 bytes"
        )
    return value


def _mac(key: bytes, domain: bytes, payload: bytes) -> str:
    return f"hmac-sha256:{hmac.new(key, domain + payload, hashlib.sha256).hexdigest()}"


def _derived_journal_key(key: bytes, journal_id: str) -> bytes:
    return hmac.new(
        key,
        _JOURNAL_KEY_DERIVATION_DOMAIN + journal_id.encode("ascii"),
        hashlib.sha256,
    ).digest()


def _require_exact_keys(
    value: Mapping[str, Any], expected: frozenset[str], label: str
) -> None:
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        detail: list[str] = []
        if missing:
            detail.append(f"missing {', '.join(missing)}")
        if extra:
            detail.append(f"extra {', '.join(extra)}")
        raise VerificationExecutionJournalV2Error(
            f"{label} has an inexact field set ({'; '.join(detail)})"
        )


def _duplicate_rejecting_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _bounded_json_integer(token: str) -> int:
    if len(token) > 19:
        raise ValueError("JSON integer exceeds the signed 63-bit boundary")
    value = int(token, 10)
    if value < -_UINT64_MAX or value > _UINT64_MAX:
        raise ValueError("JSON integer exceeds the signed 63-bit boundary")
    return value


def _reject_json_float(token: str) -> Any:
    raise ValueError(f"JSON floating-point number {token!r} is forbidden")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"JSON non-finite constant {token!r} is forbidden")


def _require_bounded_json_depth(payload: bytes, label: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_JSON_DEPTH:
                raise VerificationExecutionJournalV2Error(
                    f"{label} exceeds its JSON nesting boundary"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise VerificationExecutionJournalV2Error(
                    f"{label} is not strict UTF-8 JSON"
                )


def _exact_json_object(payload: bytes, *, label: str, maximum_bytes: int) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > maximum_bytes:
        raise VerificationExecutionJournalV2Error(
            f"{label} exceeds its exact byte boundary"
        )
    _require_bounded_json_depth(payload, label)
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_duplicate_rejecting_object,
            parse_int=_bounded_json_integer,
            parse_float=_reject_json_float,
            parse_constant=_reject_json_constant,
        )
    except (
        UnicodeError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise VerificationExecutionJournalV2Error(
            f"{label} is not strict bounded UTF-8 JSON"
        ) from exc
    if type(decoded) is not dict:
        raise VerificationExecutionJournalV2Error(
            f"{label} must be one canonical JSON object"
        )
    try:
        canonical = canonical_json_bytes(decoded)
    except (CanonicalizationError, OverflowError, RecursionError) as exc:
        raise VerificationExecutionJournalV2Error(
            f"{label} must be one canonical JSON object"
        ) from exc
    if canonical != payload:
        raise VerificationExecutionJournalV2Error(
            f"{label} must be one canonical JSON object"
        )
    return decoded


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionEvidenceJournalHeaderV2:
    """Authenticated, path-bound identity for one coordinator-owned log."""

    journal_id: str
    journal_path_digest: str
    header_digest: str
    authentication_tag: str
    schema_version: int = SCHEMA_VERSION
    record_type: str = EXECUTION_EVIDENCE_JOURNAL_V2_HEADER_RECORD_TYPE
    format_profile: str = EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE
    authentication_algorithm: str = (
        EXECUTION_EVIDENCE_JOURNAL_V2_AUTHENTICATION_ALGORITHM
    )
    single_writer_role: str = EXECUTION_EVIDENCE_JOURNAL_V2_SINGLE_WRITER_ROLE
    authority_effect: str = EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT
    append_precondition: str = EXECUTION_EVIDENCE_JOURNAL_V2_APPEND_PRECONDITION

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise VerificationExecutionJournalV2Error(
                "journal header schema_version is invalid"
            )
        for value, expected, label in (
            (
                self.record_type,
                EXECUTION_EVIDENCE_JOURNAL_V2_HEADER_RECORD_TYPE,
                "record_type",
            ),
            (
                self.format_profile,
                EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE,
                "format_profile",
            ),
            (
                self.authentication_algorithm,
                EXECUTION_EVIDENCE_JOURNAL_V2_AUTHENTICATION_ALGORITHM,
                "authentication_algorithm",
            ),
            (
                self.single_writer_role,
                EXECUTION_EVIDENCE_JOURNAL_V2_SINGLE_WRITER_ROLE,
                "single_writer_role",
            ),
            (
                self.authority_effect,
                EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
                "authority_effect",
            ),
            (
                self.append_precondition,
                EXECUTION_EVIDENCE_JOURNAL_V2_APPEND_PRECONDITION,
                "append_precondition",
            ),
        ):
            if type(value) is not str or value != expected:
                raise VerificationExecutionJournalV2Error(
                    f"journal header {label} is invalid"
                )
        _journal_id(self.journal_id)
        _digest(self.journal_path_digest, "journal header path digest")
        _digest(self.header_digest, "journal header digest")
        _authentication_tag(
            self.authentication_tag, "journal header authentication tag"
        )

    def identity_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_type": self.record_type,
            "format_profile": self.format_profile,
            "journal_id": self.journal_id,
            "journal_path_digest": self.journal_path_digest,
            "authentication_algorithm": self.authentication_algorithm,
            "single_writer_role": self.single_writer_role,
            "authority_effect": self.authority_effect,
            "append_precondition": self.append_precondition,
        }

    def authenticated_object(self) -> dict[str, Any]:
        return {**self.identity_object(), "header_digest": self.header_digest}

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.authenticated_object(),
            "authentication_tag": self.authentication_tag,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionEvidenceJournalEntryV2:
    """One authenticated link committing an exact evidence-review triple."""

    journal_id: str
    sequence: int
    previous_chain_digest: str
    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    entry_digest: str
    authentication_tag: str
    schema_version: int = SCHEMA_VERSION
    record_type: str = EXECUTION_EVIDENCE_JOURNAL_V2_ENTRY_RECORD_TYPE
    format_profile: str = EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise VerificationExecutionJournalV2Error(
                "journal entry schema_version is invalid"
            )
        if (
            type(self.record_type) is not str
            or self.record_type != EXECUTION_EVIDENCE_JOURNAL_V2_ENTRY_RECORD_TYPE
            or type(self.format_profile) is not str
            or self.format_profile != EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE
        ):
            raise VerificationExecutionJournalV2Error(
                "journal entry record type or format profile is invalid"
            )
        _journal_id(self.journal_id)
        if (
            type(self.sequence) is not int
            or self.sequence <= 0
            or self.sequence > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES
        ):
            raise VerificationExecutionJournalV2Error(
                "journal entry sequence is outside its hard boundary"
            )
        _digest(self.previous_chain_digest, "journal entry previous-chain digest")
        _digest(self.archive_digest, "journal entry archive digest")
        _digest(self.manifest_digest, "journal entry manifest digest")
        _digest(
            self.reviewer_implementation_digest,
            "journal entry reviewer implementation digest",
        )
        _digest(self.entry_digest, "journal entry digest")
        _authentication_tag(
            self.authentication_tag, "journal entry authentication tag"
        )

    def identity_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_type": self.record_type,
            "format_profile": self.format_profile,
            "journal_id": self.journal_id,
            "sequence": self.sequence,
            "previous_chain_digest": self.previous_chain_digest,
            "archive_digest": self.archive_digest,
            "manifest_digest": self.manifest_digest,
            "reviewer_implementation_digest": self.reviewer_implementation_digest,
        }

    def authenticated_object(self) -> dict[str, Any]:
        return {**self.identity_object(), "entry_digest": self.entry_digest}

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.authenticated_object(),
            "authentication_tag": self.authentication_tag,
        }


_CHECKPOINT_FACTORY_TOKEN = object()


@dataclass(frozen=True, slots=True, init=False, eq=True)
class ExecutionEvidenceJournalCheckpointV2:
    """Detached authenticated description of one exact journal prefix.

    The newest serialized checkpoint must be retained outside the journal's
    rollback domain.  Authentication proves integrity, not freshness by itself.
    """

    journal_id: str
    header_digest: str
    sequence: int
    chain_digest: str
    journal_size_bytes: int
    checkpoint_digest: str
    authentication_tag: str
    schema_version: int
    record_type: str
    format_profile: str
    authority_effect: str
    external_retention_required: bool

    def __init__(
        self,
        *,
        _factory_token: object,
        journal_id: str,
        header_digest: str,
        sequence: int,
        chain_digest: str,
        journal_size_bytes: int,
        checkpoint_digest: str,
        authentication_tag: str,
        schema_version: int = SCHEMA_VERSION,
        record_type: str = EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_RECORD_TYPE,
        format_profile: str = EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE,
        authority_effect: str = EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
        external_retention_required: bool = True,
    ) -> None:
        if _factory_token is not _CHECKPOINT_FACTORY_TOKEN:
            raise TypeError(
                "ExecutionEvidenceJournalCheckpointV2 requires authenticated parsing"
            )
        values = {
            "journal_id": journal_id,
            "header_digest": header_digest,
            "sequence": sequence,
            "chain_digest": chain_digest,
            "journal_size_bytes": journal_size_bytes,
            "checkpoint_digest": checkpoint_digest,
            "authentication_tag": authentication_tag,
            "schema_version": schema_version,
            "record_type": record_type,
            "format_profile": format_profile,
            "authority_effect": authority_effect,
            "external_retention_required": external_retention_required,
        }
        for name, value in values.items():
            object.__setattr__(self, name, value)
        self._validate_structure()

    def _validate_structure(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise VerificationExecutionJournalV2Error(
                "journal checkpoint schema_version is invalid"
            )
        for value, expected, label in (
            (
                self.record_type,
                EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_RECORD_TYPE,
                "record_type",
            ),
            (
                self.format_profile,
                EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE,
                "format_profile",
            ),
            (
                self.authority_effect,
                EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
                "authority_effect",
            ),
        ):
            if type(value) is not str or value != expected:
                raise VerificationExecutionJournalV2Error(
                    f"journal checkpoint {label} is invalid"
                )
        if self.external_retention_required is not True:
            raise VerificationExecutionJournalV2Error(
                "journal checkpoint must declare external retention"
            )
        _journal_id(self.journal_id)
        _digest(self.header_digest, "journal checkpoint header digest")
        _bounded_uint(
            self.sequence,
            "journal checkpoint sequence",
            MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES,
        )
        _digest(self.chain_digest, "journal checkpoint chain digest")
        if (
            type(self.journal_size_bytes) is not int
            or self.journal_size_bytes <= 0
            or self.journal_size_bytes > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_BYTES
        ):
            raise VerificationExecutionJournalV2Error(
                "journal checkpoint size is outside its hard boundary"
            )
        _digest(self.checkpoint_digest, "journal checkpoint digest")
        _authentication_tag(
            self.authentication_tag, "journal checkpoint authentication tag"
        )

    def identity_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_type": self.record_type,
            "format_profile": self.format_profile,
            "journal_id": self.journal_id,
            "header_digest": self.header_digest,
            "sequence": self.sequence,
            "chain_digest": self.chain_digest,
            "journal_size_bytes": self.journal_size_bytes,
            "authority_effect": self.authority_effect,
            "external_retention_required": self.external_retention_required,
        }

    def authenticated_object(self) -> dict[str, Any]:
        return {
            **self.identity_object(),
            "checkpoint_digest": self.checkpoint_digest,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.authenticated_object(),
            "authentication_tag": self.authentication_tag,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionEvidenceJournalBindingV2:
    """Exact journal membership binding for one execution-evidence archive."""

    sequence: int
    archive_digest: str
    manifest_digest: str
    reviewer_implementation_digest: str
    entry_digest: str

    def __post_init__(self) -> None:
        if (
            type(self.sequence) is not int
            or self.sequence <= 0
            or self.sequence > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES
        ):
            raise VerificationExecutionJournalV2Error(
                "journal binding sequence is outside its hard boundary"
            )
        _digest(self.archive_digest, "journal binding archive digest")
        _digest(self.manifest_digest, "journal binding manifest digest")
        _digest(
            self.reviewer_implementation_digest,
            "journal binding reviewer implementation digest",
        )
        _digest(self.entry_digest, "journal binding entry digest")

    def identity_tuple(self) -> tuple[object, ...]:
        return (
            self.sequence,
            self.archive_digest,
            self.manifest_digest,
            self.reviewer_implementation_digest,
            self.entry_digest,
        )


def _checkpoint_from_values(
    *,
    key: bytes,
    journal_id: str,
    header_digest: str,
    sequence: int,
    chain_digest: str,
    journal_size_bytes: int,
) -> ExecutionEvidenceJournalCheckpointV2:
    identity = {
        "schema_version": SCHEMA_VERSION,
        "record_type": EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_RECORD_TYPE,
        "format_profile": EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE,
        "journal_id": journal_id,
        "header_digest": header_digest,
        "sequence": sequence,
        "chain_digest": chain_digest,
        "journal_size_bytes": journal_size_bytes,
        "authority_effect": EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
        "external_retention_required": True,
    }
    checkpoint_digest = sha256_digest(canonical_json_bytes(identity))
    authenticated = {**identity, "checkpoint_digest": checkpoint_digest}
    tag = _mac(
        _derived_journal_key(key, journal_id),
        _CHECKPOINT_AUTHENTICATION_DOMAIN,
        canonical_json_bytes(authenticated),
    )
    return ExecutionEvidenceJournalCheckpointV2(
        _factory_token=_CHECKPOINT_FACTORY_TOKEN,
        journal_id=journal_id,
        header_digest=header_digest,
        sequence=sequence,
        chain_digest=chain_digest,
        journal_size_bytes=journal_size_bytes,
        checkpoint_digest=checkpoint_digest,
        authentication_tag=tag,
    )


def _require_authenticated_checkpoint(
    value: object, key: bytes
) -> ExecutionEvidenceJournalCheckpointV2:
    if type(value) is not ExecutionEvidenceJournalCheckpointV2:
        raise VerificationExecutionJournalV2Error(
            "trusted checkpoint must be an exact V2 checkpoint"
        )
    try:
        value._validate_structure()
        identity = value.identity_object()
        expected_digest = sha256_digest(canonical_json_bytes(identity))
        expected_tag = _mac(
            _derived_journal_key(key, value.journal_id),
            _CHECKPOINT_AUTHENTICATION_DOMAIN,
            canonical_json_bytes(
                {**identity, "checkpoint_digest": value.checkpoint_digest}
            ),
        )
    except (AttributeError, TypeError, ValueError, RecursionError) as exc:
        raise VerificationExecutionJournalV2Error(
            "trusted checkpoint is structurally forged or mutated"
        ) from exc
    if not hmac.compare_digest(value.checkpoint_digest, expected_digest):
        raise VerificationExecutionJournalV2Error(
            "trusted checkpoint digest is invalid"
        )
    if not hmac.compare_digest(value.authentication_tag, expected_tag):
        raise VerificationExecutionJournalV2Error(
            "trusted checkpoint authentication is invalid"
        )
    return value


def serialize_execution_evidence_journal_checkpoint_v2(
    checkpoint: ExecutionEvidenceJournalCheckpointV2,
    *,
    authentication_key: bytes,
) -> bytes:
    """Return exact detached checkpoint bytes after re-authentication."""

    key = _authentication_key(authentication_key)
    checked = _require_authenticated_checkpoint(checkpoint, key)
    payload = canonical_json_bytes(checked.to_dict())
    if len(payload) > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_BYTES:
        raise VerificationExecutionJournalV2Error(
            "serialized journal checkpoint exceeds its byte boundary"
        )
    return payload


_CHECKPOINT_FIELDS: Final = frozenset(
    {
        "schema_version",
        "record_type",
        "format_profile",
        "journal_id",
        "header_digest",
        "sequence",
        "chain_digest",
        "journal_size_bytes",
        "authority_effect",
        "external_retention_required",
        "checkpoint_digest",
        "authentication_tag",
    }
)


def parse_execution_evidence_journal_checkpoint_v2(
    checkpoint_bytes: bytes,
    *,
    authentication_key: bytes,
) -> ExecutionEvidenceJournalCheckpointV2:
    """Strictly parse and authenticate externally retained checkpoint bytes."""

    key = _authentication_key(authentication_key)
    value = _exact_json_object(
        checkpoint_bytes,
        label="execution-evidence journal checkpoint",
        maximum_bytes=MAX_EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_BYTES,
    )
    _require_exact_keys(value, _CHECKPOINT_FIELDS, "journal checkpoint")
    try:
        checkpoint = ExecutionEvidenceJournalCheckpointV2(
            _factory_token=_CHECKPOINT_FACTORY_TOKEN,
            journal_id=value["journal_id"],
            header_digest=value["header_digest"],
            sequence=value["sequence"],
            chain_digest=value["chain_digest"],
            journal_size_bytes=value["journal_size_bytes"],
            checkpoint_digest=value["checkpoint_digest"],
            authentication_tag=value["authentication_tag"],
            schema_version=value["schema_version"],
            record_type=value["record_type"],
            format_profile=value["format_profile"],
            authority_effect=value["authority_effect"],
            external_retention_required=value["external_retention_required"],
        )
    except VerificationExecutionJournalV2Error:
        raise
    except (TypeError, ValueError, AttributeError) as exc:
        raise VerificationExecutionJournalV2Error(
            "journal checkpoint is structurally invalid"
        ) from exc
    return _require_authenticated_checkpoint(checkpoint, key)


def _exact_absolute_path(value: object) -> Path:
    if type(value) is not type(Path()):
        raise VerificationExecutionJournalV2Error(
            "execution-evidence journal path must be one exact pathlib.Path"
        )
    path = value
    if (
        not path.is_absolute()
        or path.as_posix().startswith("//")
        or path.name in {"", ".", ".."}
        or any(part in {"", ".", ".."} for part in path.parts[1:])
    ):
        raise VerificationExecutionJournalV2Error(
            "execution-evidence journal path must be normalized, absolute, "
            "and name one file"
        )
    try:
        encoded = os.fsencode(path)
        encoded_name = os.fsencode(path.name)
    except (TypeError, UnicodeError) as exc:
        raise VerificationExecutionJournalV2Error(
            "execution-evidence journal path is not encodable"
        ) from exc
    if (
        not encoded
        or len(encoded) > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_PATH_BYTES
        or not encoded_name
        or len(encoded_name) > 255
        or b"\x00" in encoded
    ):
        raise VerificationExecutionJournalV2Error(
            "execution-evidence journal path exceeds its boundary"
        )
    return path


def _require_no_symlink_components(path: Path) -> os.stat_result:
    if not path.is_absolute():
        raise VerificationExecutionJournalV2Error("journal path is not absolute")
    cursor = Path(path.anchor)
    metadata = os.lstat(cursor)
    for component in path.parts[1:]:
        cursor = cursor / component
        try:
            metadata = os.lstat(cursor)
        except OSError as exc:
            raise VerificationExecutionJournalV2Error(
                f"journal path component is unavailable: {cursor}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise VerificationExecutionJournalV2Error(
                f"journal path contains a symbolic link: {cursor}"
            )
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


def _require_private_parent(metadata: os.stat_result) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise VerificationExecutionJournalV2Error(
            "journal parent must be a current-user-owned directory with exact "
            "mode 0700"
        )


def _open_private_parent(path_value: object) -> tuple[Path, str, int, tuple[int, ...]]:
    path = _exact_absolute_path(path_value)
    try:
        path_parent_metadata = _require_no_symlink_components(path.parent)
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal parent path is unavailable"
        ) from exc
    _require_private_parent(path_parent_metadata)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path.parent, flags)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="execution-evidence journal parent",
        )
        observed = os.fstat(descriptor)
    except OSError as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise VerificationExecutionJournalV2Error(
            "journal parent cannot be opened safely"
        ) from exc
    try:
        _require_private_parent(observed)
        if _parent_identity(observed) != _parent_identity(path_parent_metadata):
            raise VerificationExecutionJournalV2Error(
                "journal parent identity changed while opening"
            )
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    return path, path.name, descriptor, _parent_identity(observed)


def _require_parent_path_identity(
    path: Path, descriptor: int, expected: tuple[int, ...]
) -> None:
    try:
        by_path = _require_no_symlink_components(path.parent)
        by_descriptor = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="execution-evidence journal parent",
        )
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal parent identity became unavailable"
        ) from exc
    _require_private_parent(by_path)
    _require_private_parent(by_descriptor)
    if (
        _parent_identity(by_path) != expected
        or _parent_identity(by_descriptor) != expected
    ):
        raise VerificationExecutionJournalV2Error(
            "journal parent path was substituted"
        )


def _require_safe_journal_file(
    metadata: os.stat_result, *, allow_empty: bool = False
) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_size
        < (0 if allow_empty else len(EXECUTION_EVIDENCE_JOURNAL_V2_MAGIC))
        or metadata.st_size > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_BYTES
    ):
        raise VerificationExecutionJournalV2Error(
            "journal file must be one current-user-owned 0600 regular inode "
            "within bounds"
        )


def _stat_leaf(parent_descriptor: int, name: str) -> os.stat_result:
    try:
        return os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal file is unavailable"
        ) from exc


def _require_leaf_identity(
    parent_descriptor: int,
    name: str,
    descriptor: int,
    *,
    expected_size: int | None = None,
) -> os.stat_result:
    by_path = _stat_leaf(parent_descriptor, name)
    try:
        by_descriptor = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="execution-evidence journal",
        )
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal descriptor identity is unavailable"
        ) from exc
    _require_safe_journal_file(by_path)
    _require_safe_journal_file(by_descriptor)
    if (
        (by_path.st_dev, by_path.st_ino)
        != (by_descriptor.st_dev, by_descriptor.st_ino)
        or (expected_size is not None and by_descriptor.st_size != expected_size)
    ):
        raise VerificationExecutionJournalV2Error(
            "journal file path was substituted or changed size"
        )
    return by_descriptor


def _lock(descriptor: int, *, exclusive: bool) -> None:
    operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    try:
        fcntl.flock(descriptor, operation | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EAGAIN}:
            raise VerificationExecutionJournalV2Error(
                "execution-evidence journal is already locked"
            ) from exc
        raise VerificationExecutionJournalV2Error(
            "execution-evidence journal lock is unavailable"
        ) from exc


def _unlock(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    except OSError:
        pass


def _close_journal_descriptors(*descriptors: int | None) -> BaseException | None:
    first: BaseException | None = None
    for descriptor in descriptors:
        if descriptor is None:
            continue
        try:
            os.close(descriptor)
        except BaseException as exc:
            if first is None:
                first = exc
    return first


def _open_existing_journal(
    path_value: object, *, writable: bool
) -> tuple[Path, str, int, tuple[int, ...], int]:
    path, name, parent_descriptor, parent_identity = _open_private_parent(path_value)
    descriptor: int | None = None
    try:
        path_metadata = _stat_leaf(parent_descriptor, name)
        _require_safe_journal_file(path_metadata)
        flags = os.O_RDWR if writable else os.O_RDONLY
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        if writable:
            flags |= getattr(os, "O_APPEND", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        _lock(descriptor, exclusive=writable)
        observed = _require_leaf_identity(parent_descriptor, name, descriptor)
        if (observed.st_dev, observed.st_ino) != (
            path_metadata.st_dev,
            path_metadata.st_ino,
        ):
            raise VerificationExecutionJournalV2Error(
                "journal file identity changed while opening"
            )
        _require_parent_path_identity(path, parent_descriptor, parent_identity)
    except BaseException:
        if descriptor is not None:
            _unlock(descriptor)
        _close_journal_descriptors(descriptor, parent_descriptor)
        raise
    return path, name, parent_descriptor, parent_identity, descriptor


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    offset = 0
    while offset < len(view):
        try:
            written = os.write(descriptor, view[offset:])
        except OSError as exc:
            raise VerificationExecutionJournalV2Error(
                "journal append failed"
            ) from exc
        if written <= 0:
            raise VerificationExecutionJournalV2Error(
                "journal append made no progress"
            )
        offset += written


def _stream_lines_with_offsets(
    descriptor: int, size_bytes: int
):  # type: ignore[no-untyped-def]
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal descriptor is not seekable"
        ) from exc
    remaining = size_bytes
    buffer = bytearray()
    emitted_bytes = 0
    while remaining:
        try:
            chunk = os.read(descriptor, min(_READ_CHUNK_BYTES, remaining))
        except OSError as exc:
            raise VerificationExecutionJournalV2Error(
                "journal could not be read"
            ) from exc
        if not chunk:
            raise VerificationExecutionJournalV2Error(
                "journal was truncated while being read"
            )
        remaining -= len(chunk)
        buffer.extend(chunk)
        while True:
            newline = buffer.find(b"\n")
            if newline < 0:
                break
            if newline > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES:
                raise VerificationExecutionJournalV2Error(
                    "journal record exceeds its byte boundary"
                )
            line = bytes(buffer[:newline])
            del buffer[: newline + 1]
            emitted_bytes += newline + 1
            yield line, emitted_bytes
        if len(buffer) > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES:
            raise VerificationExecutionJournalV2Error(
                "journal record exceeds its byte boundary"
            )
    if buffer:
        raise VerificationExecutionJournalV2Error(
            "journal ends with a truncated noncanonical record"
        )
    try:
        if os.read(descriptor, 1):
            raise VerificationExecutionJournalV2Error(
                "journal grew while being read"
            )
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal stability read failed"
        ) from exc


_HEADER_FIELDS: Final = frozenset(
    {
        "schema_version",
        "record_type",
        "format_profile",
        "journal_id",
        "journal_path_digest",
        "authentication_algorithm",
        "single_writer_role",
        "authority_effect",
        "append_precondition",
        "header_digest",
        "authentication_tag",
    }
)
_ENTRY_FIELDS: Final = frozenset(
    {
        "schema_version",
        "record_type",
        "format_profile",
        "journal_id",
        "sequence",
        "previous_chain_digest",
        "archive_digest",
        "manifest_digest",
        "reviewer_implementation_digest",
        "entry_digest",
        "authentication_tag",
    }
)


def _header_from_bytes(payload: bytes) -> ExecutionEvidenceJournalHeaderV2:
    value = _exact_json_object(
        payload,
        label="execution-evidence journal header",
        maximum_bytes=MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES,
    )
    _require_exact_keys(value, _HEADER_FIELDS, "journal header")
    try:
        return ExecutionEvidenceJournalHeaderV2(
            journal_id=value["journal_id"],
            journal_path_digest=value["journal_path_digest"],
            header_digest=value["header_digest"],
            authentication_tag=value["authentication_tag"],
            schema_version=value["schema_version"],
            record_type=value["record_type"],
            format_profile=value["format_profile"],
            authentication_algorithm=value["authentication_algorithm"],
            single_writer_role=value["single_writer_role"],
            authority_effect=value["authority_effect"],
            append_precondition=value["append_precondition"],
        )
    except VerificationExecutionJournalV2Error:
        raise
    except (TypeError, ValueError, AttributeError) as exc:
        raise VerificationExecutionJournalV2Error(
            "journal header is structurally invalid"
        ) from exc


def _entry_from_bytes(payload: bytes) -> ExecutionEvidenceJournalEntryV2:
    value = _exact_json_object(
        payload,
        label="execution-evidence journal entry",
        maximum_bytes=MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES,
    )
    _require_exact_keys(value, _ENTRY_FIELDS, "journal entry")
    try:
        return ExecutionEvidenceJournalEntryV2(
            journal_id=value["journal_id"],
            sequence=value["sequence"],
            previous_chain_digest=value["previous_chain_digest"],
            archive_digest=value["archive_digest"],
            manifest_digest=value["manifest_digest"],
            reviewer_implementation_digest=value["reviewer_implementation_digest"],
            entry_digest=value["entry_digest"],
            authentication_tag=value["authentication_tag"],
            schema_version=value["schema_version"],
            record_type=value["record_type"],
            format_profile=value["format_profile"],
        )
    except VerificationExecutionJournalV2Error:
        raise
    except (TypeError, ValueError, AttributeError) as exc:
        raise VerificationExecutionJournalV2Error(
            "journal entry is structurally invalid"
        ) from exc


def _path_digest(path: Path) -> str:
    return sha256_digest(os.fsencode(path))


def _require_authenticated_header(
    header: ExecutionEvidenceJournalHeaderV2,
    *,
    key: bytes,
    path: Path,
) -> ExecutionEvidenceJournalHeaderV2:
    identity = header.identity_object()
    expected_digest = sha256_digest(canonical_json_bytes(identity))
    expected_tag = _mac(
        key,
        _HEADER_AUTHENTICATION_DOMAIN,
        canonical_json_bytes({**identity, "header_digest": header.header_digest}),
    )
    if not hmac.compare_digest(header.header_digest, expected_digest):
        raise VerificationExecutionJournalV2Error(
            "journal header digest is invalid"
        )
    if not hmac.compare_digest(header.authentication_tag, expected_tag):
        raise VerificationExecutionJournalV2Error(
            "journal header authentication is invalid"
        )
    if not hmac.compare_digest(header.journal_path_digest, _path_digest(path)):
        raise VerificationExecutionJournalV2Error(
            "journal header is bound to another absolute path"
        )
    return header


def _require_authenticated_entry(
    entry: ExecutionEvidenceJournalEntryV2,
    *,
    key: bytes,
) -> ExecutionEvidenceJournalEntryV2:
    identity = entry.identity_object()
    expected_digest = sha256_digest(canonical_json_bytes(identity))
    expected_tag = _mac(
        _derived_journal_key(key, entry.journal_id),
        _ENTRY_AUTHENTICATION_DOMAIN,
        canonical_json_bytes({**identity, "entry_digest": entry.entry_digest}),
    )
    if not hmac.compare_digest(entry.entry_digest, expected_digest):
        raise VerificationExecutionJournalV2Error(
            "journal entry digest is invalid"
        )
    if not hmac.compare_digest(entry.authentication_tag, expected_tag):
        raise VerificationExecutionJournalV2Error(
            "journal entry authentication is invalid"
        )
    return entry


@dataclass(frozen=True, slots=True)
class _VerifiedJournalScanV2:
    header: ExecutionEvidenceJournalHeaderV2
    bindings: Mapping[str, ExecutionEvidenceJournalBindingV2]
    metadata: os.stat_result
    final_sequence: int
    final_chain_digest: str


def _scan_open_journal(
    descriptor: int,
    *,
    path: Path,
    key: bytes,
    checkpoint: ExecutionEvidenceJournalCheckpointV2,
    allow_authenticated_extension: bool,
) -> _VerifiedJournalScanV2:
    trusted_checkpoint = _require_authenticated_checkpoint(checkpoint, key)
    try:
        before = os.fstat(descriptor)
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal descriptor identity is unavailable"
    ) from exc
    _require_safe_journal_file(before)
    if (
        before.st_size < trusted_checkpoint.journal_size_bytes
        or (
            not allow_authenticated_extension
            and before.st_size != trusted_checkpoint.journal_size_bytes
        )
    ):
        raise VerificationExecutionJournalV2Error(
            "journal size differs from the externally trusted checkpoint"
        )
    iterator = iter(_stream_lines_with_offsets(descriptor, before.st_size))
    try:
        magic, _magic_end = next(iterator)
        header_payload, header_end = next(iterator)
    except StopIteration as exc:
        raise VerificationExecutionJournalV2Error(
            "journal header is truncated"
        ) from exc
    if magic != _MAGIC_LINE:
        raise VerificationExecutionJournalV2Error("journal magic is invalid")
    header = _require_authenticated_header(
        _header_from_bytes(header_payload), key=key, path=path
    )
    if (
        header.journal_id != trusted_checkpoint.journal_id
        or header.header_digest != trusted_checkpoint.header_digest
    ):
        raise VerificationExecutionJournalV2Error(
            "journal header differs from the externally trusted checkpoint"
        )

    bindings: dict[str, ExecutionEvidenceJournalBindingV2] = {}
    expected_sequence = 1
    expected_chain = header.header_digest
    trusted_prefix_seen = False

    def require_trusted_prefix_boundary(
        end_offset: int, sequence: int, chain_digest: str
    ) -> None:
        nonlocal trusted_prefix_seen
        if end_offset == trusted_checkpoint.journal_size_bytes:
            if (
                sequence != trusted_checkpoint.sequence
                or chain_digest != trusted_checkpoint.chain_digest
            ):
                raise VerificationExecutionJournalV2Error(
                    "journal content at the trusted checkpoint boundary is invalid"
                )
            trusted_prefix_seen = True
        elif end_offset > trusted_checkpoint.journal_size_bytes and not trusted_prefix_seen:
            raise VerificationExecutionJournalV2Error(
                "trusted checkpoint does not end at an exact journal record boundary"
            )

    require_trusted_prefix_boundary(header_end, 0, header.header_digest)
    for payload, end_offset in iterator:
        if expected_sequence > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES:
            raise VerificationExecutionJournalV2Error(
                "journal exceeds its hard entry-count boundary"
            )
        entry = _require_authenticated_entry(_entry_from_bytes(payload), key=key)
        if (
            entry.journal_id != header.journal_id
            or entry.sequence != expected_sequence
            or entry.previous_chain_digest != expected_chain
        ):
            raise VerificationExecutionJournalV2Error(
                "journal entry order or chain binding is invalid"
            )
        if entry.archive_digest in bindings:
            raise VerificationExecutionJournalV2Error(
                "journal contains a duplicate execution-evidence archive"
            )
        bindings[entry.archive_digest] = ExecutionEvidenceJournalBindingV2(
            sequence=entry.sequence,
            archive_digest=entry.archive_digest,
            manifest_digest=entry.manifest_digest,
            reviewer_implementation_digest=entry.reviewer_implementation_digest,
            entry_digest=entry.entry_digest,
        )
        expected_sequence += 1
        expected_chain = entry.entry_digest
        require_trusted_prefix_boundary(
            end_offset, entry.sequence, entry.entry_digest
        )

    final_sequence = expected_sequence - 1
    if not trusted_prefix_seen:
        raise VerificationExecutionJournalV2Error(
            "journal does not contain the exact externally trusted checkpoint prefix"
        )
    if not allow_authenticated_extension and (
        trusted_checkpoint.sequence != final_sequence
        or trusted_checkpoint.chain_digest != expected_chain
    ):
        raise VerificationExecutionJournalV2Error(
            "journal prefix differs from the externally trusted checkpoint"
        )
    try:
        after = os.fstat(descriptor)
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal descriptor became unavailable"
        ) from exc
    if _file_identity(before) != _file_identity(after):
        raise VerificationExecutionJournalV2Error(
            "journal changed while it was being verified"
        )
    return _VerifiedJournalScanV2(
        header=header,
        bindings=MappingProxyType(bindings),
        metadata=after,
        final_sequence=final_sequence,
        final_chain_digest=expected_chain,
    )


def _verify_open_journal(
    descriptor: int,
    *,
    path: Path,
    key: bytes,
    checkpoint: ExecutionEvidenceJournalCheckpointV2,
) -> tuple[
    ExecutionEvidenceJournalHeaderV2,
    Mapping[str, ExecutionEvidenceJournalBindingV2],
    os.stat_result,
]:
    scan = _scan_open_journal(
        descriptor,
        path=path,
        key=key,
        checkpoint=checkpoint,
        allow_authenticated_extension=False,
    )
    return scan.header, scan.bindings, scan.metadata


def _fresh_journal_id() -> str:
    for _attempt in range(4):
        value = secrets.token_hex(32)
        if (
            type(value) is str
            and _JOURNAL_ID_RE.fullmatch(value) is not None
            and value != "0" * 64
        ):
            return value
    raise VerificationExecutionJournalV2Error(
        "secure journal identity generation failed"
    )


def _new_header(path: Path, key: bytes) -> ExecutionEvidenceJournalHeaderV2:
    journal_id = _fresh_journal_id()
    identity = {
        "schema_version": SCHEMA_VERSION,
        "record_type": EXECUTION_EVIDENCE_JOURNAL_V2_HEADER_RECORD_TYPE,
        "format_profile": EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE,
        "journal_id": journal_id,
        "journal_path_digest": _path_digest(path),
        "authentication_algorithm": (
            EXECUTION_EVIDENCE_JOURNAL_V2_AUTHENTICATION_ALGORITHM
        ),
        "single_writer_role": EXECUTION_EVIDENCE_JOURNAL_V2_SINGLE_WRITER_ROLE,
        "authority_effect": EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
        "append_precondition": EXECUTION_EVIDENCE_JOURNAL_V2_APPEND_PRECONDITION,
    }
    header_digest = sha256_digest(canonical_json_bytes(identity))
    authenticated = {**identity, "header_digest": header_digest}
    return ExecutionEvidenceJournalHeaderV2(
        journal_id=journal_id,
        journal_path_digest=identity["journal_path_digest"],
        header_digest=header_digest,
        authentication_tag=_mac(
            key,
            _HEADER_AUTHENTICATION_DOMAIN,
            canonical_json_bytes(authenticated),
        ),
    )


def create_execution_evidence_journal_v2(
    path: Path,
    *,
    authentication_key: bytes,
) -> ExecutionEvidenceJournalCheckpointV2:
    """Exclusively create and durably initialize one private journal.

    ``path.parent`` must already be an exact current-user-owned ``0700``
    directory.  The file is created as a single-link ``0600`` regular inode.
    The returned checkpoint must be serialized and retained outside the file's
    rollback domain before the journal is used as trusted state.
    """

    key = _authentication_key(authentication_key)
    selected, name, parent_descriptor, parent_identity = _open_private_parent(path)
    descriptor: int | None = None
    checkpoint: ExecutionEvidenceJournalCheckpointV2 | None = None
    target_created = False
    journal_bytes_synchronized = False
    completed = False
    primary: BaseException | None = None
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(name, flags, 0o600, dir_fd=parent_descriptor)
        except FileExistsError as exc:
            raise VerificationExecutionJournalV2Error(
                "journal target already exists"
            ) from exc
        target_created = True
        _lock(descriptor, exclusive=True)
        os.fchmod(descriptor, 0o600)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="execution-evidence journal",
        )
        initial = os.fstat(descriptor)
        _require_safe_journal_file(initial, allow_empty=True)
        if initial.st_size != 0:
            raise VerificationExecutionJournalV2Error(
                "new journal target was not empty"
            )
        header = _new_header(selected, key)
        journal_bytes = (
            EXECUTION_EVIDENCE_JOURNAL_V2_MAGIC
            + canonical_json_bytes(header.to_dict())
            + b"\n"
        )
        if len(journal_bytes) > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_BYTES:
            raise VerificationExecutionJournalV2Error(
                "initial journal exceeds its hard byte boundary"
            )
        _write_all(descriptor, journal_bytes)
        durable_sync_v2(descriptor)
        journal_bytes_synchronized = True
        checkpoint = _checkpoint_from_values(
            key=key,
            journal_id=header.journal_id,
            header_digest=header.header_digest,
            sequence=0,
            chain_digest=header.header_digest,
            journal_size_bytes=len(journal_bytes),
        )
        _require_leaf_identity(
            parent_descriptor,
            name,
            descriptor,
            expected_size=len(journal_bytes),
        )
        _require_parent_path_identity(selected, parent_descriptor, parent_identity)
        durable_sync_v2(parent_descriptor)
        _verify_open_journal(
            descriptor,
            path=selected,
            key=key,
            checkpoint=checkpoint,
        )
        completed = True
    except BaseException as exc:
        primary = exc

    close_error: BaseException | None = None
    if descriptor is not None:
        _unlock(descriptor)
        try:
            os.close(descriptor)
        except BaseException as exc:
            close_error = exc
    try:
        os.close(parent_descriptor)
    except BaseException as exc:
        if close_error is None:
            close_error = exc

    if primary is not None:
        if target_created:
            state = (
                "outcome is ambiguous"
                if journal_bytes_synchronized
                else "failed before durable completion"
            )
            raise VerificationExecutionJournalV2Error(
                f"journal initialization {state}; the reserved target was "
                "preserved and requires independent inspection"
            ) from primary
        if isinstance(primary, VerificationExecutionJournalV2Error):
            raise primary
        if isinstance(primary, OSError):
            raise VerificationExecutionJournalV2Error(
                "journal could not be initialized durably"
            ) from primary
        raise primary
    if close_error is not None:
        raise VerificationExecutionJournalV2Error(
            "journal initialization completed but its descriptor-close outcome "
            "is ambiguous; the reserved target was preserved and requires "
            "independent inspection"
        ) from close_error
    if not completed or checkpoint is None:
        raise VerificationExecutionJournalV2Error(
            "journal initialization did not close its filesystem boundary safely"
        )
    return checkpoint


def _require_live_archive_binding(
    archive: object,
) -> tuple[str, str, str]:
    """Bridge lazily to the execution archive's same-process export seal."""

    try:
        from . import verification_execution_archive_v2 as archive_module
    except Exception as exc:
        raise VerificationExecutionJournalV2Error(
            "execution-evidence archive implementation is unavailable"
        ) from exc
    checker = getattr(
        archive_module,
        "require_live_exported_execution_evidence_archive_v2",
        None,
    )
    if not callable(checker):
        raise VerificationExecutionJournalV2Error(
            "execution-evidence archive live-export seal is not integrated"
        )
    try:
        checked = checker(archive)
    except Exception as exc:
        raise VerificationExecutionJournalV2Error(
            "journal append requires an exact live-exported execution-evidence archive"
        ) from exc
    expected_type = getattr(archive_module, "ExecutionEvidenceArchiveV2", None)
    if expected_type is None or type(checked) is not expected_type or checked is not archive:
        raise VerificationExecutionJournalV2Error(
            "archive live-export checker returned another object or generation"
        )
    try:
        archive_digest = _digest(checked.archive_digest, "live archive digest")
        manifest_digest = _digest(
            checked.manifest.manifest_digest, "live archive manifest digest"
        )
        reviewer_digest = _digest(
            checked.manifest.reviewer_implementation_digest,
            "live archive reviewer implementation digest",
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationExecutionJournalV2Error(
            "live archive omits its exact journal binding"
        ) from exc
    try:
        rechecked = checker(archive)
        repeated_binding = (
            rechecked.archive_digest,
            rechecked.manifest.manifest_digest,
            rechecked.manifest.reviewer_implementation_digest,
        )
    except Exception as exc:
        raise VerificationExecutionJournalV2Error(
            "live archive changed while its journal binding was captured"
        ) from exc
    if rechecked is not archive or repeated_binding != (
        archive_digest,
        manifest_digest,
        reviewer_digest,
    ):
        raise VerificationExecutionJournalV2Error(
            "live archive changed while its journal binding was captured"
        )
    return archive_digest, manifest_digest, reviewer_digest


def _new_entry(
    *,
    key: bytes,
    journal_id: str,
    sequence: int,
    previous_chain_digest: str,
    archive_digest: str,
    manifest_digest: str,
    reviewer_implementation_digest: str,
) -> ExecutionEvidenceJournalEntryV2:
    identity = {
        "schema_version": SCHEMA_VERSION,
        "record_type": EXECUTION_EVIDENCE_JOURNAL_V2_ENTRY_RECORD_TYPE,
        "format_profile": EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE,
        "journal_id": journal_id,
        "sequence": sequence,
        "previous_chain_digest": previous_chain_digest,
        "archive_digest": archive_digest,
        "manifest_digest": manifest_digest,
        "reviewer_implementation_digest": reviewer_implementation_digest,
    }
    entry_digest = sha256_digest(canonical_json_bytes(identity))
    authenticated = {**identity, "entry_digest": entry_digest}
    return ExecutionEvidenceJournalEntryV2(
        journal_id=journal_id,
        sequence=sequence,
        previous_chain_digest=previous_chain_digest,
        archive_digest=archive_digest,
        manifest_digest=manifest_digest,
        reviewer_implementation_digest=reviewer_implementation_digest,
        entry_digest=entry_digest,
        authentication_tag=_mac(
            _derived_journal_key(key, journal_id),
            _ENTRY_AUTHENTICATION_DOMAIN,
            canonical_json_bytes(authenticated),
        ),
    )


def append_execution_evidence_archive_to_journal_v2(
    path: Path,
    archive: object,
    *,
    authentication_key: bytes,
    expected_checkpoint: ExecutionEvidenceJournalCheckpointV2,
) -> ExecutionEvidenceJournalCheckpointV2:
    """Durably append one exact live-exported archive commitment.

    The call fails closed unless ``expected_checkpoint`` authenticates and
    describes every current journal byte.  The archive module is imported
    lazily and must confirm the exact same-process live-export object, so a
    parsed or structurally fabricated archive cannot be committed.
    """

    key = _authentication_key(authentication_key)
    checkpoint = _require_authenticated_checkpoint(expected_checkpoint, key)
    archive_digest, manifest_digest, reviewer_digest = _require_live_archive_binding(
        archive
    )
    selected, name, parent_descriptor, parent_identity, descriptor = (
        _open_existing_journal(path, writable=True)
    )
    try:
        header, bindings, before = _verify_open_journal(
            descriptor,
            path=selected,
            key=key,
            checkpoint=checkpoint,
        )
        _require_leaf_identity(
            parent_descriptor,
            name,
            descriptor,
            expected_size=before.st_size,
        )
        if archive_digest in bindings:
            raise VerificationExecutionJournalV2Error(
                "execution-evidence archive is already committed"
            )
        if checkpoint.sequence >= MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES:
            raise VerificationExecutionJournalV2Error(
                "journal has reached its hard entry-count boundary"
            )
        entry = _new_entry(
            key=key,
            journal_id=header.journal_id,
            sequence=checkpoint.sequence + 1,
            previous_chain_digest=checkpoint.chain_digest,
            archive_digest=archive_digest,
            manifest_digest=manifest_digest,
            reviewer_implementation_digest=reviewer_digest,
        )
        entry_bytes = canonical_json_bytes(entry.to_dict()) + b"\n"
        if len(entry_bytes) - 1 > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES:
            raise VerificationExecutionJournalV2Error(
                "journal entry exceeds its record boundary"
            )
        new_size = before.st_size + len(entry_bytes)
        if new_size > MAX_EXECUTION_EVIDENCE_JOURNAL_V2_BYTES:
            raise VerificationExecutionJournalV2Error(
                "journal append exceeds its hard byte boundary"
            )
        try:
            os.lseek(descriptor, 0, os.SEEK_END)
        except OSError as exc:
            raise VerificationExecutionJournalV2Error(
                "journal append position is unavailable"
            ) from exc
        _write_all(descriptor, entry_bytes)
        try:
            durable_sync_v2(descriptor)
        except OSError as exc:
            raise VerificationExecutionJournalV2Error(
                "journal append could not be synchronized"
            ) from exc
        new_checkpoint = _checkpoint_from_values(
            key=key,
            journal_id=header.journal_id,
            header_digest=header.header_digest,
            sequence=entry.sequence,
            chain_digest=entry.entry_digest,
            journal_size_bytes=new_size,
        )
        _require_leaf_identity(
            parent_descriptor,
            name,
            descriptor,
            expected_size=new_size,
        )
        _require_parent_path_identity(selected, parent_descriptor, parent_identity)
        try:
            durable_sync_v2(parent_descriptor)
        except OSError as exc:
            raise VerificationExecutionJournalV2Error(
                "journal parent update could not be synchronized"
            ) from exc
        # Re-read the complete bounded chain before releasing the writer lock.
        _verify_open_journal(
            descriptor,
            path=selected,
            key=key,
            checkpoint=new_checkpoint,
        )
        _require_leaf_identity(
            parent_descriptor,
            name,
            descriptor,
            expected_size=new_size,
        )
        return new_checkpoint
    except VerificationExecutionJournalV2Error:
        raise
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal append failed at its filesystem boundary"
        ) from exc
    finally:
        _unlock(descriptor)
        close_error = _close_journal_descriptors(descriptor, parent_descriptor)
        if close_error is not None and sys.exception() is None:
            raise VerificationExecutionJournalV2Error(
                "journal append completed but descriptor cleanup failed; its "
                "durable outcome requires forward recovery"
            ) from close_error


_TRUSTED_STATE_FACTORY_TOKEN = object()


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class TrustedExecutionEvidenceJournalStateV2:
    """Process-sealed archive membership from one exact trusted checkpoint."""

    journal_path: str
    journal_id: str
    header_digest: str
    checkpoint_digest: str
    sequence: int
    chain_digest: str
    journal_size_bytes: int
    journal_device: int
    journal_inode: int
    authority_effect: str
    _bindings: Mapping[str, ExecutionEvidenceJournalBindingV2]

    def __init__(
        self,
        *,
        _factory_token: object,
        journal_path: str,
        journal_id: str,
        header_digest: str,
        checkpoint_digest: str,
        sequence: int,
        chain_digest: str,
        journal_size_bytes: int,
        journal_device: int,
        journal_inode: int,
        bindings: Mapping[str, ExecutionEvidenceJournalBindingV2],
    ) -> None:
        if _factory_token is not _TRUSTED_STATE_FACTORY_TOKEN:
            raise TypeError(
                "TrustedExecutionEvidenceJournalStateV2 requires exact journal verification"
            )
        object.__setattr__(self, "journal_path", journal_path)
        object.__setattr__(self, "journal_id", journal_id)
        object.__setattr__(self, "header_digest", header_digest)
        object.__setattr__(self, "checkpoint_digest", checkpoint_digest)
        object.__setattr__(self, "sequence", sequence)
        object.__setattr__(self, "chain_digest", chain_digest)
        object.__setattr__(self, "journal_size_bytes", journal_size_bytes)
        object.__setattr__(self, "journal_device", journal_device)
        object.__setattr__(self, "journal_inode", journal_inode)
        object.__setattr__(
            self,
            "authority_effect",
            EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
        )
        object.__setattr__(self, "_bindings", MappingProxyType(dict(bindings)))

    def _require(self) -> "TrustedExecutionEvidenceJournalStateV2":
        return require_trusted_execution_evidence_journal_state_v2(self)

    @property
    def archive_digests(self) -> tuple[str, ...]:
        checked = self._require()
        return tuple(checked._bindings)

    def contains_archive_digest(self, archive_digest: str) -> bool:
        checked = self._require()
        digest = _digest(archive_digest, "archive membership digest")
        return digest in checked._bindings

    def binding_for_archive_digest(
        self, archive_digest: str
    ) -> ExecutionEvidenceJournalBindingV2 | None:
        checked = self._require()
        digest = _digest(archive_digest, "archive membership digest")
        return checked._bindings.get(digest)

    def require_archive_binding(
        self,
        *,
        archive_digest: str,
        manifest_digest: str,
        reviewer_implementation_digest: str,
    ) -> ExecutionEvidenceJournalBindingV2:
        checked = self._require()
        archive = _digest(archive_digest, "required archive digest")
        manifest = _digest(manifest_digest, "required manifest digest")
        reviewer = _digest(
            reviewer_implementation_digest,
            "required reviewer implementation digest",
        )
        binding = checked._bindings.get(archive)
        if binding is None:
            raise VerificationExecutionJournalV2Error(
                "archive is absent from the trusted execution-evidence journal"
            )
        if (
            binding.manifest_digest != manifest
            or binding.reviewer_implementation_digest != reviewer
        ):
            raise VerificationExecutionJournalV2Error(
                "trusted journal binding names another manifest or reviewer"
            )
        return binding


@dataclass(frozen=True, slots=True)
class _TrustedStateSeal:
    reference: weakref.ReferenceType[TrustedExecutionEvidenceJournalStateV2]
    scalar_identity: tuple[object, ...]
    mapping_identity: int
    keys: tuple[str, ...]
    binding_identities: tuple[int, ...]
    binding_values: tuple[tuple[object, ...], ...]


_TRUSTED_STATE_LOCK = threading.Lock()
_TRUSTED_STATES: dict[int, _TrustedStateSeal] = {}


def _trusted_state_scalar_identity(
    value: TrustedExecutionEvidenceJournalStateV2,
) -> tuple[object, ...]:
    return (
        value.journal_path,
        value.journal_id,
        value.header_digest,
        value.checkpoint_digest,
        value.sequence,
        value.chain_digest,
        value.journal_size_bytes,
        value.journal_device,
        value.journal_inode,
        value.authority_effect,
    )


def _register_trusted_state(
    value: TrustedExecutionEvidenceJournalStateV2,
) -> TrustedExecutionEvidenceJournalStateV2:
    identity = id(value)
    mapping = value._bindings
    keys = tuple(mapping)

    def discard(
        reference: weakref.ReferenceType[TrustedExecutionEvidenceJournalStateV2],
    ) -> None:
        with _TRUSTED_STATE_LOCK:
            current = _TRUSTED_STATES.get(identity)
            if current is not None and current.reference is reference:
                del _TRUSTED_STATES[identity]

    reference = weakref.ref(value, discard)
    seal = _TrustedStateSeal(
        reference=reference,
        scalar_identity=_trusted_state_scalar_identity(value),
        mapping_identity=id(mapping),
        keys=keys,
        binding_identities=tuple(id(mapping[key]) for key in keys),
        binding_values=tuple(mapping[key].identity_tuple() for key in keys),
    )
    with _TRUSTED_STATE_LOCK:
        existing = _TRUSTED_STATES.get(identity)
        if existing is not None and existing.reference() is not None:
            raise VerificationExecutionJournalV2Error(
                "trusted journal-state identity collision"
            )
        _TRUSTED_STATES[identity] = seal
    return value


def require_trusted_execution_evidence_journal_state_v2(
    value: object,
) -> TrustedExecutionEvidenceJournalStateV2:
    """Require the exact, unmodified state issued by complete log verification."""

    if type(value) is not TrustedExecutionEvidenceJournalStateV2:
        raise VerificationExecutionJournalV2Error(
            "trusted execution-evidence journal state has the wrong generation"
        )
    with _TRUSTED_STATE_LOCK:
        seal = _TRUSTED_STATES.get(id(value))
    if seal is None or seal.reference() is not value:
        raise VerificationExecutionJournalV2Error(
            "journal state was not issued by exact authenticated verification"
        )
    try:
        mapping = value._bindings
        keys = tuple(mapping)
        scalar = _trusted_state_scalar_identity(value)
        binding_ids = tuple(id(mapping[key]) for key in keys)
        binding_values = tuple(mapping[key].identity_tuple() for key in keys)
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationExecutionJournalV2Error(
            "trusted journal state is structurally forged or mutated"
        ) from exc
    if (
        scalar != seal.scalar_identity
        or value.authority_effect != EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT
        or id(mapping) != seal.mapping_identity
        or keys != seal.keys
        or binding_ids != seal.binding_identities
        or binding_values != seal.binding_values
    ):
        raise VerificationExecutionJournalV2Error(
            "trusted execution-evidence journal state was mutated"
        )
    return value


def _issue_trusted_state(
    *,
    selected: Path,
    header: ExecutionEvidenceJournalHeaderV2,
    checkpoint: ExecutionEvidenceJournalCheckpointV2,
    metadata: os.stat_result,
    bindings: Mapping[str, ExecutionEvidenceJournalBindingV2],
) -> TrustedExecutionEvidenceJournalStateV2:
    state = TrustedExecutionEvidenceJournalStateV2(
        _factory_token=_TRUSTED_STATE_FACTORY_TOKEN,
        journal_path=selected.as_posix(),
        journal_id=header.journal_id,
        header_digest=header.header_digest,
        checkpoint_digest=checkpoint.checkpoint_digest,
        sequence=checkpoint.sequence,
        chain_digest=checkpoint.chain_digest,
        journal_size_bytes=checkpoint.journal_size_bytes,
        journal_device=metadata.st_dev,
        journal_inode=metadata.st_ino,
        bindings=bindings,
    )
    return _register_trusted_state(state)


def verify_execution_evidence_journal_v2(
    path: Path,
    *,
    authentication_key: bytes,
    trusted_checkpoint: ExecutionEvidenceJournalCheckpointV2,
) -> TrustedExecutionEvidenceJournalStateV2:
    """Verify an exact log against an externally trusted latest checkpoint.

    The caller, not this module, is responsible for establishing that
    ``trusted_checkpoint`` is the newest checkpoint.  Its HMAC detects mutation;
    independent storage or an equivalent monotonic mechanism detects rollback.
    """

    key = _authentication_key(authentication_key)
    checkpoint = _require_authenticated_checkpoint(trusted_checkpoint, key)
    selected, name, parent_descriptor, parent_identity, descriptor = (
        _open_existing_journal(path, writable=False)
    )
    try:
        header, bindings, metadata = _verify_open_journal(
            descriptor,
            path=selected,
            key=key,
            checkpoint=checkpoint,
        )
        _require_leaf_identity(
            parent_descriptor,
            name,
            descriptor,
            expected_size=checkpoint.journal_size_bytes,
        )
        _require_parent_path_identity(selected, parent_descriptor, parent_identity)
        return _issue_trusted_state(
            selected=selected,
            header=header,
            checkpoint=checkpoint,
            metadata=metadata,
            bindings=bindings,
        )
    except VerificationExecutionJournalV2Error:
        raise
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal verification failed at its filesystem boundary"
        ) from exc
    finally:
        _unlock(descriptor)
        close_error = _close_journal_descriptors(descriptor, parent_descriptor)
        if close_error is not None and sys.exception() is None:
            raise VerificationExecutionJournalV2Error(
                "journal verification descriptor cleanup failed"
            ) from close_error


def recover_execution_evidence_journal_v2(
    path: Path,
    *,
    authentication_key: bytes,
    last_trusted_checkpoint: ExecutionEvidenceJournalCheckpointV2,
) -> tuple[
    ExecutionEvidenceJournalCheckpointV2,
    TrustedExecutionEvidenceJournalStateV2,
]:
    """Advance a retained checkpoint across a complete authenticated tail.

    This is the explicit recovery path for a crash after journal bytes reached
    the file but before the caller durably retained the checkpoint returned by
    append.  The old checkpoint must authenticate and end at an exact record
    boundary.  Every later record is then canonicalized, chain-checked, and
    HMAC-authenticated through EOF under an exclusive lock.  The complete file
    and its parent are synchronized before a new checkpoint and process-sealed
    membership state are issued.

    A truncated, partial, noncanonical, reordered, duplicate, or unauthenticated
    tail is never discarded or trusted by this call; recovery fails closed.
    The returned checkpoint must again be retained outside the journal's
    rollback domain before it is treated as the newest checkpoint.
    """

    key = _authentication_key(authentication_key)
    old_checkpoint = _require_authenticated_checkpoint(
        last_trusted_checkpoint, key
    )
    selected, name, parent_descriptor, parent_identity, descriptor = (
        _open_existing_journal(path, writable=True)
    )
    try:
        scan = _scan_open_journal(
            descriptor,
            path=selected,
            key=key,
            checkpoint=old_checkpoint,
            allow_authenticated_extension=True,
        )
        _require_leaf_identity(
            parent_descriptor,
            name,
            descriptor,
            expected_size=scan.metadata.st_size,
        )
        _require_parent_path_identity(selected, parent_descriptor, parent_identity)
        try:
            durable_sync_v2(descriptor)
            durable_sync_v2(parent_descriptor)
        except OSError as exc:
            raise VerificationExecutionJournalV2Error(
                "recovered journal tail could not be synchronized"
            ) from exc
        newest_checkpoint = _checkpoint_from_values(
            key=key,
            journal_id=scan.header.journal_id,
            header_digest=scan.header.header_digest,
            sequence=scan.final_sequence,
            chain_digest=scan.final_chain_digest,
            journal_size_bytes=scan.metadata.st_size,
        )
        # A second exact pass proves that synchronization and checkpoint
        # construction did not race an uncooperative pathname mutation.
        header, bindings, metadata = _verify_open_journal(
            descriptor,
            path=selected,
            key=key,
            checkpoint=newest_checkpoint,
        )
        _require_leaf_identity(
            parent_descriptor,
            name,
            descriptor,
            expected_size=newest_checkpoint.journal_size_bytes,
        )
        _require_parent_path_identity(selected, parent_descriptor, parent_identity)
        state = _issue_trusted_state(
            selected=selected,
            header=header,
            checkpoint=newest_checkpoint,
            metadata=metadata,
            bindings=bindings,
        )
        return newest_checkpoint, state
    except VerificationExecutionJournalV2Error:
        raise
    except OSError as exc:
        raise VerificationExecutionJournalV2Error(
            "journal forward recovery failed at its filesystem boundary"
        ) from exc
    finally:
        _unlock(descriptor)
        close_error = _close_journal_descriptors(descriptor, parent_descriptor)
        if close_error is not None and sys.exception() is None:
            raise VerificationExecutionJournalV2Error(
                "journal recovery completed but descriptor cleanup failed; its "
                "durable outcome requires independent verification"
            ) from close_error


__all__ = [
    "EXECUTION_EVIDENCE_JOURNAL_V2_APPEND_PRECONDITION",
    "EXECUTION_EVIDENCE_JOURNAL_V2_AUTHENTICATION_ALGORITHM",
    "EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT",
    "EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_RECORD_TYPE",
    "EXECUTION_EVIDENCE_JOURNAL_V2_ENTRY_RECORD_TYPE",
    "EXECUTION_EVIDENCE_JOURNAL_V2_FORMAT_PROFILE",
    "EXECUTION_EVIDENCE_JOURNAL_V2_HEADER_RECORD_TYPE",
    "EXECUTION_EVIDENCE_JOURNAL_V2_MAGIC",
    "EXECUTION_EVIDENCE_JOURNAL_V2_SINGLE_WRITER_ROLE",
    "ExecutionEvidenceJournalBindingV2",
    "ExecutionEvidenceJournalCheckpointV2",
    "ExecutionEvidenceJournalEntryV2",
    "ExecutionEvidenceJournalHeaderV2",
    "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_BYTES",
    "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_BYTES",
    "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES",
    "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_JSON_DEPTH",
    "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_KEY_BYTES",
    "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES",
    "MIN_EXECUTION_EVIDENCE_JOURNAL_V2_KEY_BYTES",
    "TrustedExecutionEvidenceJournalStateV2",
    "VerificationExecutionJournalV2Error",
    "append_execution_evidence_archive_to_journal_v2",
    "create_execution_evidence_journal_v2",
    "parse_execution_evidence_journal_checkpoint_v2",
    "recover_execution_evidence_journal_v2",
    "require_trusted_execution_evidence_journal_state_v2",
    "serialize_execution_evidence_journal_checkpoint_v2",
    "verify_execution_evidence_journal_v2",
]
