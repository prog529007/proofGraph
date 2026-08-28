"""Authenticated complete-replacement trust state for the V3 verifier.

Authority records remain authority-inert.  This module authenticates one
*complete* external selection of currently enabled approvals, their cumulative
enable/disable lifecycles, and trusted revocations.  The
selection is committed by a detached HMAC-authenticated checkpoint.  Only exact
verification of canonical snapshot bytes against that checkpoint emits the
process-local :class:`TrustedVerifierAuthorityStateV3` capability.

The checkpoint is deliberately detached.  Its HMAC proves integrity, not that
it is the latest checkpoint.  Rollback is detectable only when the operator
retains the newest checkpoint outside the snapshot store's rollback domain (or
uses an equivalent monotonic external mechanism).  Supplying an old snapshot
together with its old authentic checkpoint is outside what these bytes alone
can detect.

HMAC is symmetric: it authenticates the trusted coordinator's shared-key
domain and provides process-local integrity, not an independent signer
identity or cryptographic separation between author and verifier.  The
baseline therefore requires bootstrap to keep the key only in the trusted
single-writer coordinator.  It must never enter a worker, guest, transport,
request, authority record, snapshot store, or evidence archive.  Any process
that possesses the key has authoring-equivalent power.  An asymmetric external
authority or HSM-backed monotonic signer is the high-assurance mechanism when
operator/controller role separation is required.

The mutable store in this module adds process-local transition checks: sequence
numbers must advance exactly once, predecessor digests must link, approval
lifecycles and revocations are cumulative, disabled approvals cannot be
re-enabled, linked states must remain in one privately committed key-derived
authentication domain, and a live lease is checked against internally observed
non-regressing UTC.  Those checks
do not replace the independently retained latest checkpoint across process
restart.

No API derives trust from authority records, directories, or snapshot files.
There is intentionally no public function that turns naked digest sets into a
trusted capability.

The verification APIs accept exact immutable bytes and perform no pathname or
filesystem I/O.  Safe, race-free acquisition of the externally retained latest
checkpoint (including its storage durability and rollback domain) is therefore
an explicit deployment responsibility, not a property inferred from a file
mode, directory listing, or successful parse.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import threading
from typing import Any, Final
import weakref

from .canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError


VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE: Final = (
    "proofgraph.verifier-authority-state/3"
)
VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE: Final = (
    "proofgraph.verifier-authority-state-checkpoint/3"
)
VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE: Final = (
    "proofgraph.verifier-authority-state-format/3"
)
VERIFIER_AUTHORITY_STATE_V3_SEMANTICS: Final = "complete-replacement"
VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM: Final = "hmac-sha256"
VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT: Final = (
    "external-verifier-authority-selection"
)
VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT: Final = (
    "independently-retained-latest-checkpoint"
)

MAX_VERIFIER_AUTHORITY_STATE_V3_BYTES: Final = 2 * 1024 * 1024
MAX_VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_BYTES: Final = 8 * 1024
MAX_VERIFIER_AUTHORITY_STATE_V3_DIGESTS_PER_SET: Final = 4096
MAX_VERIFIER_AUTHORITY_STATE_V3_JSON_ITEMS: Final = 30_000
MAX_VERIFIER_AUTHORITY_STATE_V3_JSON_DEPTH: Final = 10
MAX_VERIFIER_AUTHORITY_STATE_V3_LEASE_SECONDS: Final = 24 * 60 * 60
MIN_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES: Final = 32
MAX_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES: Final = 4096

_UINT63_MAX: Final = (1 << 63) - 1
_AUTHORITY_ID_RE: Final = re.compile(r"\A[0-9a-f]{64}\Z")
_TIMESTAMP_RE: Final = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_AUTHENTICATION_TAG_RE: Final = re.compile(r"\Ahmac-sha256:[0-9a-f]{64}\Z")
_CHECKPOINT_KEY_DOMAIN: Final = (
    b"proofgraph.verifier-authority-state-checkpoint-key/3\x00"
)
_CHECKPOINT_AUTHENTICATION_DOMAIN: Final = (
    b"proofgraph.verifier-authority-state-checkpoint/3\x00"
)
_TRUSTED_AUTHENTICATION_DOMAIN_COMMITMENT: Final = (
    b"proofgraph.verifier-authority-state-authentication-domain/3\x00"
)


class VerificationAuthorityStateV3Error(IntegrityError):
    """The authority-state snapshot, checkpoint, seal, or transition is unsafe."""


def _require_exact_keys(
    value: dict[str, Any], expected: frozenset[str], label: str
) -> None:
    observed = frozenset(value)
    if observed != expected:
        missing = sorted(expected.difference(observed))
        extra = sorted(observed.difference(expected))
        detail: list[str] = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if extra:
            detail.append("unknown " + ", ".join(extra))
        raise VerificationAuthorityStateV3Error(
            f"{label} fields are not exact: {'; '.join(detail)}"
        )


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise VerificationAuthorityStateV3Error(
            f"{label} must be a canonical SHA-256 digest"
        ) from exc


def _authority_id(value: object) -> str:
    if (
        type(value) is not str
        or _AUTHORITY_ID_RE.fullmatch(value) is None
        or value == "0" * 64
    ):
        raise VerificationAuthorityStateV3Error(
            "authority_id must be 64 lowercase hexadecimal characters and nonzero"
        )
    return value


def _sequence(value: object, label: str = "authority-state sequence") -> int:
    if type(value) is not int or not 0 <= value <= _UINT63_MAX:
        raise VerificationAuthorityStateV3Error(
            f"{label} must be a nonnegative signed-63-bit integer"
        )
    return value


def _parse_timestamp(value: object, label: str) -> datetime:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise VerificationAuthorityStateV3Error(
            f"{label} must be a canonical RFC 3339 UTC timestamp ending in Z"
        )
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise VerificationAuthorityStateV3Error(
            f"{label} is not a valid UTC timestamp"
        ) from exc
    if parsed.tzinfo != timezone.utc:
        raise VerificationAuthorityStateV3Error(f"{label} must use UTC")
    return parsed


def _canonical_timestamp(value: datetime) -> str:
    if type(value) is not datetime or value.tzinfo != timezone.utc:
        raise VerificationAuthorityStateV3Error(
            "internally observed authority time must be an exact UTC datetime"
        )
    timespec = "microseconds" if value.microsecond else "seconds"
    return value.isoformat(timespec=timespec).removesuffix("+00:00") + "Z"


def _digest_tuple(value: object, label: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise VerificationAuthorityStateV3Error(
            f"{label} must be an immutable digest array"
        )
    if len(value) > MAX_VERIFIER_AUTHORITY_STATE_V3_DIGESTS_PER_SET:
        raise VerificationAuthorityStateV3Error(
            f"{label} exceeds its digest-count boundary"
        )
    try:
        canonical = tuple(sorted(set(value)))
    except (TypeError, ValueError) as exc:
        raise VerificationAuthorityStateV3Error(
            f"{label} contains a non-canonical digest value"
        ) from exc
    if canonical != value:
        raise VerificationAuthorityStateV3Error(
            f"{label} must be sorted and contain no duplicates"
        )
    for item in value:
        _digest(item, label)
    return value


def _authentication_key(value: object) -> bytes:
    if (
        type(value) is not bytes
        or not MIN_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES
        <= len(value)
        <= MAX_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES
    ):
        raise VerificationAuthorityStateV3Error(
            "authority-state authentication key must be exact bounded bytes "
            "containing at least 256 bits"
        )
    return value


def _authentication_tag(value: object) -> str:
    if type(value) is not str or _AUTHENTICATION_TAG_RE.fullmatch(value) is None:
        raise VerificationAuthorityStateV3Error(
            "authority-state checkpoint authentication tag is not canonical"
        )
    return value


def _derived_checkpoint_key(key: bytes, authority_id: str) -> bytes:
    return hmac.new(
        key,
        _CHECKPOINT_KEY_DOMAIN + authority_id.encode("ascii"),
        hashlib.sha256,
    ).digest()


def _checkpoint_mac(key: bytes, authority_id: str, payload: bytes) -> str:
    digest = hmac.new(
        _derived_checkpoint_key(key, authority_id),
        _CHECKPOINT_AUTHENTICATION_DOMAIN + payload,
        hashlib.sha256,
    ).hexdigest()
    return f"hmac-sha256:{digest}"


def _authentication_domain_digest(key: bytes, authority_id: str) -> str:
    """Commit privately to the exact key-derived authority domain."""

    return sha256_digest(
        _TRUSTED_AUTHENTICATION_DOMAIN_COMMITMENT
        + _derived_checkpoint_key(key, authority_id)
    )


def _duplicate_rejecting_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate authority-state JSON key")
        result[key] = value
    return result


def _bounded_integer(value: str) -> int:
    digits = value.removeprefix("-")
    if not digits or len(digits) > 19:
        raise ValueError("authority-state integer exceeds its digit boundary")
    parsed = int(value)
    if not -(2**63) <= parsed <= 2**63 - 1:
        raise ValueError("authority-state integer exceeds signed 64-bit range")
    return parsed


def _reject_float(value: str) -> float:
    raise ValueError(f"authority-state JSON cannot contain float {value!r}")


def _reject_constant(value: str) -> None:
    raise ValueError(f"authority-state JSON constant is invalid: {value!r}")


def _require_raw_json_bounds(payload: bytes, *, maximum_bytes: int, label: str) -> None:
    if type(payload) is not bytes or not payload or len(payload) > maximum_bytes:
        raise VerificationAuthorityStateV3Error(
            f"{label} bytes are absent or exceed the hard boundary"
        )
    depth = 0
    tokens = 0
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
            tokens += 1
            if depth > MAX_VERIFIER_AUTHORITY_STATE_V3_JSON_DEPTH + 1:
                raise VerificationAuthorityStateV3Error(
                    f"{label} JSON exceeds its depth boundary"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise VerificationAuthorityStateV3Error(
                    f"{label} JSON has invalid structural order"
                )
        elif byte in (0x3A, 0x2C):
            tokens += 1
        if tokens > 2 * MAX_VERIFIER_AUTHORITY_STATE_V3_JSON_ITEMS:
            raise VerificationAuthorityStateV3Error(
                f"{label} JSON exceeds its structural boundary"
            )
    if in_string or depth != 0:
        raise VerificationAuthorityStateV3Error(
            f"{label} JSON has an incomplete structure"
        )


def _require_decoded_json_bounds(value: object, label: str) -> None:
    items = 0

    def visit(current: object, depth: int) -> None:
        nonlocal items
        if depth > MAX_VERIFIER_AUTHORITY_STATE_V3_JSON_DEPTH:
            raise VerificationAuthorityStateV3Error(
                f"{label} JSON exceeds its depth boundary"
            )
        items += 1
        if items > MAX_VERIFIER_AUTHORITY_STATE_V3_JSON_ITEMS:
            raise VerificationAuthorityStateV3Error(
                f"{label} JSON exceeds its item boundary"
            )
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str:
                    raise VerificationAuthorityStateV3Error(
                        f"{label} JSON contains a non-string key"
                    )
                visit(item, depth + 1)
        elif type(current) is list:
            for item in current:
                visit(item, depth + 1)
        elif current is not None and type(current) not in (str, int, bool):
            raise VerificationAuthorityStateV3Error(
                f"{label} JSON contains an unsupported scalar"
            )

    visit(value, 0)


def _decode_canonical_object(
    payload: bytes, *, maximum_bytes: int, label: str
) -> dict[str, Any]:
    _require_raw_json_bounds(payload, maximum_bytes=maximum_bytes, label=label)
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
        raise VerificationAuthorityStateV3Error(
            f"{label} is not strict UTF-8 JSON"
        ) from exc
    _require_decoded_json_bounds(decoded, label)
    if type(decoded) is not dict:
        raise VerificationAuthorityStateV3Error(
            f"{label} must be one canonical JSON object"
        )
    try:
        canonical = canonical_json_bytes(decoded)
    except Exception as exc:
        raise VerificationAuthorityStateV3Error(
            f"{label} cannot be represented canonically"
        ) from exc
    if canonical != payload:
        raise VerificationAuthorityStateV3Error(f"{label} is not canonical JSON")
    return decoded


_LIFECYCLE_FIELDS = frozenset(
    {"approval_digest", "enabled_at", "disabled_at"}
)
_SNAPSHOT_FIELDS = frozenset(
    {
        "schema_version",
        "record_type",
        "format_profile",
        "authority_id",
        "sequence",
        "previous_snapshot_digest",
        "issued_at",
        "valid_from",
        "valid_until",
        "state_semantics",
        "complete",
        "enabled_approval_digests",
        "approval_lifecycles",
        "trusted_revocation_digests",
        "authority_effect",
        "snapshot_digest",
    }
)


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierApprovalLifecycleV3:
    """One terminal enable/disable interval authored directly by authority state."""

    approval_digest: str
    enabled_at: str
    disabled_at: str | None = None

    def __post_init__(self) -> None:
        _digest(self.approval_digest, "approval lifecycle approval_digest")
        enabled = _parse_timestamp(
            self.enabled_at, "approval lifecycle enabled_at"
        )
        if self.disabled_at is not None:
            disabled = _parse_timestamp(
                self.disabled_at, "approval lifecycle disabled_at"
            )
            if disabled <= enabled:
                raise VerificationAuthorityStateV3Error(
                    "approval lifecycle requires enabled_at < disabled_at"
                )

    def to_dict(self) -> dict[str, object]:
        return {
            "approval_digest": self.approval_digest,
            "enabled_at": self.enabled_at,
            "disabled_at": self.disabled_at,
        }


def _approval_lifecycle_tuple(
    value: object,
    label: str,
) -> tuple[VerifierApprovalLifecycleV3, ...]:
    if type(value) is not tuple:
        raise VerificationAuthorityStateV3Error(
            f"{label} must be an immutable lifecycle array"
        )
    if len(value) > MAX_VERIFIER_AUTHORITY_STATE_V3_DIGESTS_PER_SET:
        raise VerificationAuthorityStateV3Error(
            f"{label} exceeds its lifecycle-count boundary"
        )
    if any(type(item) is not VerifierApprovalLifecycleV3 for item in value):
        raise VerificationAuthorityStateV3Error(
            f"{label} contains an inexact lifecycle"
        )
    digests = tuple(item.approval_digest for item in value)
    if digests != tuple(sorted(set(digests))):
        raise VerificationAuthorityStateV3Error(
            f"{label} must be approval-digest sorted without duplicates"
        )
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierAuthorityStateSnapshotV3:
    """Canonical but authority-inert complete replacement state."""

    authority_id: str
    sequence: int
    previous_snapshot_digest: str | None
    issued_at: str
    valid_from: str
    valid_until: str
    enabled_approval_digests: tuple[str, ...]
    approval_lifecycles: tuple[VerifierApprovalLifecycleV3, ...]
    trusted_revocation_digests: tuple[str, ...]
    snapshot_digest: str
    schema_version: int = SCHEMA_VERSION
    record_type: str = VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE
    format_profile: str = VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE
    state_semantics: str = VERIFIER_AUTHORITY_STATE_V3_SEMANTICS
    complete: bool = True
    authority_effect: str = VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT

    def __post_init__(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version != SCHEMA_VERSION
        ):
            raise VerificationAuthorityStateV3Error(
                "authority-state snapshot schema_version is invalid"
            )
        for value, expected, label in (
            (self.record_type, VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE, "record_type"),
            (
                self.format_profile,
                VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
                "format_profile",
            ),
            (
                self.state_semantics,
                VERIFIER_AUTHORITY_STATE_V3_SEMANTICS,
                "state_semantics",
            ),
            (
                self.authority_effect,
                VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT,
                "authority_effect",
            ),
        ):
            if type(value) is not str or value != expected:
                raise VerificationAuthorityStateV3Error(
                    f"authority-state snapshot {label} is invalid"
                )
        if self.complete is not True:
            raise VerificationAuthorityStateV3Error(
                "authority-state snapshot must declare complete replacement state"
            )
        _authority_id(self.authority_id)
        sequence = _sequence(self.sequence)
        if sequence == 0:
            if self.previous_snapshot_digest is not None:
                raise VerificationAuthorityStateV3Error(
                    "genesis authority state cannot name a predecessor"
                )
        else:
            _digest(
                self.previous_snapshot_digest,
                "authority-state previous_snapshot_digest",
            )
        issued = _parse_timestamp(self.issued_at, "authority-state issued_at")
        valid_from = _parse_timestamp(
            self.valid_from, "authority-state valid_from"
        )
        valid_until = _parse_timestamp(
            self.valid_until, "authority-state valid_until"
        )
        if not issued <= valid_from < valid_until:
            raise VerificationAuthorityStateV3Error(
                "authority state requires issued_at <= valid_from < valid_until"
            )
        if (
            valid_until - valid_from
        ).total_seconds() > MAX_VERIFIER_AUTHORITY_STATE_V3_LEASE_SECONDS:
            raise VerificationAuthorityStateV3Error(
                "authority-state live lease exceeds its hard duration boundary"
            )
        enabled = _digest_tuple(
            self.enabled_approval_digests,
            "authority-state enabled_approval_digests",
        )
        lifecycles = _approval_lifecycle_tuple(
            self.approval_lifecycles,
            "authority-state approval_lifecycles",
        )
        _digest_tuple(
            self.trusted_revocation_digests,
            "authority-state trusted_revocation_digests",
        )
        open_digests = tuple(
            item.approval_digest for item in lifecycles if item.disabled_at is None
        )
        if enabled != open_digests:
            raise VerificationAuthorityStateV3Error(
                "enabled approvals must exactly equal open approval lifecycles"
            )
        for lifecycle in lifecycles:
            lifecycle_enabled = _parse_timestamp(
                lifecycle.enabled_at,
                "approval lifecycle enabled_at",
            )
            if lifecycle_enabled > valid_from:
                raise VerificationAuthorityStateV3Error(
                    "approval lifecycle cannot start after snapshot valid_from"
                )
            if lifecycle.disabled_at is not None and _parse_timestamp(
                lifecycle.disabled_at,
                "approval lifecycle disabled_at",
            ) > valid_from:
                raise VerificationAuthorityStateV3Error(
                    "approval lifecycle cannot end after snapshot valid_from"
                )
            if sequence == 0 and (
                lifecycle.enabled_at != self.valid_from
                or lifecycle.disabled_at is not None
            ):
                raise VerificationAuthorityStateV3Error(
                    "genesis approval lifecycles must begin open at valid_from"
                )
        _digest(self.snapshot_digest, "authority-state snapshot_digest")
        if self.snapshot_digest != sha256_digest(
            canonical_json_bytes(self.identity_object())
        ):
            raise VerificationAuthorityStateV3Error(
                "authority-state snapshot digest does not match its complete content"
            )

    def identity_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_type": self.record_type,
            "format_profile": self.format_profile,
            "authority_id": self.authority_id,
            "sequence": self.sequence,
            "previous_snapshot_digest": self.previous_snapshot_digest,
            "issued_at": self.issued_at,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "state_semantics": self.state_semantics,
            "complete": self.complete,
            "enabled_approval_digests": list(self.enabled_approval_digests),
            "approval_lifecycles": [
                item.to_dict() for item in self.approval_lifecycles
            ],
            "trusted_revocation_digests": list(self.trusted_revocation_digests),
            "authority_effect": self.authority_effect,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.identity_object(), "snapshot_digest": self.snapshot_digest}


def parse_verifier_authority_state_snapshot_v3(
    snapshot_bytes: bytes,
) -> VerifierAuthorityStateSnapshotV3:
    """Strictly parse one authority-inert complete replacement snapshot."""

    value = _decode_canonical_object(
        snapshot_bytes,
        maximum_bytes=MAX_VERIFIER_AUTHORITY_STATE_V3_BYTES,
        label="verifier authority-state snapshot",
    )
    _require_exact_keys(value, _SNAPSHOT_FIELDS, "authority-state snapshot")
    for field in (
        "enabled_approval_digests",
        "approval_lifecycles",
        "trusted_revocation_digests",
    ):
        if type(value[field]) is not list:
            raise VerificationAuthorityStateV3Error(
                f"authority-state snapshot {field} must be a JSON array"
            )
    try:
        lifecycle_values = []
        for item in value["approval_lifecycles"]:
            if type(item) is not dict:
                raise VerificationAuthorityStateV3Error(
                    "authority-state approval lifecycle must be a JSON object"
                )
            _require_exact_keys(item, _LIFECYCLE_FIELDS, "approval lifecycle")
            lifecycle_values.append(
                VerifierApprovalLifecycleV3(
                    approval_digest=item["approval_digest"],
                    enabled_at=item["enabled_at"],
                    disabled_at=item["disabled_at"],
                )
            )
        snapshot = VerifierAuthorityStateSnapshotV3(
            authority_id=value["authority_id"],
            sequence=value["sequence"],
            previous_snapshot_digest=value["previous_snapshot_digest"],
            issued_at=value["issued_at"],
            valid_from=value["valid_from"],
            valid_until=value["valid_until"],
            enabled_approval_digests=tuple(value["enabled_approval_digests"]),
            approval_lifecycles=tuple(lifecycle_values),
            trusted_revocation_digests=tuple(
                value["trusted_revocation_digests"]
            ),
            snapshot_digest=value["snapshot_digest"],
            schema_version=value["schema_version"],
            record_type=value["record_type"],
            format_profile=value["format_profile"],
            state_semantics=value["state_semantics"],
            complete=value["complete"],
            authority_effect=value["authority_effect"],
        )
    except VerificationAuthorityStateV3Error:
        raise
    except (MemoryError, RecursionError, TypeError, ValueError) as exc:
        raise VerificationAuthorityStateV3Error(
            "authority-state snapshot is structurally invalid"
        ) from exc
    if canonical_json_bytes(snapshot.to_dict()) != snapshot_bytes:
        raise VerificationAuthorityStateV3Error(
            "authority-state snapshot does not round-trip exactly"
        )
    return snapshot


def serialize_verifier_authority_state_snapshot_v3(
    snapshot: VerifierAuthorityStateSnapshotV3,
) -> bytes:
    """Serialize one exact authority-inert snapshot; this grants no trust."""

    if type(snapshot) is not VerifierAuthorityStateSnapshotV3:
        raise VerificationAuthorityStateV3Error(
            "snapshot serializer requires an exact V3 authority-state snapshot"
        )
    try:
        payload = canonical_json_bytes(snapshot.to_dict())
        rebuilt = parse_verifier_authority_state_snapshot_v3(payload)
    except VerificationAuthorityStateV3Error:
        raise
    except Exception as exc:
        raise VerificationAuthorityStateV3Error(
            "authority-state snapshot cannot be serialized safely"
        ) from exc
    if rebuilt != snapshot or len(payload) > MAX_VERIFIER_AUTHORITY_STATE_V3_BYTES:
        raise VerificationAuthorityStateV3Error(
            "authority-state snapshot is mutated or exceeds its byte boundary"
        )
    return payload


_CHECKPOINT_FIELDS = frozenset(
    {
        "schema_version",
        "record_type",
        "format_profile",
        "authority_id",
        "sequence",
        "snapshot_digest",
        "authentication_algorithm",
        "rollback_requirement",
        "external_retention_required",
        "checkpoint_digest",
        "authentication_tag",
    }
)
_CHECKPOINT_FACTORY_TOKEN = object()


@dataclass(frozen=True, slots=True, init=False)
class VerifierAuthorityStateCheckpointV3:
    """Detached authenticated pointer to one exact complete snapshot.

    Authentication does not establish that this is the latest checkpoint.
    Freshness remains rooted in independent external retention.
    """

    authority_id: str
    sequence: int
    snapshot_digest: str
    checkpoint_digest: str
    authentication_tag: str
    schema_version: int
    record_type: str
    format_profile: str
    authentication_algorithm: str
    rollback_requirement: str
    external_retention_required: bool

    def __init__(
        self,
        *,
        _factory_token: object,
        authority_id: str,
        sequence: int,
        snapshot_digest: str,
        checkpoint_digest: str,
        authentication_tag: str,
        schema_version: int = SCHEMA_VERSION,
        record_type: str = VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE,
        format_profile: str = VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
        authentication_algorithm: str = (
            VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM
        ),
        rollback_requirement: str = VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT,
        external_retention_required: bool = True,
    ) -> None:
        if _factory_token is not _CHECKPOINT_FACTORY_TOKEN:
            raise TypeError(
                "VerifierAuthorityStateCheckpointV3 requires authenticated parsing"
            )
        for field, value in (
            ("authority_id", authority_id),
            ("sequence", sequence),
            ("snapshot_digest", snapshot_digest),
            ("checkpoint_digest", checkpoint_digest),
            ("authentication_tag", authentication_tag),
            ("schema_version", schema_version),
            ("record_type", record_type),
            ("format_profile", format_profile),
            ("authentication_algorithm", authentication_algorithm),
            ("rollback_requirement", rollback_requirement),
            ("external_retention_required", external_retention_required),
        ):
            object.__setattr__(self, field, value)
        self._validate_structure()

    def _validate_structure(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version != SCHEMA_VERSION
        ):
            raise VerificationAuthorityStateV3Error(
                "authority-state checkpoint schema_version is invalid"
            )
        for value, expected, label in (
            (
                self.record_type,
                VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE,
                "record_type",
            ),
            (
                self.format_profile,
                VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
                "format_profile",
            ),
            (
                self.authentication_algorithm,
                VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM,
                "authentication_algorithm",
            ),
            (
                self.rollback_requirement,
                VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT,
                "rollback_requirement",
            ),
        ):
            if type(value) is not str or value != expected:
                raise VerificationAuthorityStateV3Error(
                    f"authority-state checkpoint {label} is invalid"
                )
        if self.external_retention_required is not True:
            raise VerificationAuthorityStateV3Error(
                "authority-state checkpoint must require external retention"
            )
        _authority_id(self.authority_id)
        _sequence(self.sequence, "authority-state checkpoint sequence")
        _digest(self.snapshot_digest, "authority-state checkpoint snapshot_digest")
        _digest(self.checkpoint_digest, "authority-state checkpoint digest")
        _authentication_tag(self.authentication_tag)

    def identity_object(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_type": self.record_type,
            "format_profile": self.format_profile,
            "authority_id": self.authority_id,
            "sequence": self.sequence,
            "snapshot_digest": self.snapshot_digest,
            "authentication_algorithm": self.authentication_algorithm,
            "rollback_requirement": self.rollback_requirement,
            "external_retention_required": self.external_retention_required,
        }

    def authenticated_object(self) -> dict[str, Any]:
        return {**self.identity_object(), "checkpoint_digest": self.checkpoint_digest}

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.authenticated_object(),
            "authentication_tag": self.authentication_tag,
        }


def _require_authenticated_checkpoint(
    value: object, key: bytes
) -> VerifierAuthorityStateCheckpointV3:
    if type(value) is not VerifierAuthorityStateCheckpointV3:
        raise VerificationAuthorityStateV3Error(
            "trusted authority-state checkpoint has the wrong generation"
        )
    try:
        value._validate_structure()
        identity = value.identity_object()
        expected_digest = sha256_digest(canonical_json_bytes(identity))
        expected_tag = _checkpoint_mac(
            key,
            value.authority_id,
            canonical_json_bytes(
                {**identity, "checkpoint_digest": value.checkpoint_digest}
            ),
        )
    except VerificationAuthorityStateV3Error:
        raise
    except (AttributeError, MemoryError, RecursionError, TypeError, ValueError) as exc:
        raise VerificationAuthorityStateV3Error(
            "authority-state checkpoint is structurally forged or mutated"
        ) from exc
    if not hmac.compare_digest(value.checkpoint_digest, expected_digest):
        raise VerificationAuthorityStateV3Error(
            "authority-state checkpoint digest is invalid"
        )
    if not hmac.compare_digest(value.authentication_tag, expected_tag):
        raise VerificationAuthorityStateV3Error(
            "authority-state checkpoint authentication is invalid"
        )
    return value


def serialize_verifier_authority_state_checkpoint_v3(
    checkpoint: VerifierAuthorityStateCheckpointV3,
    *,
    authentication_key: bytes,
) -> bytes:
    """Serialize one detached checkpoint after exact HMAC re-authentication."""

    key = _authentication_key(authentication_key)
    checked = _require_authenticated_checkpoint(checkpoint, key)
    payload = canonical_json_bytes(checked.to_dict())
    if len(payload) > MAX_VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_BYTES:
        raise VerificationAuthorityStateV3Error(
            "authority-state checkpoint exceeds its byte boundary"
        )
    return payload


def parse_verifier_authority_state_checkpoint_v3(
    checkpoint_bytes: bytes,
    *,
    authentication_key: bytes,
) -> VerifierAuthorityStateCheckpointV3:
    """Strictly parse and authenticate an externally retained checkpoint."""

    key = _authentication_key(authentication_key)
    value = _decode_canonical_object(
        checkpoint_bytes,
        maximum_bytes=MAX_VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_BYTES,
        label="verifier authority-state checkpoint",
    )
    _require_exact_keys(value, _CHECKPOINT_FIELDS, "authority-state checkpoint")
    try:
        checkpoint = VerifierAuthorityStateCheckpointV3(
            _factory_token=_CHECKPOINT_FACTORY_TOKEN,
            authority_id=value["authority_id"],
            sequence=value["sequence"],
            snapshot_digest=value["snapshot_digest"],
            checkpoint_digest=value["checkpoint_digest"],
            authentication_tag=value["authentication_tag"],
            schema_version=value["schema_version"],
            record_type=value["record_type"],
            format_profile=value["format_profile"],
            authentication_algorithm=value["authentication_algorithm"],
            rollback_requirement=value["rollback_requirement"],
            external_retention_required=value["external_retention_required"],
        )
    except VerificationAuthorityStateV3Error:
        raise
    except (MemoryError, RecursionError, TypeError, ValueError) as exc:
        raise VerificationAuthorityStateV3Error(
            "authority-state checkpoint is structurally invalid"
        ) from exc
    return _require_authenticated_checkpoint(checkpoint, key)


_TRUSTED_STATE_FACTORY_TOKEN = object()


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class TrustedVerifierAuthorityStateV3:
    """Process-sealed state emitted only by snapshot/checkpoint verification."""

    authority_id: str
    sequence: int
    previous_snapshot_digest: str | None
    snapshot_digest: str
    checkpoint_digest: str
    issued_at: str
    valid_from: str
    valid_until: str
    state_semantics: str
    complete: bool
    authority_effect: str
    enabled_approval_digests: tuple[str, ...]
    approval_lifecycles: tuple[VerifierApprovalLifecycleV3, ...]
    trusted_revocation_digests: tuple[str, ...]

    def __init__(
        self,
        *,
        _factory_token: object,
        snapshot: VerifierAuthorityStateSnapshotV3,
        checkpoint: VerifierAuthorityStateCheckpointV3,
    ) -> None:
        if _factory_token is not _TRUSTED_STATE_FACTORY_TOKEN:
            raise TypeError(
                "TrustedVerifierAuthorityStateV3 requires authenticated verification"
            )
        for field, value in (
            ("authority_id", snapshot.authority_id),
            ("sequence", snapshot.sequence),
            ("previous_snapshot_digest", snapshot.previous_snapshot_digest),
            ("snapshot_digest", snapshot.snapshot_digest),
            ("checkpoint_digest", checkpoint.checkpoint_digest),
            ("issued_at", snapshot.issued_at),
            ("valid_from", snapshot.valid_from),
            ("valid_until", snapshot.valid_until),
            ("state_semantics", snapshot.state_semantics),
            ("complete", snapshot.complete),
            ("authority_effect", snapshot.authority_effect),
            ("enabled_approval_digests", snapshot.enabled_approval_digests),
            ("approval_lifecycles", snapshot.approval_lifecycles),
            ("trusted_revocation_digests", snapshot.trusted_revocation_digests),
        ):
            object.__setattr__(self, field, value)

    def _require(self) -> "TrustedVerifierAuthorityStateV3":
        return require_trusted_verifier_authority_state_v3(self)

    def enables_approval(self, approval_digest: str) -> bool:
        checked = self._require()
        return _digest(approval_digest, "approval membership digest") in (
            checked.enabled_approval_digests
        )

    def approval_enabled_at(self, approval_digest: str, timestamp: str) -> bool:
        """Return whether one approval was enabled at an exact historical time."""

        checked = self._require()
        selected = _digest(approval_digest, "historical approval digest")
        observed = _parse_timestamp(timestamp, "historical approval timestamp")
        for lifecycle in checked.approval_lifecycles:
            if lifecycle.approval_digest != selected:
                continue
            enabled = _parse_timestamp(
                lifecycle.enabled_at,
                "approval lifecycle enabled_at",
            )
            disabled = (
                None
                if lifecycle.disabled_at is None
                else _parse_timestamp(
                    lifecycle.disabled_at,
                    "approval lifecycle disabled_at",
                )
            )
            return enabled <= observed and (disabled is None or observed < disabled)
        return False

    def trusts_revocation(self, revocation_digest: str) -> bool:
        checked = self._require()
        return _digest(revocation_digest, "revocation membership digest") in (
            checked.trusted_revocation_digests
        )


@dataclass(frozen=True, slots=True)
class _TrustedStateSeal:
    reference: weakref.ReferenceType[TrustedVerifierAuthorityStateV3]
    authentication_domain_digest: str
    scalars: tuple[object, ...]
    tuple_identities: tuple[int, ...]
    tuple_values: tuple[tuple[str, ...], ...]
    lifecycle_identity: int
    lifecycle_item_identities: tuple[int, ...]
    lifecycle_values: tuple[tuple[str, str, str | None], ...]


_TRUSTED_STATE_LOCK = threading.Lock()
_TRUSTED_STATES: dict[int, _TrustedStateSeal] = {}


def _trusted_state_scalars(
    value: TrustedVerifierAuthorityStateV3,
) -> tuple[object, ...]:
    return (
        value.authority_id,
        value.sequence,
        value.previous_snapshot_digest,
        value.snapshot_digest,
        value.checkpoint_digest,
        value.issued_at,
        value.valid_from,
        value.valid_until,
        value.state_semantics,
        value.complete,
        value.authority_effect,
    )


def _trusted_state_tuples(
    value: TrustedVerifierAuthorityStateV3,
) -> tuple[tuple[str, ...], ...]:
    return (
        value.enabled_approval_digests,
        value.trusted_revocation_digests,
    )


def _trusted_state_lifecycle_values(
    value: TrustedVerifierAuthorityStateV3,
) -> tuple[tuple[str, str, str | None], ...]:
    return tuple(
        (item.approval_digest, item.enabled_at, item.disabled_at)
        for item in value.approval_lifecycles
    )


def _register_trusted_state(
    value: TrustedVerifierAuthorityStateV3,
    *,
    authentication_domain_digest: str,
) -> TrustedVerifierAuthorityStateV3:
    domain_digest = _digest(
        authentication_domain_digest,
        "trusted authority-state authentication domain",
    )
    identity = id(value)

    def discard(
        reference: weakref.ReferenceType[TrustedVerifierAuthorityStateV3],
    ) -> None:
        with _TRUSTED_STATE_LOCK:
            current = _TRUSTED_STATES.get(identity)
            if current is not None and current.reference is reference:
                del _TRUSTED_STATES[identity]

    reference = weakref.ref(value, discard)
    tuples = _trusted_state_tuples(value)
    seal = _TrustedStateSeal(
        reference=reference,
        authentication_domain_digest=domain_digest,
        scalars=_trusted_state_scalars(value),
        tuple_identities=tuple(id(item) for item in tuples),
        tuple_values=tuples,
        lifecycle_identity=id(value.approval_lifecycles),
        lifecycle_item_identities=tuple(
            id(item) for item in value.approval_lifecycles
        ),
        lifecycle_values=_trusted_state_lifecycle_values(value),
    )
    with _TRUSTED_STATE_LOCK:
        existing = _TRUSTED_STATES.get(identity)
        if existing is not None and existing.reference() is not None:
            raise VerificationAuthorityStateV3Error(
                "trusted authority-state identity collision"
            )
        _TRUSTED_STATES[identity] = seal
    return value


def _trusted_state_authentication_domain_digest(
    value: TrustedVerifierAuthorityStateV3,
) -> str:
    """Return the private authentication-domain commitment of trusted state."""

    checked = require_trusted_verifier_authority_state_v3(value)
    with _TRUSTED_STATE_LOCK:
        seal = _TRUSTED_STATES.get(id(checked))
        if seal is None or seal.reference() is not checked:
            raise VerificationAuthorityStateV3Error(
                "authority state lost its authentication-domain seal"
            )
        return seal.authentication_domain_digest


def require_trusted_verifier_authority_state_v3(
    value: object,
) -> TrustedVerifierAuthorityStateV3:
    """Require the exact unmodified state emitted by authenticated verification."""

    if type(value) is not TrustedVerifierAuthorityStateV3:
        raise VerificationAuthorityStateV3Error(
            "trusted verifier authority state has the wrong generation"
        )
    with _TRUSTED_STATE_LOCK:
        seal = _TRUSTED_STATES.get(id(value))
    if seal is None or seal.reference() is not value:
        raise VerificationAuthorityStateV3Error(
            "authority state was not issued by authenticated snapshot verification"
        )
    try:
        scalars = _trusted_state_scalars(value)
        tuples = _trusted_state_tuples(value)
        tuple_ids = tuple(id(item) for item in tuples)
        lifecycle_values = _trusted_state_lifecycle_values(value)
        lifecycle_identity = id(value.approval_lifecycles)
        lifecycle_item_identities = tuple(
            id(item) for item in value.approval_lifecycles
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationAuthorityStateV3Error(
            "trusted authority state is structurally forged or mutated"
        ) from exc
    if (
        scalars != seal.scalars
        or tuple_ids != seal.tuple_identities
        or tuples != seal.tuple_values
        or lifecycle_identity != seal.lifecycle_identity
        or lifecycle_item_identities != seal.lifecycle_item_identities
        or lifecycle_values != seal.lifecycle_values
        or value.state_semantics != VERIFIER_AUTHORITY_STATE_V3_SEMANTICS
        or value.complete is not True
        or value.authority_effect != VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT
    ):
        raise VerificationAuthorityStateV3Error(
            "trusted verifier authority state was mutated"
        )
    return value


def verify_verifier_authority_state_v3(
    snapshot_bytes: bytes,
    *,
    authentication_key: bytes,
    trusted_checkpoint: VerifierAuthorityStateCheckpointV3,
) -> TrustedVerifierAuthorityStateV3:
    """Authenticate complete state against an externally retained checkpoint.

    The caller must establish that ``trusted_checkpoint`` is the newest
    checkpoint for this authority domain.  This function authenticates it but
    cannot establish freshness if an old snapshot and its old authentic
    checkpoint are supplied together.
    """

    key = _authentication_key(authentication_key)
    checkpoint = _require_authenticated_checkpoint(trusted_checkpoint, key)
    snapshot = parse_verifier_authority_state_snapshot_v3(snapshot_bytes)
    if (
        snapshot.authority_id != checkpoint.authority_id
        or snapshot.sequence != checkpoint.sequence
        or snapshot.snapshot_digest != checkpoint.snapshot_digest
    ):
        raise VerificationAuthorityStateV3Error(
            "authority-state snapshot differs from the externally trusted checkpoint"
        )
    return _register_trusted_state(
        TrustedVerifierAuthorityStateV3(
            _factory_token=_TRUSTED_STATE_FACTORY_TOKEN,
            snapshot=snapshot,
            checkpoint=checkpoint,
        ),
        authentication_domain_digest=_authentication_domain_digest(
            key,
            checkpoint.authority_id,
        ),
    )


_TRUSTED_STORE_FACTORY_TOKEN = object()


class TrustedVerifierAuthorityStateStoreV3:
    """Process-sealed monotonic holder for the current verified authority state."""

    __slots__ = (
        "_authority_id",
        "_current",
        "_last_live_observation",
        "__weakref__",
    )

    def __init__(
        self,
        *,
        _factory_token: object,
        initial_state: TrustedVerifierAuthorityStateV3,
    ) -> None:
        if _factory_token is not _TRUSTED_STORE_FACTORY_TOKEN:
            raise TypeError(
                "TrustedVerifierAuthorityStateStoreV3 requires verified initial state"
            )
        object.__setattr__(self, "_authority_id", initial_state.authority_id)
        object.__setattr__(self, "_current", initial_state)
        object.__setattr__(self, "_last_live_observation", None)

    @property
    def authority_id(self) -> str:
        checked = require_trusted_verifier_authority_state_store_v3(self)
        return checked._authority_id

    @property
    def current_state(self) -> TrustedVerifierAuthorityStateV3:
        checked = require_trusted_verifier_authority_state_store_v3(self)
        with _TRUSTED_STORE_LOCK:
            seal = _require_store_locked(checked)
            return seal.current

    def advance(self, next_state: TrustedVerifierAuthorityStateV3) -> None:
        """Atomically advance through one authenticated, exactly linked state."""

        checked_next = require_trusted_verifier_authority_state_v3(next_state)
        next_authentication_domain_digest = (
            _trusted_state_authentication_domain_digest(checked_next)
        )
        require_trusted_verifier_authority_state_store_v3(self)
        with _TRUSTED_STORE_LOCK:
            seal = _require_store_locked(self)
            current = require_trusted_verifier_authority_state_v3(seal.current)
            _require_state_transition(current, checked_next)
            if not hmac.compare_digest(
                seal.authentication_domain_digest,
                next_authentication_domain_digest,
            ):
                raise VerificationAuthorityStateV3Error(
                    "authority-state transition changes its authentication domain"
                )
            object.__setattr__(self, "_current", checked_next)
            seal.current = checked_next
            seal.current_identity = id(checked_next)
            seal.current_snapshot_digest = checked_next.snapshot_digest
            seal.current_sequence = checked_next.sequence
            head = _AUTHORITY_DOMAIN_HEADS[self._authority_id]
            head.current_snapshot_digest = checked_next.snapshot_digest
            head.current_sequence = checked_next.sequence

    def observe_current_live_state(
        self,
    ) -> tuple[TrustedVerifierAuthorityStateV3, str]:
        """Return current leased state and internally observed non-regressing UTC."""

        require_trusted_verifier_authority_state_store_v3(self)
        with _TRUSTED_STORE_LOCK:
            seal = _require_store_locked(self)
            # The clock and state are sampled under the same lock.  This is the
            # literal linearization point used by live verifier finalization:
            # an authority advance completed before this block is observed,
            # while a concurrent/later advance is ordered after the returned
            # state-and-time pair.
            observed = _utc_now()
            canonical = _canonical_timestamp(observed)
            head = _AUTHORITY_DOMAIN_HEADS[self._authority_id]
            previous = head.last_live_observation
            if previous is not None and observed < previous:
                raise VerificationAuthorityStateV3Error(
                    "live verifier authority clock regressed within this process"
                )
            object.__setattr__(self, "_last_live_observation", observed)
            seal.last_live_observation = observed
            head.last_live_observation = observed
            current = require_trusted_verifier_authority_state_v3(seal.current)
            valid_from = _parse_timestamp(
                current.valid_from, "authority-state valid_from"
            )
            valid_until = _parse_timestamp(
                current.valid_until, "authority-state valid_until"
            )
            if not valid_from <= observed < valid_until:
                raise VerificationAuthorityStateV3Error(
                    "current verifier authority state is outside its live lease"
                )
            return current, canonical


@dataclass(slots=True)
class _TrustedStoreSeal:
    reference: weakref.ReferenceType[TrustedVerifierAuthorityStateStoreV3]
    authority_id: str
    authentication_domain_digest: str
    current: TrustedVerifierAuthorityStateV3
    current_identity: int
    current_snapshot_digest: str
    current_sequence: int
    last_live_observation: datetime | None


@dataclass(slots=True)
class _AuthorityDomainHead:
    authentication_domain_digest: str
    current_snapshot_digest: str
    current_sequence: int
    last_live_observation: datetime | None


_TRUSTED_STORE_LOCK = threading.RLock()
_TRUSTED_STORES: dict[int, _TrustedStoreSeal] = {}
_AUTHORITY_DOMAIN_HEADS: dict[str, _AuthorityDomainHead] = {}


def _require_store_locked(
    value: TrustedVerifierAuthorityStateStoreV3,
) -> _TrustedStoreSeal:
    seal = _TRUSTED_STORES.get(id(value))
    if seal is None or seal.reference() is not value:
        raise VerificationAuthorityStateV3Error(
            "authority-state store was not issued from verified state"
        )
    try:
        current = require_trusted_verifier_authority_state_v3(value._current)
        current_authentication_domain_digest = (
            _trusted_state_authentication_domain_digest(current)
        )
        authority_id = value._authority_id
        last_observation = value._last_live_observation
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationAuthorityStateV3Error(
            "trusted authority-state store is structurally forged or mutated"
        ) from exc
    if (
        authority_id != seal.authority_id
        or not hmac.compare_digest(
            current_authentication_domain_digest,
            seal.authentication_domain_digest,
        )
        or current.authority_id != authority_id
        or current is not seal.current
        or id(current) != seal.current_identity
        or current.snapshot_digest != seal.current_snapshot_digest
        or current.sequence != seal.current_sequence
        or last_observation != seal.last_live_observation
        or (last_observation is not None and type(last_observation) is not datetime)
    ):
        raise VerificationAuthorityStateV3Error(
            "trusted verifier authority-state store was mutated"
        )
    head = _AUTHORITY_DOMAIN_HEADS.get(authority_id)
    if (
        head is None
        or not hmac.compare_digest(
            seal.authentication_domain_digest,
            head.authentication_domain_digest,
        )
        or current.snapshot_digest != head.current_snapshot_digest
        or current.sequence != head.current_sequence
    ):
        raise VerificationAuthorityStateV3Error(
            "authority-state store is stale relative to the process authority head"
        )
    return seal


def require_trusted_verifier_authority_state_store_v3(
    value: object,
) -> TrustedVerifierAuthorityStateStoreV3:
    """Require one exact, unmodified process-issued authority-state store."""

    if type(value) is not TrustedVerifierAuthorityStateStoreV3:
        raise VerificationAuthorityStateV3Error(
            "trusted authority-state store has the wrong generation"
        )
    with _TRUSTED_STORE_LOCK:
        _require_store_locked(value)
    return value


def create_trusted_verifier_authority_state_store_v3(
    initial_state: TrustedVerifierAuthorityStateV3,
) -> TrustedVerifierAuthorityStateStoreV3:
    """Create a process store from already authenticated, process-sealed state."""

    checked = require_trusted_verifier_authority_state_v3(initial_state)
    authentication_domain_digest = _trusted_state_authentication_domain_digest(
        checked
    )
    with _TRUSTED_STORE_LOCK:
        head = _AUTHORITY_DOMAIN_HEADS.get(checked.authority_id)
        if head is None:
            head = _AuthorityDomainHead(
                authentication_domain_digest=authentication_domain_digest,
                current_snapshot_digest=checked.snapshot_digest,
                current_sequence=checked.sequence,
                last_live_observation=None,
            )
            _AUTHORITY_DOMAIN_HEADS[checked.authority_id] = head
        elif not hmac.compare_digest(
            authentication_domain_digest,
            head.authentication_domain_digest,
        ):
            raise VerificationAuthorityStateV3Error(
                "initial authority state changes the process authentication domain"
            )
        elif (
            checked.snapshot_digest != head.current_snapshot_digest
            or checked.sequence != head.current_sequence
        ):
            raise VerificationAuthorityStateV3Error(
                "initial authority state is stale or divergent from the process head"
            )

        store = TrustedVerifierAuthorityStateStoreV3(
            _factory_token=_TRUSTED_STORE_FACTORY_TOKEN,
            initial_state=checked,
        )
        object.__setattr__(
            store, "_last_live_observation", head.last_live_observation
        )
        identity = id(store)

    def discard(
        reference: weakref.ReferenceType[TrustedVerifierAuthorityStateStoreV3],
    ) -> None:
        with _TRUSTED_STORE_LOCK:
            current = _TRUSTED_STORES.get(identity)
            if current is not None and current.reference is reference:
                del _TRUSTED_STORES[identity]

    reference = weakref.ref(store, discard)
    with _TRUSTED_STORE_LOCK:
        seal = _TrustedStoreSeal(
            reference=reference,
            authority_id=checked.authority_id,
            authentication_domain_digest=authentication_domain_digest,
            current=checked,
            current_identity=id(checked),
            current_snapshot_digest=checked.snapshot_digest,
            current_sequence=checked.sequence,
            last_live_observation=head.last_live_observation,
        )
        existing = _TRUSTED_STORES.get(identity)
        if existing is not None and existing.reference() is not None:
            raise VerificationAuthorityStateV3Error(
                "trusted authority-state store identity collision"
            )
        _TRUSTED_STORES[identity] = seal
    return store


def _require_state_transition(
    current: TrustedVerifierAuthorityStateV3 | VerifierAuthorityStateSnapshotV3,
    next_state: TrustedVerifierAuthorityStateV3 | VerifierAuthorityStateSnapshotV3,
) -> None:
    if next_state.authority_id != current.authority_id:
        raise VerificationAuthorityStateV3Error(
            "authority-state transition changes the external authority domain"
        )
    if next_state.sequence != current.sequence + 1:
        raise VerificationAuthorityStateV3Error(
            "authority-state transition must advance exactly one sequence"
        )
    if next_state.previous_snapshot_digest != current.snapshot_digest:
        raise VerificationAuthorityStateV3Error(
            "authority-state transition does not name the exact predecessor"
        )
    if _parse_timestamp(next_state.issued_at, "next authority-state issued_at") < (
        _parse_timestamp(current.issued_at, "current authority-state issued_at")
    ):
        raise VerificationAuthorityStateV3Error(
            "authority-state transition regresses its issuance time"
        )
    if _parse_timestamp(next_state.valid_from, "next authority-state valid_from") < (
        _parse_timestamp(current.valid_from, "current authority-state valid_from")
    ):
        raise VerificationAuthorityStateV3Error(
            "authority-state transition regresses its lease start"
        )
    if not set(current.trusted_revocation_digests).issubset(
        next_state.trusted_revocation_digests
    ):
        raise VerificationAuthorityStateV3Error(
            "authority-state transition removes cumulative trusted revocations"
        )
    expected_lifecycles = _derive_approval_lifecycles(
        current,
        next_state.enabled_approval_digests,
        transition_at=next_state.valid_from,
    )
    if next_state.approval_lifecycles != expected_lifecycles:
        raise VerificationAuthorityStateV3Error(
            "authority-state transition does not exactly derive terminal approval "
            "lifecycles"
        )


def _derive_approval_lifecycles(
    previous: TrustedVerifierAuthorityStateV3 | VerifierAuthorityStateSnapshotV3 | None,
    enabled_approval_digests: tuple[str, ...],
    *,
    transition_at: str,
) -> tuple[VerifierApprovalLifecycleV3, ...]:
    """Derive cumulative lifecycle history from one desired current selection."""

    enabled = _digest_tuple(
        enabled_approval_digests,
        "authored authority-state enabled_approval_digests",
    )
    _parse_timestamp(transition_at, "authority-state lifecycle transition time")
    previous_by_digest = (
        {}
        if previous is None
        else {item.approval_digest: item for item in previous.approval_lifecycles}
    )
    enabled_set = set(enabled)
    for digest in enabled:
        prior = previous_by_digest.get(digest)
        if prior is not None and prior.disabled_at is not None:
            raise VerificationAuthorityStateV3Error(
                "a disabled approval is terminal and cannot be re-enabled; issue a "
                "fresh approval"
            )

    lifecycles: list[VerifierApprovalLifecycleV3] = []
    for digest, prior in previous_by_digest.items():
        if prior.disabled_at is not None or digest in enabled_set:
            lifecycles.append(prior)
            continue
        try:
            lifecycles.append(
                VerifierApprovalLifecycleV3(
                    approval_digest=digest,
                    enabled_at=prior.enabled_at,
                    disabled_at=transition_at,
                )
            )
        except VerificationAuthorityStateV3Error as exc:
            raise VerificationAuthorityStateV3Error(
                "approval disablement must occur strictly after enablement"
            ) from exc

    for digest in enabled:
        if digest not in previous_by_digest:
            lifecycles.append(
                VerifierApprovalLifecycleV3(
                    approval_digest=digest,
                    enabled_at=transition_at,
                )
            )
    return tuple(sorted(lifecycles, key=lambda item: item.approval_digest))


def author_verifier_authority_state_v3(
    *,
    authentication_key: bytes,
    issued_at: str,
    valid_from: str,
    valid_until: str,
    enabled_approval_digests: tuple[str, ...],
    trusted_revocation_digests: tuple[str, ...],
    authority_id: str | None = None,
    previous_snapshot_bytes: bytes | None = None,
    previous_checkpoint_bytes: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Author inert complete-state bytes and one detached HMAC checkpoint.

    This is the deliberately narrow writer primitive used by an offline
    authority controller.  Genesis requires ``authority_id`` and no
    predecessor.  A successor requires both exact predecessor byte strings and
    derives its authority id, sequence, and predecessor digest from them; a
    caller cannot provide those derived fields.

    The enabled-approval and revocation tuples are the caller's explicit
    complete selection.  Approval lifecycle history is derived from the exact
    authenticated predecessor: additions begin at this snapshot's
    ``valid_from`` and removals become terminal at that same boundary.  This
    function does not infer membership from records, verify the newly authored
    bytes into a trusted state, or construct a state store.  The returned tuple
    contains only ``(snapshot_bytes, checkpoint_bytes)``; authentication key
    material is never retained in the output.
    """

    key = _authentication_key(authentication_key)
    predecessor_supplied = previous_snapshot_bytes is not None
    if predecessor_supplied != (previous_checkpoint_bytes is not None):
        raise VerificationAuthorityStateV3Error(
            "authority-state successor requires both predecessor snapshot and "
            "checkpoint bytes"
        )

    previous: VerifierAuthorityStateSnapshotV3 | None = None
    if predecessor_supplied:
        if authority_id is not None:
            raise VerificationAuthorityStateV3Error(
                "authority-state successor derives authority_id from its predecessor"
            )
        assert previous_snapshot_bytes is not None
        assert previous_checkpoint_bytes is not None
        previous = parse_verifier_authority_state_snapshot_v3(
            previous_snapshot_bytes
        )
        checkpoint = parse_verifier_authority_state_checkpoint_v3(
            previous_checkpoint_bytes,
            authentication_key=key,
        )
        if (
            checkpoint.authority_id != previous.authority_id
            or checkpoint.sequence != previous.sequence
            or checkpoint.snapshot_digest != previous.snapshot_digest
        ):
            raise VerificationAuthorityStateV3Error(
                "authority-state predecessor differs from its authenticated checkpoint"
            )
        selected_authority_id = previous.authority_id
        sequence = previous.sequence + 1
        previous_digest = previous.snapshot_digest
    else:
        if authority_id is None:
            raise VerificationAuthorityStateV3Error(
                "genesis authority state requires an explicit authority_id"
            )
        selected_authority_id = _authority_id(authority_id)
        sequence = 0
        previous_digest = None

    enabled = _digest_tuple(
        enabled_approval_digests,
        "authored authority-state enabled_approval_digests",
    )
    revocations = _digest_tuple(
        trusted_revocation_digests,
        "authored authority-state trusted_revocation_digests",
    )
    lifecycles = _derive_approval_lifecycles(
        previous,
        enabled,
        transition_at=valid_from,
    )
    identity = {
        "schema_version": SCHEMA_VERSION,
        "record_type": VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE,
        "format_profile": VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
        "authority_id": selected_authority_id,
        "sequence": sequence,
        "previous_snapshot_digest": previous_digest,
        "issued_at": issued_at,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "state_semantics": VERIFIER_AUTHORITY_STATE_V3_SEMANTICS,
        "complete": True,
        "enabled_approval_digests": list(enabled),
        "approval_lifecycles": [item.to_dict() for item in lifecycles],
        "trusted_revocation_digests": list(revocations),
        "authority_effect": VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT,
    }
    snapshot = VerifierAuthorityStateSnapshotV3(
        authority_id=selected_authority_id,
        sequence=sequence,
        previous_snapshot_digest=previous_digest,
        issued_at=issued_at,
        valid_from=valid_from,
        valid_until=valid_until,
        enabled_approval_digests=enabled,
        approval_lifecycles=lifecycles,
        trusted_revocation_digests=revocations,
        snapshot_digest=sha256_digest(canonical_json_bytes(identity)),
    )
    if previous is not None:
        # The transition checker operates only on immutable state fields; a
        # parsed inert snapshot is sufficient and no Trusted* capability is
        # created as a side effect of authoring.
        _require_state_transition(previous, snapshot)
    snapshot_bytes = serialize_verifier_authority_state_snapshot_v3(snapshot)

    checkpoint_identity = {
        "schema_version": SCHEMA_VERSION,
        "record_type": VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE,
        "format_profile": VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
        "authority_id": selected_authority_id,
        "sequence": sequence,
        "snapshot_digest": snapshot.snapshot_digest,
        "authentication_algorithm": (
            VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM
        ),
        "rollback_requirement": VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT,
        "external_retention_required": True,
    }
    checkpoint_digest = sha256_digest(canonical_json_bytes(checkpoint_identity))
    checkpoint = VerifierAuthorityStateCheckpointV3(
        _factory_token=_CHECKPOINT_FACTORY_TOKEN,
        authority_id=selected_authority_id,
        sequence=sequence,
        snapshot_digest=snapshot.snapshot_digest,
        checkpoint_digest=checkpoint_digest,
        authentication_tag=_checkpoint_mac(
            key,
            selected_authority_id,
            canonical_json_bytes(
                {
                    **checkpoint_identity,
                    "checkpoint_digest": checkpoint_digest,
                }
            ),
        ),
    )
    checkpoint_bytes = serialize_verifier_authority_state_checkpoint_v3(
        checkpoint,
        authentication_key=key,
    )
    return snapshot_bytes, checkpoint_bytes


def _utc_now() -> datetime:
    """Private live clock seam; production callers cannot provide issuance time."""

    return datetime.now(timezone.utc)


__all__ = [
    "MAX_VERIFIER_AUTHORITY_STATE_V3_BYTES",
    "MAX_VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_BYTES",
    "MAX_VERIFIER_AUTHORITY_STATE_V3_DIGESTS_PER_SET",
    "MAX_VERIFIER_AUTHORITY_STATE_V3_LEASE_SECONDS",
    "MIN_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES",
    "TrustedVerifierAuthorityStateStoreV3",
    "TrustedVerifierAuthorityStateV3",
    "VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM",
    "VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT",
    "VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE",
    "VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE",
    "VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE",
    "VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT",
    "VERIFIER_AUTHORITY_STATE_V3_SEMANTICS",
    "VerificationAuthorityStateV3Error",
    "VerifierApprovalLifecycleV3",
    "VerifierAuthorityStateCheckpointV3",
    "VerifierAuthorityStateSnapshotV3",
    "author_verifier_authority_state_v3",
    "create_trusted_verifier_authority_state_store_v3",
    "parse_verifier_authority_state_checkpoint_v3",
    "parse_verifier_authority_state_snapshot_v3",
    "require_trusted_verifier_authority_state_store_v3",
    "require_trusted_verifier_authority_state_v3",
    "serialize_verifier_authority_state_checkpoint_v3",
    "serialize_verifier_authority_state_snapshot_v3",
    "verify_verifier_authority_state_v3",
]
