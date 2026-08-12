"""Canonical JSON and content-digest primitives for ProofGraph.

The persistence layer intentionally has a small trust boundary.  These helpers
accept JSON data only, preserve array order, encode UTF-8 without insignificant
whitespace, and never silently accept non-finite numbers or non-string object
keys.  Record digests omit exactly one top-level identity field; payload
digests always cover the exact bytes supplied by the caller.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import hashlib
import hmac
import json
import math
import re
from typing import Any, TypeAlias

from .errors import DigestError, SchemaError


SCHEMA_VERSION = 1
SHA256_PREFIX = "sha256:"


class CanonicalizationError(SchemaError):
    """Raised when a value cannot be represented by ProofGraph canonical JSON."""


class SchemaValidationError(SchemaError):
    """Raised when a persisted object does not match its declared schema."""


class DigestValidationError(DigestError):
    """Raised when a digest is malformed or does not match its content."""


JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]


_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_ARTIFACT_KIND_RE = re.compile(
    r"\A[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)*/[A-Z][A-Za-z0-9]*@[1-9][0-9]*\Z"
)


class FrozenDict(Mapping[str, Any]):
    """A small recursively immutable mapping used inside frozen records."""

    __slots__ = ("_items", "_mapping", "_hash")

    def __init__(self, values: Mapping[str, Any] | None = None) -> None:
        source = {} if values is None else values
        if not isinstance(source, Mapping):
            raise SchemaValidationError("expected a mapping")
        frozen: dict[str, Any] = {}
        for key, value in source.items():
            if not isinstance(key, str):
                raise SchemaValidationError("mapping keys must be strings")
            frozen[key] = freeze_json(value)
        self._mapping = frozen
        self._items = tuple(frozen.items())
        self._hash: int | None = None

    def __getitem__(self, key: str) -> Any:
        return self._mapping[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._mapping)

    def __len__(self) -> int:
        return len(self._mapping)

    def __repr__(self) -> str:
        return f"FrozenDict({self._mapping!r})"

    def __hash__(self) -> int:
        if self._hash is None:
            # Key order is not semantic for JSON objects.
            self._hash = hash(tuple(sorted(self._items)))
        return self._hash


def _validate_json(value: Any, *, path: str = "$") -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError(f"{path}: non-finite floats are forbidden")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"{path}: JSON object keys must be strings")
            _validate_json(item, path=f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _validate_json(item, path=f"{path}[{index}]")
        return
    raise CanonicalizationError(
        f"{path}: unsupported canonical JSON value {type(value).__name__}"
    )


def freeze_json(value: Any) -> Any:
    """Return an immutable JSON-shaped value, rejecting non-JSON input."""

    _validate_json(value)
    if isinstance(value, Mapping):
        return FrozenDict(value)
    if isinstance(value, (list, tuple)):
        return tuple(freeze_json(item) for item in value)
    return value


def thaw_json(value: Any) -> JsonValue:
    """Convert an immutable JSON-shaped value into ordinary dicts and lists."""

    _validate_json(value)
    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw_json(item) for item in value]
    return value


def canonical_json_bytes(value: Any) -> bytes:
    """Encode *value* using ProofGraph's canonical UTF-8 JSON profile."""

    _validate_json(value)
    try:
        normalized = thaw_json(value)
        text = json.dumps(
            normalized,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        return text.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise CanonicalizationError(str(exc)) from exc


def sha256_digest(payload: bytes) -> str:
    """Return the prefixed SHA-256 digest of the exact supplied bytes."""

    if not isinstance(payload, bytes):
        raise TypeError("payload must be bytes")
    return f"{SHA256_PREFIX}{hashlib.sha256(payload).hexdigest()}"


def validate_digest(value: str) -> str:
    """Validate and return a canonical ``sha256:<lowercase hex>`` digest."""

    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise DigestValidationError(
            "digest must have the form 'sha256:' followed by 64 lowercase hex digits"
        )
    return value


def validate_artifact_kind(value: str) -> str:
    """Validate ``namespace/UpperCamelKind@positive_version`` syntax."""

    if not isinstance(value, str) or _ARTIFACT_KIND_RE.fullmatch(value) is None:
        raise SchemaValidationError(
            "artifact kind must match namespace/Kind@positive_integer; "
            "namespace segments are lowercase and Kind starts uppercase"
        )
    return value


def _record_mapping(record_or_mapping: Any) -> tuple[dict[str, Any], str | None]:
    if isinstance(record_or_mapping, Mapping):
        return dict(record_or_mapping), None
    to_dict = getattr(record_or_mapping, "to_dict", None)
    if not callable(to_dict):
        raise TypeError("record must be a mapping or expose to_dict()")
    value = to_dict()
    if not isinstance(value, Mapping):
        raise TypeError("record.to_dict() must return a mapping")
    declared_identity = getattr(record_or_mapping, "IDENTITY_FIELD", None)
    return dict(value), declared_identity


def record_digest(record_or_mapping: Any, identity_field: str = "digest") -> str:
    """Digest a record after omitting its top-level identity field.

    Model instances may declare an ``IDENTITY_FIELD`` other than ``digest``;
    that declaration is used when the caller leaves ``identity_field`` at its
    default.  For plain mappings the caller must name non-default identity
    fields explicitly.
    """

    record, declared_identity = _record_mapping(record_or_mapping)
    if identity_field == "digest" and declared_identity:
        identity_field = declared_identity
    if not isinstance(identity_field, str) or not identity_field:
        raise ValueError("identity_field must be a non-empty string")
    if identity_field not in record:
        raise SchemaValidationError(
            f"record has no declared identity field {identity_field!r}"
        )
    del record[identity_field]
    return sha256_digest(canonical_json_bytes(record))


def verify_record_digest(record_or_mapping: Any, identity_field: str = "digest") -> bool:
    """Return whether a record's declared digest matches its canonical content."""

    try:
        record, declared_identity = _record_mapping(record_or_mapping)
        if identity_field == "digest" and declared_identity:
            identity_field = declared_identity
        declared = validate_digest(record[identity_field])
        actual = record_digest(record, identity_field)
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(declared, actual)


def require_record_digest(record_or_mapping: Any, identity_field: str = "digest") -> None:
    """Raise :class:`DigestValidationError` unless a record digest verifies."""

    if not verify_record_digest(record_or_mapping, identity_field):
        raise DigestValidationError("record digest does not match canonical content")


__all__ = [
    "CanonicalizationError",
    "DigestValidationError",
    "FrozenDict",
    "JsonValue",
    "SCHEMA_VERSION",
    "SHA256_PREFIX",
    "SchemaValidationError",
    "canonical_json_bytes",
    "freeze_json",
    "record_digest",
    "require_record_digest",
    "sha256_digest",
    "thaw_json",
    "validate_artifact_kind",
    "validate_digest",
    "verify_record_digest",
]
