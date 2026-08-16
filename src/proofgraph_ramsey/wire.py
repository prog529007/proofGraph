"""Strict canonical-JSON helpers for the incubating Ramsey calibration pack."""

from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)

from .errors import RamseySchemaError


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r} is forbidden")


def decode_canonical_object(payload: bytes, *, label: str) -> dict[str, Any]:
    """Decode exactly one canonical UTF-8 JSON object."""

    if type(payload) is not bytes:
        raise RamseySchemaError(f"{label}: payload must be bytes")
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RamseySchemaError(f"{label}: payload must be UTF-8") from exc

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise RamseySchemaError(f"{label}: invalid strict JSON: {exc}") from exc
    if type(value) is not dict:
        raise RamseySchemaError(f"{label}: top-level value must be an object")
    try:
        canonical = canonical_json_bytes(value)
    except (TypeError, ValueError) as exc:
        raise RamseySchemaError(f"{label}: value is not canonical JSON") from exc
    if canonical != payload:
        raise RamseySchemaError(f"{label}: payload bytes are not canonical JSON")
    return value


def encode_canonical_object(value: Mapping[str, Any], *, label: str) -> bytes:
    if not isinstance(value, Mapping):
        raise RamseySchemaError(f"{label}: value must be an object")
    try:
        return canonical_json_bytes(value)
    except (TypeError, ValueError) as exc:
        raise RamseySchemaError(f"{label}: value is not canonical JSON") from exc


def require_exact_keys(
    value: Mapping[str, Any], expected: frozenset[str], *, label: str
) -> None:
    if type(value) is not dict:
        raise RamseySchemaError(f"{label}: expected an object")
    if any(type(key) is not str for key in value):
        raise RamseySchemaError(f"{label}: object keys must be strings")
    actual = frozenset(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        details: list[str] = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if extra:
            details.append("unexpected " + ", ".join(extra))
        raise RamseySchemaError(
            f"{label}: inexact fields ({'; '.join(details)})"
        )


def require_schema_version(value: object, *, label: str) -> int:
    if type(value) is not int or value != SCHEMA_VERSION:
        raise RamseySchemaError(
            f"{label}: schema_version must be integer {SCHEMA_VERSION}"
        )
    return value


def require_int(
    value: object,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if type(value) is not int:
        raise RamseySchemaError(f"{label}: expected an integer")
    if minimum is not None and value < minimum:
        raise RamseySchemaError(f"{label}: must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise RamseySchemaError(f"{label}: must be at most {maximum}")
    return value


def require_digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        raise RamseySchemaError(f"{label}: expected a digest string")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise RamseySchemaError(f"{label}: invalid canonical digest") from exc


def payload_digest(value: Mapping[str, Any], *, label: str) -> str:
    return sha256_digest(encode_canonical_object(value, label=label))


__all__ = [
    "SCHEMA_VERSION",
    "decode_canonical_object",
    "encode_canonical_object",
    "payload_digest",
    "require_digest",
    "require_exact_keys",
    "require_int",
    "require_schema_version",
]
