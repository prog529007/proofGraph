"""Strict bounded canonical-JSON helpers for the GF(2) domain."""

from __future__ import annotations

from collections.abc import Mapping
import json
import re
from typing import Any

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .errors import GF2SchemaError


SCHEMA_VERSION = 1
MAX_JSON_PAYLOAD_BYTES = 128 * 1024
MAX_JSON_DEPTH = 5
MAX_JSON_INTEGER_DIGITS = 6
_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


def _check_text_depth(text: str, *, label: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise GF2SchemaError(
                    f"{label}: JSON nesting exceeds limit {MAX_JSON_DEPTH}"
                )
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise GF2SchemaError(f"{label}: unbalanced JSON container")


def _validate_exact_json(value: object, *, label: str, depth: int = 0) -> None:
    value_type = type(value)
    if value is None or value_type in {bool, str}:
        return
    if value_type is int:
        digits = str(value)
        magnitude = digits[1:] if digits.startswith("-") else digits
        if len(magnitude) > MAX_JSON_INTEGER_DIGITS:
            raise GF2SchemaError(
                f"{label}: JSON integer exceeds {MAX_JSON_INTEGER_DIGITS} digits"
            )
        return
    if value_type is dict:
        if depth + 1 > MAX_JSON_DEPTH:
            raise GF2SchemaError(
                f"{label}: JSON nesting exceeds limit {MAX_JSON_DEPTH}"
            )
        for key, child in value.items():
            if type(key) is not str:
                raise GF2SchemaError(
                    f"{label}: JSON object keys must be exact strings"
                )
            _validate_exact_json(child, label=label, depth=depth + 1)
        return
    if value_type is list:
        if depth + 1 > MAX_JSON_DEPTH:
            raise GF2SchemaError(
                f"{label}: JSON nesting exceeds limit {MAX_JSON_DEPTH}"
            )
        for child in value:
            _validate_exact_json(child, label=label, depth=depth + 1)
        return
    raise GF2SchemaError(
        f"{label}: JSON values must be exact dict/list/str/int/bool/None"
    )


def decode_canonical_object(payload: bytes, *, label: str) -> dict[str, Any]:
    """Decode one exact, bounded, canonical UTF-8 JSON object."""

    if type(payload) is not bytes:
        raise GF2SchemaError(f"{label}: payload must be exactly bytes")
    if not payload:
        raise GF2SchemaError(f"{label}: payload must not be empty")
    if len(payload) > MAX_JSON_PAYLOAD_BYTES:
        raise GF2SchemaError(
            f"{label}: payload exceeds {MAX_JSON_PAYLOAD_BYTES} bytes"
        )
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise GF2SchemaError(f"{label}: payload must be strict UTF-8") from exc
    _check_text_depth(text, label=label)

    def parse_integer(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > MAX_JSON_INTEGER_DIGITS:
            raise GF2SchemaError(
                f"{label}: JSON integer exceeds {MAX_JSON_INTEGER_DIGITS} digits"
            )
        return int(token)

    def reject_float(_token: str) -> Any:
        raise GF2SchemaError(f"{label}: JSON floats are forbidden")

    def reject_constant(token: str) -> Any:
        raise GF2SchemaError(
            f"{label}: non-finite JSON constant {token!r} is forbidden"
        )

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise GF2SchemaError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=reject_constant,
            parse_float=reject_float,
            parse_int=parse_integer,
        )
    except GF2SchemaError:
        raise
    except RecursionError as exc:
        raise GF2SchemaError(f"{label}: JSON nesting is unsafe") from exc
    except (json.JSONDecodeError, UnicodeError, ValueError) as exc:
        raise GF2SchemaError(f"{label}: invalid strict JSON") from exc
    if type(decoded) is not dict:
        raise GF2SchemaError(f"{label}: top-level value must be an object")
    _validate_exact_json(decoded, label=label)
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError) as exc:
        raise GF2SchemaError(f"{label}: value is not canonical JSON") from exc
    if canonical != payload:
        raise GF2SchemaError(f"{label}: payload bytes are not canonical JSON")
    return decoded


def encode_canonical_object(value: Mapping[str, Any], *, label: str) -> bytes:
    if type(value) is not dict:
        raise GF2SchemaError(f"{label}: value must be exactly a dict")
    _validate_exact_json(value, label=label)
    try:
        payload = canonical_json_bytes(value)
    except (TypeError, ValueError) as exc:
        raise GF2SchemaError(f"{label}: value is not canonical JSON") from exc
    if len(payload) > MAX_JSON_PAYLOAD_BYTES:
        raise GF2SchemaError(
            f"{label}: payload exceeds {MAX_JSON_PAYLOAD_BYTES} bytes"
        )
    decode_canonical_object(payload, label=label)
    return payload


def require_exact_keys(
    value: Mapping[str, Any], expected: frozenset[str], *, label: str
) -> None:
    if type(value) is not dict:
        raise GF2SchemaError(f"{label}: expected exactly a dict")
    if any(type(key) is not str for key in value):
        raise GF2SchemaError(f"{label}: object keys must be exact strings")
    actual = frozenset(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        details: list[str] = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if extra:
            details.append("unexpected " + ", ".join(extra))
        raise GF2SchemaError(f"{label}: inexact fields ({'; '.join(details)})")


def require_exact_int(
    value: object,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if type(value) is not int:
        raise GF2SchemaError(f"{label}: expected an exact integer")
    if minimum is not None and value < minimum:
        raise GF2SchemaError(f"{label}: must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise GF2SchemaError(f"{label}: must be at most {maximum}")
    return value


def require_schema_version(value: object, *, label: str) -> int:
    if type(value) is not int or value != SCHEMA_VERSION:
        raise GF2SchemaError(
            f"{label}: schema_version must be exact integer {SCHEMA_VERSION}"
        )
    return value


def require_digest(value: object, *, label: str) -> str:
    if type(value) is not str or _DIGEST_RE.fullmatch(value) is None:
        raise GF2SchemaError(
            f"{label}: digest must be 'sha256:' plus 64 lowercase hex digits"
        )
    return value


def require_bitstring(
    value: object,
    *,
    label: str,
    length: int | None = None,
    minimum_length: int = 1,
    maximum_length: int = 256,
) -> str:
    if type(value) is not str:
        raise GF2SchemaError(f"{label}: expected an exact bitstring")
    if length is not None and len(value) != length:
        raise GF2SchemaError(f"{label}: must contain exactly {length} bits")
    if not minimum_length <= len(value) <= maximum_length:
        raise GF2SchemaError(
            f"{label}: bit length must be in {minimum_length}..{maximum_length}"
        )
    if any(bit not in "01" for bit in value):
        raise GF2SchemaError(f"{label}: must contain only '0' and '1'")
    return value


def payload_digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise GF2SchemaError("digest payload must be exactly bytes")
    return sha256_digest(payload)


__all__ = [
    "MAX_JSON_DEPTH",
    "MAX_JSON_INTEGER_DIGITS",
    "MAX_JSON_PAYLOAD_BYTES",
    "SCHEMA_VERSION",
    "decode_canonical_object",
    "encode_canonical_object",
    "payload_digest",
    "require_bitstring",
    "require_digest",
    "require_exact_int",
    "require_exact_keys",
    "require_schema_version",
]
