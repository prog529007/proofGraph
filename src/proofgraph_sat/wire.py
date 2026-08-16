"""Small, strict canonical-JSON boundary for SAT certificates.

This module intentionally uses only the Python standard library.  It rejects
duplicate keys, floats, non-finite constants, excessive input, and excessive
nesting before a model constructor sees the decoded object.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

from .errors import SATSafetyLimitError, SATSchemaError


SCHEMA_VERSION = 1
_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

# These are absolute maxima for the v1 in-memory boundary, not suggestions.
# Callers may tighten them but cannot silently opt into an unreviewed larger
# allocation profile.  Large retained proofs/formulas need the later streaming
# boundary described in the adapter design.
MAX_DIMACS_BYTES = 16 * 1024 * 1024
MAX_DIMACS_LINE_BYTES = 1024 * 1024
MAX_DIMACS_VARIABLES = 1_000_000
MAX_DIMACS_CLAUSES = 1_000_000
MAX_DIMACS_TOTAL_LITERALS = 4_000_000
MAX_DIMACS_CLAUSE_WIDTH = 100_000


@dataclass(frozen=True, slots=True)
class DimacsLimits:
    """Positive, optionally tighter caps for in-memory DIMACS parsing."""

    max_bytes: int = MAX_DIMACS_BYTES
    max_line_bytes: int = MAX_DIMACS_LINE_BYTES
    max_variables: int = MAX_DIMACS_VARIABLES
    max_clauses: int = MAX_DIMACS_CLAUSES
    max_total_literals: int = MAX_DIMACS_TOTAL_LITERALS
    max_clause_width: int = MAX_DIMACS_CLAUSE_WIDTH

    def __post_init__(self) -> None:
        _validate_dimacs_limit_fields(self)


_DIMACS_MAXIMA = {
    "max_bytes": MAX_DIMACS_BYTES,
    "max_line_bytes": MAX_DIMACS_LINE_BYTES,
    "max_variables": MAX_DIMACS_VARIABLES,
    "max_clauses": MAX_DIMACS_CLAUSES,
    "max_total_literals": MAX_DIMACS_TOTAL_LITERALS,
    "max_clause_width": MAX_DIMACS_CLAUSE_WIDTH,
}


def _validate_dimacs_limit_fields(limits: DimacsLimits) -> None:
    for field_name, absolute_maximum in _DIMACS_MAXIMA.items():
        value = getattr(limits, field_name, None)
        if type(value) is not int or value <= 0:
            raise SATSafetyLimitError(
                f"DimacsLimits.{field_name} must be a positive integer"
            )
        if value > absolute_maximum:
            raise SATSafetyLimitError(
                f"DimacsLimits.{field_name} exceeds absolute v1 maximum "
                f"{absolute_maximum}"
            )


DEFAULT_DIMACS_LIMITS = DimacsLimits()


def require_dimacs_limits(limits: DimacsLimits) -> DimacsLimits:
    """Revalidate an exact limits value at a public parsing boundary."""

    if type(limits) is not DimacsLimits:
        raise SATSafetyLimitError("limits must be exactly DimacsLimits")
    _validate_dimacs_limit_fields(limits)
    return limits


MAX_JSON_PAYLOAD_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 8
MAX_JSON_INTEGER_DIGITS = 20


@dataclass(frozen=True, slots=True)
class CanonicalJSONLimits:
    """Positive limits applied before strict JSON decoding."""

    max_payload_bytes: int = MAX_JSON_PAYLOAD_BYTES
    max_depth: int = MAX_JSON_DEPTH
    max_integer_digits: int = MAX_JSON_INTEGER_DIGITS

    def __post_init__(self) -> None:
        _validate_json_limit_fields(self)


_JSON_MAXIMA = {
    "max_payload_bytes": MAX_JSON_PAYLOAD_BYTES,
    "max_depth": MAX_JSON_DEPTH,
    "max_integer_digits": MAX_JSON_INTEGER_DIGITS,
}


def _validate_json_limit_fields(limits: CanonicalJSONLimits) -> None:
    for field_name, absolute_maximum in _JSON_MAXIMA.items():
        value = getattr(limits, field_name, None)
        if type(value) is not int or value <= 0:
            raise SATSafetyLimitError(
                f"CanonicalJSONLimits.{field_name} must be a positive integer"
            )
        if value > absolute_maximum:
            raise SATSafetyLimitError(
                f"CanonicalJSONLimits.{field_name} exceeds absolute v1 maximum "
                f"{absolute_maximum}"
            )


DEFAULT_JSON_LIMITS = CanonicalJSONLimits()


def _require_limits(limits: CanonicalJSONLimits) -> CanonicalJSONLimits:
    if type(limits) is not CanonicalJSONLimits:
        raise SATSafetyLimitError(
            "canonical JSON limits must be exactly CanonicalJSONLimits"
        )
    # Frozen dataclasses can still be forged through low-level operations.  The
    # public boundary therefore rechecks every field rather than trusting that
    # __post_init__ once ran.
    _validate_json_limit_fields(limits)
    return limits


def _check_text_depth(text: str, *, maximum: int, label: str) -> None:
    """Bound container depth without relying on the recursive JSON decoder."""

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
            if depth > maximum:
                raise SATSafetyLimitError(
                    f"{label}: JSON nesting exceeds limit {maximum}"
                )
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise SATSchemaError(f"{label}: unbalanced JSON container")


def _validate_exact_json_value(
    value: object,
    *,
    label: str,
    maximum_depth: int,
    maximum_integer_digits: int,
    depth: int = 0,
) -> None:
    """Reject Python values that ``json.dumps`` would silently normalize."""

    value_type = type(value)
    if value is None or value_type is bool or value_type is str:
        return
    if value_type is int:
        digits = str(value)
        magnitude_digits = digits[1:] if digits.startswith("-") else digits
        if len(magnitude_digits) > maximum_integer_digits:
            raise SATSafetyLimitError(
                f"{label}: JSON integer exceeds digit limit "
                f"{maximum_integer_digits}"
            )
        return
    if value_type is dict:
        if depth + 1 > maximum_depth:
            raise SATSafetyLimitError(
                f"{label}: JSON nesting exceeds limit {maximum_depth}"
            )
        for key, child in value.items():
            if type(key) is not str:
                raise SATSchemaError(
                    f"{label}: JSON object keys must be exact strings"
                )
            _validate_exact_json_value(
                child,
                label=label,
                maximum_depth=maximum_depth,
                maximum_integer_digits=maximum_integer_digits,
                depth=depth + 1,
            )
        return
    if value_type is list:
        if depth + 1 > maximum_depth:
            raise SATSafetyLimitError(
                f"{label}: JSON nesting exceeds limit {maximum_depth}"
            )
        for child in value:
            _validate_exact_json_value(
                child,
                label=label,
                maximum_depth=maximum_depth,
                maximum_integer_digits=maximum_integer_digits,
                depth=depth + 1,
            )
        return
    raise SATSchemaError(
        f"{label}: JSON values must be exact dict/list/str/int/bool/None"
    )


def _canonical_bytes(
    value: object, *, label: str, limits: CanonicalJSONLimits
) -> bytes:
    _validate_exact_json_value(
        value,
        label=label,
        maximum_depth=limits.max_depth,
        maximum_integer_digits=limits.max_integer_digits,
    )
    try:
        text = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        return text.encode("utf-8", errors="strict")
    except (RecursionError, TypeError, ValueError, UnicodeEncodeError) as exc:
        raise SATSchemaError(f"{label}: value is not canonical JSON") from exc


def decode_canonical_object(
    payload: bytes,
    *,
    label: str,
    limits: CanonicalJSONLimits = DEFAULT_JSON_LIMITS,
) -> dict[str, Any]:
    """Decode exactly one byte-identical canonical UTF-8 JSON object."""

    checked_limits = _require_limits(limits)
    if type(payload) is not bytes:
        raise SATSchemaError(f"{label}: payload must be exactly bytes")
    if len(payload) > checked_limits.max_payload_bytes:
        raise SATSafetyLimitError(
            f"{label}: payload exceeds {checked_limits.max_payload_bytes} bytes"
        )
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SATSchemaError(f"{label}: payload must be strict UTF-8") from exc
    _check_text_depth(text, maximum=checked_limits.max_depth, label=label)

    def parse_integer(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > checked_limits.max_integer_digits:
            raise SATSafetyLimitError(
                f"{label}: JSON integer exceeds digit limit "
                f"{checked_limits.max_integer_digits}"
            )
        return int(token)

    def reject_float(token: str) -> Any:
        raise SATSchemaError(f"{label}: JSON floats are forbidden")

    def reject_constant(token: str) -> Any:
        raise SATSchemaError(
            f"{label}: non-finite JSON constant {token!r} is forbidden"
        )

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise SATSchemaError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=reject_constant,
            parse_float=reject_float,
            parse_int=parse_integer,
        )
    except (SATSafetyLimitError, SATSchemaError):
        raise
    except RecursionError as exc:
        raise SATSafetyLimitError(
            f"{label}: JSON nesting exceeds the decoder's safe depth"
        ) from exc
    except (json.JSONDecodeError, UnicodeError, ValueError) as exc:
        raise SATSchemaError(f"{label}: invalid strict JSON") from exc
    if type(value) is not dict:
        raise SATSchemaError(f"{label}: top-level value must be an object")
    canonical = _canonical_bytes(value, label=label, limits=checked_limits)
    if canonical != payload:
        raise SATSchemaError(f"{label}: payload bytes are not canonical JSON")
    return value


def encode_canonical_object(
    value: Mapping[str, Any],
    *,
    label: str,
    limits: CanonicalJSONLimits = DEFAULT_JSON_LIMITS,
) -> bytes:
    """Encode an exact object and enforce the same limits as the decoder."""

    checked_limits = _require_limits(limits)
    if type(value) is not dict:
        raise SATSchemaError(f"{label}: value must be exactly a dict")
    payload = _canonical_bytes(value, label=label, limits=checked_limits)
    if len(payload) > checked_limits.max_payload_bytes:
        raise SATSafetyLimitError(
            f"{label}: payload exceeds {checked_limits.max_payload_bytes} bytes"
        )
    # Decode again so duplicate/depth/integer policies cannot diverge between
    # producer and verifier paths.
    decode_canonical_object(payload, label=label, limits=checked_limits)
    return payload


def require_exact_keys(
    value: Mapping[str, Any], expected: frozenset[str], *, label: str
) -> None:
    if type(value) is not dict:
        raise SATSchemaError(f"{label}: expected exactly a dict")
    if any(type(key) is not str for key in value):
        raise SATSchemaError(f"{label}: object keys must be exact strings")
    actual = frozenset(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        details: list[str] = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if extra:
            details.append("unexpected " + ", ".join(extra))
        raise SATSchemaError(f"{label}: inexact fields ({'; '.join(details)})")


def require_exact_int(
    value: object,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if type(value) is not int:
        raise SATSchemaError(f"{label}: expected an exact integer")
    if minimum is not None and value < minimum:
        raise SATSchemaError(f"{label}: must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise SATSafetyLimitError(f"{label}: exceeds safety limit {maximum}")
    return value


def require_schema_version(value: object, *, label: str) -> int:
    if type(value) is not int or value != SCHEMA_VERSION:
        raise SATSchemaError(
            f"{label}: schema_version must be exact integer {SCHEMA_VERSION}"
        )
    return value


def require_digest(value: object, *, label: str) -> str:
    if type(value) is not str or _DIGEST_RE.fullmatch(value) is None:
        raise SATSchemaError(
            f"{label}: digest must be 'sha256:' plus 64 lowercase hex digits"
        )
    return value


def sha256_digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise SATSchemaError("digest payload must be exactly bytes")
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


__all__ = [
    "CanonicalJSONLimits",
    "DEFAULT_DIMACS_LIMITS",
    "DEFAULT_JSON_LIMITS",
    "DimacsLimits",
    "MAX_DIMACS_BYTES",
    "MAX_DIMACS_CLAUSES",
    "MAX_DIMACS_CLAUSE_WIDTH",
    "MAX_DIMACS_LINE_BYTES",
    "MAX_DIMACS_TOTAL_LITERALS",
    "MAX_DIMACS_VARIABLES",
    "MAX_JSON_DEPTH",
    "MAX_JSON_INTEGER_DIGITS",
    "MAX_JSON_PAYLOAD_BYTES",
    "SCHEMA_VERSION",
    "decode_canonical_object",
    "encode_canonical_object",
    "require_digest",
    "require_dimacs_limits",
    "require_exact_int",
    "require_exact_keys",
    "require_schema_version",
    "sha256_digest",
]
