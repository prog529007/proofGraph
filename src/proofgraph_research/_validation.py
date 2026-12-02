"""Shared schema checks for research records."""

from __future__ import annotations

from proofgraph.canonical import SchemaValidationError, validate_digest


def require_digest(value: object, label: str, *, draft: bool = False) -> str:
    """Validate a digest, allowing a draft identity to be empty."""

    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"{label} must be a canonical digest") from exc


def require_optional_digest(value: object, label: str) -> None:
    """Validate a digest when the optional field is present."""

    if value is not None:
        require_digest(value, label)


def require_nonnegative_int(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{label} must be a nonnegative integer")
    return value


def require_positive_int(value: object, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise SchemaValidationError(f"{label} must be a positive integer")
    return value
