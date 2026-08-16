"""Strict normalized scopes for the isolated :math:`R(3,3)` boundary."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph.canonical import sha256_digest

from .errors import RamseySchemaError
from .wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_exact_keys,
    require_schema_version,
)


R33_BOUNDARY_SCOPE_TYPE: Final[str] = "r33-boundary-obligation-set-v1"
R33_BOUNDARY_SCOPE_SCHEMA: Final[str] = (
    "proofgraph.ramsey/R33BoundaryScope@1"
)

K5_LOWER_BOUNDARY: Final[str] = "k5_lower_boundary"
K6_UPPER_BOUNDARY: Final[str] = "k6_upper_boundary"
R33_BOUNDARY_OBLIGATIONS: Final[tuple[str, str]] = (
    K5_LOWER_BOUNDARY,
    K6_UPPER_BOUNDARY,
)


def _require_exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        raise RamseySchemaError(f"{label} must equal {expected!r}")
    return value


def _validate_obligations(value: object, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise RamseySchemaError(f"{label} must be a tuple")
    if not value:
        raise RamseySchemaError(f"{label} must not be empty")
    if len(value) > len(R33_BOUNDARY_OBLIGATIONS):
        raise RamseySchemaError(f"{label} contains too many obligations")
    for index, obligation in enumerate(value):
        if type(obligation) is not str:
            raise RamseySchemaError(f"{label}[{index}] must be a string")
        if obligation not in R33_BOUNDARY_OBLIGATIONS:
            raise RamseySchemaError(
                f"{label}[{index}] is not an R33 boundary obligation"
            )
    if value != tuple(sorted(set(value))):
        raise RamseySchemaError(f"{label} must be sorted and unique")
    return value


@dataclass(frozen=True, slots=True)
class R33BoundaryScope:
    """A nonempty canonical subset of the two fixed R33 boundary obligations."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"obligations", "schema_version", "scope_type"}
    )

    obligations: tuple[str, ...]
    scope_type: str = R33_BOUNDARY_SCOPE_TYPE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="R33BoundaryScope.schema_version"
        )
        _require_exact_string(
            self.scope_type,
            R33_BOUNDARY_SCOPE_TYPE,
            label="R33BoundaryScope.scope_type",
        )
        _validate_obligations(
            self.obligations, label="R33BoundaryScope.obligations"
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "R33BoundaryScope":
        require_exact_keys(value, cls._FIELDS, label="R33BoundaryScope")
        require_schema_version(
            value["schema_version"], label="R33BoundaryScope.schema_version"
        )
        _require_exact_string(
            value["scope_type"],
            R33_BOUNDARY_SCOPE_TYPE,
            label="R33BoundaryScope.scope_type",
        )
        raw_obligations = value["obligations"]
        if type(raw_obligations) is not list:
            raise RamseySchemaError(
                "R33BoundaryScope.obligations must be an array"
            )
        obligations = tuple(raw_obligations)
        _validate_obligations(
            obligations, label="R33BoundaryScope.obligations"
        )
        return cls(obligations=obligations)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "R33BoundaryScope":
        return cls.from_dict(
            decode_canonical_object(payload, label="R33BoundaryScope")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "obligations": list(self.obligations),
            "schema_version": self.schema_version,
            "scope_type": self.scope_type,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="R33BoundaryScope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def r33_root_scope() -> R33BoundaryScope:
    return R33BoundaryScope(obligations=R33_BOUNDARY_OBLIGATIONS)


def r33_lower_scope() -> R33BoundaryScope:
    return R33BoundaryScope(obligations=(K5_LOWER_BOUNDARY,))


def r33_upper_scope() -> R33BoundaryScope:
    return R33BoundaryScope(obligations=(K6_UPPER_BOUNDARY,))


__all__ = [
    "K5_LOWER_BOUNDARY",
    "K6_UPPER_BOUNDARY",
    "R33_BOUNDARY_OBLIGATIONS",
    "R33_BOUNDARY_SCOPE_SCHEMA",
    "R33_BOUNDARY_SCOPE_TYPE",
    "R33BoundaryScope",
    "r33_lower_scope",
    "r33_root_scope",
    "r33_upper_scope",
]
