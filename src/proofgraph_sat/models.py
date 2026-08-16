"""Strict wire records for positive SAT evidence.

Passing these local checks grants no ProofGraph claim authority.  This
incubator intentionally has no artifact registration, policy route, domain
pack, activation, closure, or solver-outcome semantics.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from .errors import SATModelError, SATSafetyLimitError, SATSchemaError
from .wire import (
    CanonicalJSONLimits,
    DEFAULT_JSON_LIMITS,
    MAX_DIMACS_VARIABLES,
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
    sha256_digest,
)


SAT_MODEL_KIND = "proofgraph.sat/SATModelCertificate@1"
ASSIGNMENT_ENCODING = "variable-index-ascending-bitstring-v1"
MAX_MODEL_VARIABLES = MAX_DIMACS_VARIABLES


@dataclass(frozen=True, slots=True)
class SATModelCertificate:
    """A complete assignment bound to one exact canonical DIMACS payload."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "assignment_encoding",
            "formula_payload_digest",
            "schema_version",
            "values",
            "variable_count",
        }
    )

    formula_payload_digest: str
    values: str
    variable_count: int
    assignment_encoding: str = ASSIGNMENT_ENCODING
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        try:
            require_schema_version(
                self.schema_version,
                label="SATModelCertificate.schema_version",
            )
            if (
                type(self.assignment_encoding) is not str
                or self.assignment_encoding != ASSIGNMENT_ENCODING
            ):
                raise SATModelError(
                    "SATModelCertificate.assignment_encoding is unsupported"
                )
            require_digest(
                self.formula_payload_digest,
                label="SATModelCertificate.formula_payload_digest",
            )
            require_exact_int(
                self.variable_count,
                label="SATModelCertificate.variable_count",
                minimum=0,
                maximum=MAX_MODEL_VARIABLES,
            )
            if type(self.values) is not str:
                raise SATModelError(
                    "SATModelCertificate.values must be exactly a string"
                )
            if len(self.values) != self.variable_count:
                raise SATModelError(
                    "SATModelCertificate.values must contain exactly one bit "
                    "per declared variable"
                )
            if any(value not in "01" for value in self.values):
                raise SATModelError(
                    "SATModelCertificate.values may contain only '0' and '1'"
                )
        except SATSafetyLimitError:
            raise
        except SATModelError:
            raise
        except SATSchemaError as exc:
            raise SATModelError(str(exc)) from exc

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SATModelCertificate":
        try:
            require_exact_keys(value, cls._FIELDS, label="SATModelCertificate")
            require_schema_version(
                value["schema_version"],
                label="SATModelCertificate.schema_version",
            )
            assignment_encoding = value["assignment_encoding"]
            formula_payload_digest = require_digest(
                value["formula_payload_digest"],
                label="SATModelCertificate.formula_payload_digest",
            )
            variable_count = require_exact_int(
                value["variable_count"],
                label="SATModelCertificate.variable_count",
                minimum=0,
                maximum=MAX_MODEL_VARIABLES,
            )
            values = value["values"]
            if type(assignment_encoding) is not str:
                raise SATModelError(
                    "SATModelCertificate.assignment_encoding must be exactly a string"
                )
            if type(values) is not str:
                raise SATModelError(
                    "SATModelCertificate.values must be exactly a string"
                )
            return cls(
                assignment_encoding=assignment_encoding,
                formula_payload_digest=formula_payload_digest,
                schema_version=SCHEMA_VERSION,
                values=values,
                variable_count=variable_count,
            )
        except SATSafetyLimitError:
            raise
        except SATModelError:
            raise
        except (KeyError, SATSchemaError) as exc:
            raise SATModelError(str(exc)) from exc

    @classmethod
    def from_bytes(
        cls,
        payload: bytes,
        *,
        limits: CanonicalJSONLimits = DEFAULT_JSON_LIMITS,
    ) -> "SATModelCertificate":
        try:
            return cls.from_dict(
                decode_canonical_object(
                    payload, label="SATModelCertificate", limits=limits
                )
            )
        except SATSafetyLimitError:
            raise
        except SATModelError:
            raise
        except SATSchemaError as exc:
            raise SATModelError(str(exc)) from exc

    def to_dict(self) -> dict[str, Any]:
        # Frozen Python objects can be corrupted with low-level reflection.
        # Re-run exact validation at every outward serialization boundary.
        self.__post_init__()
        return {
            "assignment_encoding": self.assignment_encoding,
            "formula_payload_digest": self.formula_payload_digest,
            "schema_version": self.schema_version,
            "values": self.values,
            "variable_count": self.variable_count,
        }

    def to_bytes(
        self, *, limits: CanonicalJSONLimits = DEFAULT_JSON_LIMITS
    ) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(), label="SATModelCertificate", limits=limits
            )
        except SATSafetyLimitError:
            raise
        except SATSchemaError as exc:
            raise SATModelError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "ASSIGNMENT_ENCODING",
    "MAX_MODEL_VARIABLES",
    "SAT_MODEL_KIND",
    "SATModelCertificate",
]
