"""Strict canonical models for finite linear systems over GF(2)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from .errors import GF2SchemaError
from .wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    payload_digest,
    require_bitstring,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
)


GF2_FIELD: Final[str] = "GF(2)"
GF2_MATRIX_ENCODING: Final[str] = "row-major-left-to-right-bitstrings-v1"
MAX_GF2_ROWS: Final[int] = 256
MAX_GF2_COLUMNS: Final[int] = 256


def _require_exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        raise GF2SchemaError(f"{label}: must equal {expected!r}")
    return value


@dataclass(frozen=True, slots=True)
class GF2LinearSystem:
    """One exact matrix equation ``A x = b`` over GF(2).

    Textual bit position zero is matrix column zero.  Rows and the right-hand
    side retain their declared order; no row-operation normalization occurs at
    the scope boundary.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "column_count",
            "encoding",
            "field",
            "rhs",
            "row_count",
            "rows",
            "schema_version",
        }
    )

    rows: tuple[str, ...]
    rhs: str
    row_count: int
    column_count: int
    field: str = GF2_FIELD
    encoding: str = GF2_MATRIX_ENCODING
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="GF2LinearSystem.schema_version"
        )
        _require_exact_string(self.field, GF2_FIELD, label="GF2LinearSystem.field")
        _require_exact_string(
            self.encoding,
            GF2_MATRIX_ENCODING,
            label="GF2LinearSystem.encoding",
        )
        require_exact_int(
            self.row_count,
            label="GF2LinearSystem.row_count",
            minimum=1,
            maximum=MAX_GF2_ROWS,
        )
        require_exact_int(
            self.column_count,
            label="GF2LinearSystem.column_count",
            minimum=1,
            maximum=MAX_GF2_COLUMNS,
        )
        if type(self.rows) is not tuple or len(self.rows) != self.row_count:
            raise GF2SchemaError(
                "GF2LinearSystem.rows must be an exact tuple matching row_count"
            )
        for index, row in enumerate(self.rows):
            require_bitstring(
                row,
                label=f"GF2LinearSystem.rows[{index}]",
                length=self.column_count,
            )
        require_bitstring(
            self.rhs, label="GF2LinearSystem.rhs", length=self.row_count
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "GF2LinearSystem":
        require_exact_keys(value, cls._FIELDS, label="GF2LinearSystem")
        require_schema_version(
            value["schema_version"], label="GF2LinearSystem.schema_version"
        )
        row_count = require_exact_int(
            value["row_count"],
            label="GF2LinearSystem.row_count",
            minimum=1,
            maximum=MAX_GF2_ROWS,
        )
        column_count = require_exact_int(
            value["column_count"],
            label="GF2LinearSystem.column_count",
            minimum=1,
            maximum=MAX_GF2_COLUMNS,
        )
        raw_rows = value["rows"]
        if type(raw_rows) is not list or len(raw_rows) != row_count:
            raise GF2SchemaError(
                "GF2LinearSystem.rows must be an exact array matching row_count"
            )
        return cls(
            rows=tuple(
                require_bitstring(
                    row,
                    label=f"GF2LinearSystem.rows[{index}]",
                    length=column_count,
                )
                for index, row in enumerate(raw_rows)
            ),
            rhs=require_bitstring(
                value["rhs"], label="GF2LinearSystem.rhs", length=row_count
            ),
            row_count=row_count,
            column_count=column_count,
            field=_require_exact_string(
                value["field"], GF2_FIELD, label="GF2LinearSystem.field"
            ),
            encoding=_require_exact_string(
                value["encoding"],
                GF2_MATRIX_ENCODING,
                label="GF2LinearSystem.encoding",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "GF2LinearSystem":
        return cls.from_dict(
            decode_canonical_object(payload, label="GF2LinearSystem")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "column_count": self.column_count,
            "encoding": self.encoding,
            "field": self.field,
            "rhs": self.rhs,
            "row_count": self.row_count,
            "rows": list(self.rows),
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="GF2LinearSystem")

    @property
    def payload_digest(self) -> str:
        return payload_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class GF2SolutionCertificate:
    """A proposed vector ``x`` bound to one exact linear-system payload."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"instance_payload_digest", "schema_version", "solution_bits"}
    )

    instance_payload_digest: str
    solution_bits: str
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="GF2SolutionCertificate.schema_version"
        )
        require_digest(
            self.instance_payload_digest,
            label="GF2SolutionCertificate.instance_payload_digest",
        )
        require_bitstring(
            self.solution_bits, label="GF2SolutionCertificate.solution_bits"
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "GF2SolutionCertificate":
        require_exact_keys(value, cls._FIELDS, label="GF2SolutionCertificate")
        return cls(
            instance_payload_digest=require_digest(
                value["instance_payload_digest"],
                label="GF2SolutionCertificate.instance_payload_digest",
            ),
            solution_bits=require_bitstring(
                value["solution_bits"],
                label="GF2SolutionCertificate.solution_bits",
            ),
            schema_version=require_schema_version(
                value["schema_version"],
                label="GF2SolutionCertificate.schema_version",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "GF2SolutionCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="GF2SolutionCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "instance_payload_digest": self.instance_payload_digest,
            "schema_version": self.schema_version,
            "solution_bits": self.solution_bits,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="GF2SolutionCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return payload_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class GF2InconsistencyCertificate:
    """A row combination proving ``0 = 1`` for one exact system."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"instance_payload_digest", "row_combination_bits", "schema_version"}
    )

    instance_payload_digest: str
    row_combination_bits: str
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version,
            label="GF2InconsistencyCertificate.schema_version",
        )
        require_digest(
            self.instance_payload_digest,
            label="GF2InconsistencyCertificate.instance_payload_digest",
        )
        require_bitstring(
            self.row_combination_bits,
            label="GF2InconsistencyCertificate.row_combination_bits",
        )

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "GF2InconsistencyCertificate":
        require_exact_keys(value, cls._FIELDS, label="GF2InconsistencyCertificate")
        return cls(
            instance_payload_digest=require_digest(
                value["instance_payload_digest"],
                label="GF2InconsistencyCertificate.instance_payload_digest",
            ),
            row_combination_bits=require_bitstring(
                value["row_combination_bits"],
                label="GF2InconsistencyCertificate.row_combination_bits",
            ),
            schema_version=require_schema_version(
                value["schema_version"],
                label="GF2InconsistencyCertificate.schema_version",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "GF2InconsistencyCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="GF2InconsistencyCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "instance_payload_digest": self.instance_payload_digest,
            "row_combination_bits": self.row_combination_bits,
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="GF2InconsistencyCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return payload_digest(self.to_bytes())


__all__ = [
    "GF2_FIELD",
    "GF2_MATRIX_ENCODING",
    "GF2InconsistencyCertificate",
    "GF2LinearSystem",
    "GF2SolutionCertificate",
    "MAX_GF2_COLUMNS",
    "MAX_GF2_ROWS",
]
