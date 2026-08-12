"""Strict normalized scopes for finite simple undirected graphs."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from proofgraph.canonical import sha256_digest

from .errors import GraphSchemaError
from .wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_exact_keys,
    require_int,
    require_schema_version,
    require_string,
)


FINITE_SIMPLE_GRAPH_SCOPE_TYPE = "finite-simple-undirected-order-interval-v1"
FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA = "proofgraph.graphs/FiniteSimpleGraphScope@1"


@dataclass(frozen=True, slots=True)
class FiniteSimpleGraphScope:
    """An inclusive interval of orders of finite simple undirected graphs.

    ``maximum_vertex_count=None`` represents an omitted upper bound in the
    wire format.  JSON ``null`` is deliberately not an alternative spelling:
    the canonical unbounded form omits ``maximum_vertex_count`` entirely.
    """

    _REQUIRED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "scope_type", "minimum_vertex_count"}
    )
    _BOUNDED_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {*_REQUIRED_FIELDS, "maximum_vertex_count"}
    )

    minimum_vertex_count: int
    maximum_vertex_count: int | None = None
    scope_type: str = FINITE_SIMPLE_GRAPH_SCOPE_TYPE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="FiniteSimpleGraphScope.schema_version"
        )
        if self.scope_type != FINITE_SIMPLE_GRAPH_SCOPE_TYPE:
            raise GraphSchemaError("FiniteSimpleGraphScope.scope_type is unsupported")
        require_int(
            self.minimum_vertex_count,
            label="FiniteSimpleGraphScope.minimum_vertex_count",
            minimum=0,
        )
        if self.maximum_vertex_count is not None:
            require_int(
                self.maximum_vertex_count,
                label="FiniteSimpleGraphScope.maximum_vertex_count",
                minimum=0,
            )
            if self.maximum_vertex_count < self.minimum_vertex_count:
                raise GraphSchemaError(
                    "FiniteSimpleGraphScope.maximum_vertex_count must be at least "
                    "minimum_vertex_count"
                )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FiniteSimpleGraphScope":
        if type(value) is not dict:
            raise GraphSchemaError("FiniteSimpleGraphScope: expected an object")
        expected = (
            cls._BOUNDED_FIELDS
            if "maximum_vertex_count" in value
            else cls._REQUIRED_FIELDS
        )
        require_exact_keys(value, expected, label="FiniteSimpleGraphScope")
        require_schema_version(
            value["schema_version"],
            label="FiniteSimpleGraphScope.schema_version",
        )
        scope_type = require_string(
            value["scope_type"], label="FiniteSimpleGraphScope.scope_type"
        )
        maximum: int | None = None
        if "maximum_vertex_count" in value:
            # In particular, explicit JSON null is rejected here.
            maximum = require_int(
                value["maximum_vertex_count"],
                label="FiniteSimpleGraphScope.maximum_vertex_count",
                minimum=0,
            )
        return cls(
            minimum_vertex_count=require_int(
                value["minimum_vertex_count"],
                label="FiniteSimpleGraphScope.minimum_vertex_count",
                minimum=0,
            ),
            maximum_vertex_count=maximum,
            scope_type=scope_type,
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FiniteSimpleGraphScope":
        return cls.from_dict(
            decode_canonical_object(payload, label="FiniteSimpleGraphScope")
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "minimum_vertex_count": self.minimum_vertex_count,
            "schema_version": self.schema_version,
            "scope_type": self.scope_type,
        }
        if self.maximum_vertex_count is not None:
            result["maximum_vertex_count"] = self.maximum_vertex_count
        return result

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="FiniteSimpleGraphScope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA",
    "FINITE_SIMPLE_GRAPH_SCOPE_TYPE",
    "FiniteSimpleGraphScope",
]
