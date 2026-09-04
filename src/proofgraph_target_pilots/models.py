"""Strict canonical candidate certificates for the target bake-off.

The models bind candidates to exact ``SimpleGraph`` bytes.  They intentionally
contain no validator receipt, artifact registration, or mathematical-authority
field: successful decoding is only syntax, and successful predicates are only
local semantic replay.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final, TypeAlias

from proofgraph.canonical import sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_canonical_digest,
    require_exact_keys,
    require_int,
    require_schema_version,
)


TARGET_PILOT_AUTHORITY_ENABLED: Final[bool] = False
TOTAL_COLOR_COUNT: Final[int] = 8
Triangle: TypeAlias = tuple[int, int, int]
Edge: TypeAlias = tuple[int, int]


def _require_color_tuple(value: object, *, label: str) -> tuple[int, ...]:
    if type(value) is not tuple:
        raise GraphSchemaError(f"{label} must be a tuple")
    result: list[int] = []
    for index, item in enumerate(value):
        color = require_int(
            item,
            label=f"{label}[{index}]",
            minimum=0,
        )
        if color >= TOTAL_COLOR_COUNT:
            raise GraphSchemaError(
                f"{label}[{index}] must be less than {TOTAL_COLOR_COUNT}"
            )
        result.append(color)
    return tuple(result)


def _colors_from_json(value: object, *, label: str) -> tuple[int, ...]:
    if type(value) is not list:
        raise GraphSchemaError(f"{label} must be an array")
    result = tuple(
        require_int(
            item,
            label=f"{label}[{index}]",
            minimum=0,
        )
        for index, item in enumerate(value)
    )
    if any(item >= TOTAL_COLOR_COUNT for item in result):
        raise GraphSchemaError(
            f"{label} colors must be less than {TOTAL_COLOR_COUNT}"
        )
    return result


def _require_vertices(value: object, *, label: str, nonempty: bool) -> tuple[int, ...]:
    if type(value) is not tuple:
        raise GraphSchemaError(f"{label} must be a tuple")
    result = tuple(
        require_int(item, label=f"{label}[{index}]", minimum=0)
        for index, item in enumerate(value)
    )
    if (nonempty and not result) or result != tuple(sorted(set(result))):
        qualifier = "nonempty, " if nonempty else ""
        raise GraphSchemaError(
            f"{label} must be {qualifier}strictly increasing and unique"
        )
    return result


def _vertices_from_json(
    value: object, *, label: str, nonempty: bool
) -> tuple[int, ...]:
    if type(value) is not list:
        raise GraphSchemaError(f"{label} must be an array")
    return _require_vertices(tuple(value), label=label, nonempty=nonempty)


def _require_edges(value: object, *, label: str) -> tuple[Edge, ...]:
    if type(value) is not tuple:
        raise GraphSchemaError(f"{label} must be a tuple")
    result: list[Edge] = []
    for index, edge in enumerate(value):
        if type(edge) is not tuple or len(edge) != 2:
            raise GraphSchemaError(f"{label}[{index}] must be a two-integer tuple")
        left = require_int(edge[0], label=f"{label}[{index}][0]", minimum=0)
        right = require_int(edge[1], label=f"{label}[{index}][1]", minimum=0)
        if left >= right:
            raise GraphSchemaError(f"{label}[{index}] must satisfy u < v")
        result.append((left, right))
    normalized = tuple(result)
    if normalized != tuple(sorted(set(normalized))):
        raise GraphSchemaError(f"{label} must be strictly sorted and unique")
    return normalized


def _edges_from_json(value: object, *, label: str) -> tuple[Edge, ...]:
    if type(value) is not list:
        raise GraphSchemaError(f"{label} must be an array")
    converted: list[Edge] = []
    for index, edge in enumerate(value):
        if type(edge) is not list or len(edge) != 2:
            raise GraphSchemaError(f"{label}[{index}] must be a two-element array")
        converted.append((edge[0], edge[1]))  # type: ignore[arg-type]
    return _require_edges(tuple(converted), label=label)


def _require_triangles(value: object, *, label: str) -> tuple[Triangle, ...]:
    if type(value) is not tuple:
        raise GraphSchemaError(f"{label} must be a tuple")
    result: list[Triangle] = []
    for index, triangle in enumerate(value):
        if type(triangle) is not tuple or len(triangle) != 3:
            raise GraphSchemaError(
                f"{label}[{index}] must be a three-integer tuple"
            )
        vertices = tuple(
            require_int(
                item,
                label=f"{label}[{index}][{offset}]",
                minimum=0,
            )
            for offset, item in enumerate(triangle)
        )
        if vertices != tuple(sorted(set(vertices))):
            raise GraphSchemaError(
                f"{label}[{index}] must contain three increasing vertices"
            )
        result.append(vertices)  # type: ignore[arg-type]
    normalized = tuple(result)
    if normalized != tuple(sorted(set(normalized))):
        raise GraphSchemaError(f"{label} must be strictly sorted and unique")
    return normalized


def _triangles_from_json(value: object, *, label: str) -> tuple[Triangle, ...]:
    if type(value) is not list:
        raise GraphSchemaError(f"{label} must be an array")
    converted: list[Triangle] = []
    for index, triangle in enumerate(value):
        if type(triangle) is not list or len(triangle) != 3:
            raise GraphSchemaError(f"{label}[{index}] must be a three-element array")
        converted.append((triangle[0], triangle[1], triangle[2]))  # type: ignore[arg-type]
    return _require_triangles(tuple(converted), label=label)


@dataclass(frozen=True, slots=True)
class TotalColoringCertificate:
    """One total eight-coloring in graph vertex/edge wire order."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "graph_payload_digest",
            "color_count",
            "vertex_colors",
            "edge_colors",
        }
    )

    graph_payload_digest: str
    vertex_colors: tuple[int, ...]
    edge_colors: tuple[int, ...]
    color_count: int = TOTAL_COLOR_COUNT
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="TotalColoringCertificate.schema_version"
        )
        require_canonical_digest(
            self.graph_payload_digest,
            label="TotalColoringCertificate.graph_payload_digest",
        )
        if self.color_count != TOTAL_COLOR_COUNT:
            raise GraphSchemaError(
                f"TotalColoringCertificate.color_count must be {TOTAL_COLOR_COUNT}"
            )
        _require_color_tuple(
            self.vertex_colors, label="TotalColoringCertificate.vertex_colors"
        )
        _require_color_tuple(
            self.edge_colors, label="TotalColoringCertificate.edge_colors"
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TotalColoringCertificate":
        require_exact_keys(value, cls._FIELDS, label="TotalColoringCertificate")
        return cls(
            schema_version=require_schema_version(
                value["schema_version"],
                label="TotalColoringCertificate.schema_version",
            ),
            graph_payload_digest=require_canonical_digest(
                value["graph_payload_digest"],
                label="TotalColoringCertificate.graph_payload_digest",
            ),
            color_count=require_int(
                value["color_count"],
                label="TotalColoringCertificate.color_count",
                minimum=0,
            ),
            vertex_colors=_colors_from_json(
                value["vertex_colors"],
                label="TotalColoringCertificate.vertex_colors",
            ),
            edge_colors=_colors_from_json(
                value["edge_colors"], label="TotalColoringCertificate.edge_colors"
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="TotalColoringCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "color_count": self.color_count,
            "edge_colors": list(self.edge_colors),
            "graph_payload_digest": self.graph_payload_digest,
            "schema_version": self.schema_version,
            "vertex_colors": list(self.vertex_colors),
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="TotalColoringCertificate")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class TuzaPackingCoverCertificate:
    """A triangle packing and transversal proving ``tau <= 2 nu``."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "graph_payload_digest", "packing", "cover_edges"}
    )

    graph_payload_digest: str
    packing: tuple[Triangle, ...]
    cover_edges: tuple[Edge, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="TuzaPackingCoverCertificate.schema_version"
        )
        require_canonical_digest(
            self.graph_payload_digest,
            label="TuzaPackingCoverCertificate.graph_payload_digest",
        )
        _require_triangles(self.packing, label="TuzaPackingCoverCertificate.packing")
        _require_edges(
            self.cover_edges, label="TuzaPackingCoverCertificate.cover_edges"
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TuzaPackingCoverCertificate":
        require_exact_keys(value, cls._FIELDS, label="TuzaPackingCoverCertificate")
        return cls(
            schema_version=require_schema_version(
                value["schema_version"],
                label="TuzaPackingCoverCertificate.schema_version",
            ),
            graph_payload_digest=require_canonical_digest(
                value["graph_payload_digest"],
                label="TuzaPackingCoverCertificate.graph_payload_digest",
            ),
            packing=_triangles_from_json(
                value["packing"], label="TuzaPackingCoverCertificate.packing"
            ),
            cover_edges=_edges_from_json(
                value["cover_edges"],
                label="TuzaPackingCoverCertificate.cover_edges",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TuzaPackingCoverCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="TuzaPackingCoverCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cover_edges": [list(edge) for edge in self.cover_edges],
            "graph_payload_digest": self.graph_payload_digest,
            "packing": [list(triangle) for triangle in self.packing],
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="TuzaPackingCoverCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class TuzaReducibleVertexSetCertificate:
    """Puleo-style local packing/cover witness for a reducible vertex set."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "graph_payload_digest",
            "reduced_vertices",
            "packing",
            "cover_edges",
        }
    )

    graph_payload_digest: str
    reduced_vertices: tuple[int, ...]
    packing: tuple[Triangle, ...]
    cover_edges: tuple[Edge, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version,
            label="TuzaReducibleVertexSetCertificate.schema_version",
        )
        require_canonical_digest(
            self.graph_payload_digest,
            label="TuzaReducibleVertexSetCertificate.graph_payload_digest",
        )
        _require_vertices(
            self.reduced_vertices,
            label="TuzaReducibleVertexSetCertificate.reduced_vertices",
            nonempty=True,
        )
        _require_triangles(
            self.packing, label="TuzaReducibleVertexSetCertificate.packing"
        )
        _require_edges(
            self.cover_edges,
            label="TuzaReducibleVertexSetCertificate.cover_edges",
        )

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "TuzaReducibleVertexSetCertificate":
        require_exact_keys(
            value, cls._FIELDS, label="TuzaReducibleVertexSetCertificate"
        )
        return cls(
            schema_version=require_schema_version(
                value["schema_version"],
                label="TuzaReducibleVertexSetCertificate.schema_version",
            ),
            graph_payload_digest=require_canonical_digest(
                value["graph_payload_digest"],
                label="TuzaReducibleVertexSetCertificate.graph_payload_digest",
            ),
            reduced_vertices=_vertices_from_json(
                value["reduced_vertices"],
                label="TuzaReducibleVertexSetCertificate.reduced_vertices",
                nonempty=True,
            ),
            packing=_triangles_from_json(
                value["packing"],
                label="TuzaReducibleVertexSetCertificate.packing",
            ),
            cover_edges=_edges_from_json(
                value["cover_edges"],
                label="TuzaReducibleVertexSetCertificate.cover_edges",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TuzaReducibleVertexSetCertificate":
        return cls.from_dict(
            decode_canonical_object(
                payload, label="TuzaReducibleVertexSetCertificate"
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cover_edges": [list(edge) for edge in self.cover_edges],
            "graph_payload_digest": self.graph_payload_digest,
            "packing": [list(triangle) for triangle in self.packing],
            "reduced_vertices": list(self.reduced_vertices),
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="TuzaReducibleVertexSetCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "Edge",
    "TARGET_PILOT_AUTHORITY_ENABLED",
    "TOTAL_COLOR_COUNT",
    "TotalColoringCertificate",
    "Triangle",
    "TuzaPackingCoverCertificate",
    "TuzaReducibleVertexSetCertificate",
]
