"""Strict wire models for the isolated :math:`R(3,3)=6` calibration.

A complete two-colouring stores only its red edges.  Every omitted edge of the
complete graph is blue.  Vertex names are the integers ``0`` through ``n-1``.
The schemas deliberately keep mathematical validity (for example, whether a
claimed triangle is monochromatic) separate from wire validity.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from proofgraph.canonical import sha256_digest

from .errors import RamseySchemaError
from .wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_keys,
    require_int,
    require_schema_version,
)


MAX_COLORING_VERTICES = 64
R33_VERTEX_COUNT = 6
R33_EDGE_COUNT = 15
R33_ASSIGNMENT_COUNT = 1 << R33_EDGE_COUNT

RED = "red"
BLUE = "blue"
COLORS = (RED, BLUE)

CANONICALIZATION_ALGORITHM = (
    "exhaustive-color-preserving-lex-red-upper-triangle-v1"
)
COVERAGE_ALGORITHM = "complete-assignment-table-least-witness-v1"
ASSIGNMENT_ENCODING = "lex-edge-order-red-bit-lsb-first-v1"
WITNESS_ENCODING = "two-times-lex-triangle-index-plus-blue-bit-v1"


def _require_permutation(values: tuple[int, ...], *, label: str) -> None:
    if type(values) is not tuple:
        raise RamseySchemaError(f"{label}: expected a tuple")
    for index, value in enumerate(values):
        require_int(value, label=f"{label}[{index}]", minimum=0)
    if tuple(sorted(values)) != tuple(range(len(values))):
        raise RamseySchemaError(f"{label}: must permute 0 through n-1 exactly")


@dataclass(frozen=True, slots=True)
class CompleteTwoColoring:
    """A canonical labelled red/blue colouring of every edge of ``K_n``."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "vertex_count", "red_edges"}
    )

    vertex_count: int
    red_edges: tuple[tuple[int, int], ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="CompleteTwoColoring.schema_version"
        )
        require_int(
            self.vertex_count,
            label="CompleteTwoColoring.vertex_count",
            minimum=0,
            maximum=MAX_COLORING_VERTICES,
        )
        if type(self.red_edges) is not tuple:
            raise RamseySchemaError("CompleteTwoColoring.red_edges must be a tuple")
        normalized: list[tuple[int, int]] = []
        for index, edge in enumerate(self.red_edges):
            if type(edge) is not tuple or len(edge) != 2:
                raise RamseySchemaError(
                    f"CompleteTwoColoring.red_edges[{index}] must be a two-integer tuple"
                )
            left = require_int(
                edge[0],
                label=f"CompleteTwoColoring.red_edges[{index}][0]",
                minimum=0,
            )
            right = require_int(
                edge[1],
                label=f"CompleteTwoColoring.red_edges[{index}][1]",
                minimum=0,
            )
            if left >= right:
                raise RamseySchemaError(
                    f"CompleteTwoColoring.red_edges[{index}] must satisfy u < v"
                )
            if right >= self.vertex_count:
                raise RamseySchemaError(
                    f"CompleteTwoColoring.red_edges[{index}] has an out-of-range endpoint"
                )
            normalized.append((left, right))
        if tuple(normalized) != tuple(sorted(set(normalized))):
            raise RamseySchemaError(
                "CompleteTwoColoring.red_edges must be strictly sorted and unique"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CompleteTwoColoring":
        require_exact_keys(value, cls._FIELDS, label="CompleteTwoColoring")
        require_schema_version(
            value["schema_version"], label="CompleteTwoColoring.schema_version"
        )
        vertex_count = require_int(
            value["vertex_count"],
            label="CompleteTwoColoring.vertex_count",
            minimum=0,
            maximum=MAX_COLORING_VERTICES,
        )
        raw_edges = value["red_edges"]
        if type(raw_edges) is not list:
            raise RamseySchemaError("CompleteTwoColoring.red_edges must be an array")
        edges: list[tuple[int, int]] = []
        for index, edge in enumerate(raw_edges):
            if type(edge) is not list or len(edge) != 2:
                raise RamseySchemaError(
                    f"CompleteTwoColoring.red_edges[{index}] must be a two-element array"
                )
            edges.append(
                (
                    require_int(
                        edge[0],
                        label=f"CompleteTwoColoring.red_edges[{index}][0]",
                        minimum=0,
                    ),
                    require_int(
                        edge[1],
                        label=f"CompleteTwoColoring.red_edges[{index}][1]",
                        minimum=0,
                    ),
                )
            )
        return cls(vertex_count=vertex_count, red_edges=tuple(edges))

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CompleteTwoColoring":
        return cls.from_dict(
            decode_canonical_object(payload, label="CompleteTwoColoring")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "red_edges": [[left, right] for left, right in self.red_edges],
            "schema_version": self.schema_version,
            "vertex_count": self.vertex_count,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="CompleteTwoColoring")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class MonochromaticTriangleWitness:
    """A claimed sorted monochromatic triple, bound to one exact colouring."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "coloring_payload_digest", "vertices", "color"}
    )

    coloring_payload_digest: str
    vertices: tuple[int, int, int]
    color: str
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version,
            label="MonochromaticTriangleWitness.schema_version",
        )
        require_digest(
            self.coloring_payload_digest,
            label="MonochromaticTriangleWitness.coloring_payload_digest",
        )
        if type(self.vertices) is not tuple or len(self.vertices) != 3:
            raise RamseySchemaError(
                "MonochromaticTriangleWitness.vertices must be a three-integer tuple"
            )
        for index, vertex in enumerate(self.vertices):
            require_int(
                vertex,
                label=f"MonochromaticTriangleWitness.vertices[{index}]",
                minimum=0,
            )
        if not (self.vertices[0] < self.vertices[1] < self.vertices[2]):
            raise RamseySchemaError(
                "MonochromaticTriangleWitness.vertices must be strictly increasing"
            )
        if type(self.color) is not str or self.color not in COLORS:
            raise RamseySchemaError(
                "MonochromaticTriangleWitness.color must be 'red' or 'blue'"
            )

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "MonochromaticTriangleWitness":
        require_exact_keys(value, cls._FIELDS, label="MonochromaticTriangleWitness")
        require_schema_version(
            value["schema_version"],
            label="MonochromaticTriangleWitness.schema_version",
        )
        raw_vertices = value["vertices"]
        if type(raw_vertices) is not list or len(raw_vertices) != 3:
            raise RamseySchemaError(
                "MonochromaticTriangleWitness.vertices must be a three-element array"
            )
        color = value["color"]
        if type(color) is not str:
            raise RamseySchemaError(
                "MonochromaticTriangleWitness.color must be a string"
            )
        return cls(
            coloring_payload_digest=require_digest(
                value["coloring_payload_digest"],
                label="MonochromaticTriangleWitness.coloring_payload_digest",
            ),
            vertices=tuple(
                require_int(
                    vertex,
                    label=f"MonochromaticTriangleWitness.vertices[{index}]",
                    minimum=0,
                )
                for index, vertex in enumerate(raw_vertices)
            ),  # type: ignore[arg-type]
            color=color,
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "MonochromaticTriangleWitness":
        return cls.from_dict(
            decode_canonical_object(payload, label="MonochromaticTriangleWitness")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "color": self.color,
            "coloring_payload_digest": self.coloring_payload_digest,
            "schema_version": self.schema_version,
            "vertices": list(self.vertices),
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="MonochromaticTriangleWitness"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class ColorCanonicalizationCertificate:
    """Replay data for exhaustive vertex-only colouring canonicalization."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "algorithm",
            "source_payload_digest",
            "canonical_payload_digest",
            "old_to_new",
            "canonical_red_bits",
        }
    )

    source_payload_digest: str
    canonical_payload_digest: str
    old_to_new: tuple[int, ...]
    canonical_red_bits: str
    algorithm: str = CANONICALIZATION_ALGORITHM
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version,
            label="ColorCanonicalizationCertificate.schema_version",
        )
        if (
            type(self.algorithm) is not str
            or self.algorithm != CANONICALIZATION_ALGORITHM
        ):
            raise RamseySchemaError(
                "ColorCanonicalizationCertificate.algorithm is unsupported"
            )
        require_digest(
            self.source_payload_digest,
            label="ColorCanonicalizationCertificate.source_payload_digest",
        )
        require_digest(
            self.canonical_payload_digest,
            label="ColorCanonicalizationCertificate.canonical_payload_digest",
        )
        _require_permutation(
            self.old_to_new,
            label="ColorCanonicalizationCertificate.old_to_new",
        )
        expected_bits = len(self.old_to_new) * (len(self.old_to_new) - 1) // 2
        if (
            type(self.canonical_red_bits) is not str
            or len(self.canonical_red_bits) != expected_bits
            or any(bit not in "01" for bit in self.canonical_red_bits)
        ):
            raise RamseySchemaError(
                "ColorCanonicalizationCertificate.canonical_red_bits has the wrong shape"
            )

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "ColorCanonicalizationCertificate":
        require_exact_keys(
            value, cls._FIELDS, label="ColorCanonicalizationCertificate"
        )
        require_schema_version(
            value["schema_version"],
            label="ColorCanonicalizationCertificate.schema_version",
        )
        raw_permutation = value["old_to_new"]
        if type(raw_permutation) is not list:
            raise RamseySchemaError(
                "ColorCanonicalizationCertificate.old_to_new must be an array"
            )
        bits = value["canonical_red_bits"]
        algorithm = value["algorithm"]
        if type(bits) is not str or type(algorithm) is not str:
            raise RamseySchemaError(
                "ColorCanonicalizationCertificate algorithm and bits must be strings"
            )
        return cls(
            source_payload_digest=require_digest(
                value["source_payload_digest"],
                label="ColorCanonicalizationCertificate.source_payload_digest",
            ),
            canonical_payload_digest=require_digest(
                value["canonical_payload_digest"],
                label="ColorCanonicalizationCertificate.canonical_payload_digest",
            ),
            old_to_new=tuple(
                require_int(
                    vertex,
                    label=f"ColorCanonicalizationCertificate.old_to_new[{index}]",
                    minimum=0,
                )
                for index, vertex in enumerate(raw_permutation)
            ),
            canonical_red_bits=bits,
            algorithm=algorithm,
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ColorCanonicalizationCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="ColorCanonicalizationCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "canonical_payload_digest": self.canonical_payload_digest,
            "canonical_red_bits": self.canonical_red_bits,
            "old_to_new": list(self.old_to_new),
            "schema_version": self.schema_version,
            "source_payload_digest": self.source_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="ColorCanonicalizationCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class K6CoverageCertificate:
    """An untrusted table claiming a least witness for every K6 colouring.

    Entries are ``(assignment_code, witness_code)`` pairs.  Shape validation
    intentionally does not require completeness, order, or correct witnesses;
    both coverage verifiers replay those semantic obligations independently.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "algorithm",
            "vertex_count",
            "assignment_encoding",
            "witness_encoding",
            "entries",
        }
    )

    entries: tuple[tuple[int, int], ...]
    vertex_count: int = R33_VERTEX_COUNT
    algorithm: str = COVERAGE_ALGORITHM
    assignment_encoding: str = ASSIGNMENT_ENCODING
    witness_encoding: str = WITNESS_ENCODING
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="K6CoverageCertificate.schema_version"
        )
        require_int(
            self.vertex_count,
            label="K6CoverageCertificate.vertex_count",
        )
        if self.vertex_count != R33_VERTEX_COUNT:
            raise RamseySchemaError(
                f"K6CoverageCertificate.vertex_count must be {R33_VERTEX_COUNT}"
            )
        if type(self.algorithm) is not str or self.algorithm != COVERAGE_ALGORITHM:
            raise RamseySchemaError("K6CoverageCertificate.algorithm is unsupported")
        if (
            type(self.assignment_encoding) is not str
            or self.assignment_encoding != ASSIGNMENT_ENCODING
        ):
            raise RamseySchemaError(
                "K6CoverageCertificate.assignment_encoding is unsupported"
            )
        if (
            type(self.witness_encoding) is not str
            or self.witness_encoding != WITNESS_ENCODING
        ):
            raise RamseySchemaError(
                "K6CoverageCertificate.witness_encoding is unsupported"
            )
        if type(self.entries) is not tuple:
            raise RamseySchemaError("K6CoverageCertificate.entries must be a tuple")
        if len(self.entries) > R33_ASSIGNMENT_COUNT:
            raise RamseySchemaError(
                "K6CoverageCertificate.entries exceeds the complete K6 assignment space"
            )
        for index, entry in enumerate(self.entries):
            if type(entry) is not tuple or len(entry) != 2:
                raise RamseySchemaError(
                    f"K6CoverageCertificate.entries[{index}] must be an integer pair"
                )
            require_int(
                entry[0],
                label=f"K6CoverageCertificate.entries[{index}][0]",
                minimum=0,
                maximum=R33_ASSIGNMENT_COUNT - 1,
            )
            require_int(
                entry[1],
                label=f"K6CoverageCertificate.entries[{index}][1]",
                minimum=0,
                maximum=39,
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "K6CoverageCertificate":
        require_exact_keys(value, cls._FIELDS, label="K6CoverageCertificate")
        require_schema_version(
            value["schema_version"], label="K6CoverageCertificate.schema_version"
        )
        raw_entries = value["entries"]
        if type(raw_entries) is not list:
            raise RamseySchemaError("K6CoverageCertificate.entries must be an array")
        entries: list[tuple[int, int]] = []
        for index, entry in enumerate(raw_entries):
            if type(entry) is not list or len(entry) != 2:
                raise RamseySchemaError(
                    f"K6CoverageCertificate.entries[{index}] must be a two-element array"
                )
            entries.append(
                (
                    require_int(
                        entry[0],
                        label=f"K6CoverageCertificate.entries[{index}][0]",
                        minimum=0,
                        maximum=R33_ASSIGNMENT_COUNT - 1,
                    ),
                    require_int(
                        entry[1],
                        label=f"K6CoverageCertificate.entries[{index}][1]",
                        minimum=0,
                        maximum=39,
                    ),
                )
            )
        algorithm = value["algorithm"]
        assignment_encoding = value["assignment_encoding"]
        witness_encoding = value["witness_encoding"]
        if any(
            type(item) is not str
            for item in (algorithm, assignment_encoding, witness_encoding)
        ):
            raise RamseySchemaError(
                "K6CoverageCertificate encoding identifiers must be strings"
            )
        return cls(
            entries=tuple(entries),
            vertex_count=require_int(
                value["vertex_count"],
                label="K6CoverageCertificate.vertex_count",
            ),
            algorithm=algorithm,
            assignment_encoding=assignment_encoding,
            witness_encoding=witness_encoding,
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "K6CoverageCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="K6CoverageCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "assignment_encoding": self.assignment_encoding,
            "entries": [[assignment, witness] for assignment, witness in self.entries],
            "schema_version": self.schema_version,
            "vertex_count": self.vertex_count,
            "witness_encoding": self.witness_encoding,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="K6CoverageCertificate")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "ASSIGNMENT_ENCODING",
    "BLUE",
    "CANONICALIZATION_ALGORITHM",
    "COLORS",
    "COVERAGE_ALGORITHM",
    "ColorCanonicalizationCertificate",
    "CompleteTwoColoring",
    "K6CoverageCertificate",
    "MAX_COLORING_VERTICES",
    "MonochromaticTriangleWitness",
    "R33_ASSIGNMENT_COUNT",
    "R33_EDGE_COUNT",
    "R33_VERTEX_COUNT",
    "RED",
    "WITNESS_ENCODING",
]
