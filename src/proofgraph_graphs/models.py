"""Frozen exact wire models for the first graph-pack slice."""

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
    require_canonical_digest,
    require_exact_keys,
    require_int,
    require_schema_version,
    require_string,
)


def _require_permutation(values: tuple[int, ...], *, label: str) -> None:
    if type(values) is not tuple:
        raise GraphSchemaError(f"{label}: expected a tuple")
    for index, value in enumerate(values):
        require_int(value, label=f"{label}[{index}]", minimum=0)
    if tuple(sorted(values)) != tuple(range(len(values))):
        raise GraphSchemaError(f"{label}: must permute 0 through n-1 exactly")


def _require_string_value(value: object, *, label: str) -> str:
    if type(value) is not str:
        raise GraphSchemaError(f"{label}: expected a string")
    return value


@dataclass(frozen=True, slots=True)
class SimpleGraph:
    """Canonical labeled finite simple undirected graph."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "vertex_count", "edges"}
    )

    vertex_count: int
    edges: tuple[tuple[int, int], ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="SimpleGraph.schema_version")
        require_int(self.vertex_count, label="SimpleGraph.vertex_count", minimum=0)
        if type(self.edges) is not tuple:
            raise GraphSchemaError("SimpleGraph.edges must be a tuple")
        normalized: list[tuple[int, int]] = []
        for index, edge in enumerate(self.edges):
            if type(edge) is not tuple or len(edge) != 2:
                raise GraphSchemaError(
                    f"SimpleGraph.edges[{index}] must be a two-integer tuple"
                )
            left = require_int(
                edge[0], label=f"SimpleGraph.edges[{index}][0]", minimum=0
            )
            right = require_int(
                edge[1], label=f"SimpleGraph.edges[{index}][1]", minimum=0
            )
            if left >= right:
                raise GraphSchemaError(
                    f"SimpleGraph.edges[{index}] must satisfy u < v"
                )
            if right >= self.vertex_count:
                raise GraphSchemaError(
                    f"SimpleGraph.edges[{index}] has an out-of-range endpoint"
                )
            normalized.append((left, right))
        if tuple(normalized) != tuple(sorted(set(normalized))):
            raise GraphSchemaError(
                "SimpleGraph.edges must be strictly lexicographically sorted and unique"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SimpleGraph":
        require_exact_keys(value, cls._FIELDS, label="SimpleGraph")
        require_schema_version(value["schema_version"], label="SimpleGraph.schema_version")
        vertex_count = require_int(
            value["vertex_count"], label="SimpleGraph.vertex_count", minimum=0
        )
        raw_edges = value["edges"]
        if type(raw_edges) is not list:
            raise GraphSchemaError("SimpleGraph.edges must be an array")
        edges: list[tuple[int, int]] = []
        for index, edge in enumerate(raw_edges):
            if type(edge) is not list or len(edge) != 2:
                raise GraphSchemaError(
                    f"SimpleGraph.edges[{index}] must be a two-element array"
                )
            edges.append(
                (
                    require_int(
                        edge[0], label=f"SimpleGraph.edges[{index}][0]", minimum=0
                    ),
                    require_int(
                        edge[1], label=f"SimpleGraph.edges[{index}][1]", minimum=0
                    ),
                )
            )
        return cls(vertex_count=vertex_count, edges=tuple(edges))

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SimpleGraph":
        return cls.from_dict(decode_canonical_object(payload, label="SimpleGraph"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "edges": [[left, right] for left, right in self.edges],
            "schema_version": self.schema_version,
            "vertex_count": self.vertex_count,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="SimpleGraph")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class GraphIsomorphismCertificate:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "source_payload_digest", "target_payload_digest", "old_to_new"}
    )

    source_payload_digest: str
    target_payload_digest: str
    old_to_new: tuple[int, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="GraphIsomorphismCertificate.schema_version"
        )
        require_canonical_digest(
            self.source_payload_digest,
            label="GraphIsomorphismCertificate.source_payload_digest",
        )
        require_canonical_digest(
            self.target_payload_digest,
            label="GraphIsomorphismCertificate.target_payload_digest",
        )
        _require_permutation(
            self.old_to_new, label="GraphIsomorphismCertificate.old_to_new"
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "GraphIsomorphismCertificate":
        require_exact_keys(value, cls._FIELDS, label="GraphIsomorphismCertificate")
        require_schema_version(
            value["schema_version"],
            label="GraphIsomorphismCertificate.schema_version",
        )
        raw = value["old_to_new"]
        if type(raw) is not list:
            raise GraphSchemaError(
                "GraphIsomorphismCertificate.old_to_new must be an array"
            )
        return cls(
            source_payload_digest=require_canonical_digest(
                value["source_payload_digest"],
                label="GraphIsomorphismCertificate.source_payload_digest",
            ),
            target_payload_digest=require_canonical_digest(
                value["target_payload_digest"],
                label="GraphIsomorphismCertificate.target_payload_digest",
            ),
            old_to_new=tuple(
                require_int(
                    item,
                    label=f"GraphIsomorphismCertificate.old_to_new[{index}]",
                    minimum=0,
                )
                for index, item in enumerate(raw)
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "GraphIsomorphismCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="GraphIsomorphismCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_to_new": list(self.old_to_new),
            "schema_version": self.schema_version,
            "source_payload_digest": self.source_payload_digest,
            "target_payload_digest": self.target_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="GraphIsomorphismCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class GraphCanonicalizationCertificate:
    ALGORITHM: ClassVar[str] = "exhaustive-lex-upper-triangle-v1"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "algorithm",
            "source_payload_digest",
            "canonical_payload_digest",
            "old_to_new",
            "canonical_bits",
        }
    )

    source_payload_digest: str
    canonical_payload_digest: str
    old_to_new: tuple[int, ...]
    canonical_bits: str
    algorithm: str = ALGORITHM
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version,
            label="GraphCanonicalizationCertificate.schema_version",
        )
        if self.algorithm != self.ALGORITHM:
            raise GraphSchemaError(
                "GraphCanonicalizationCertificate.algorithm is unsupported"
            )
        require_canonical_digest(
            self.source_payload_digest,
            label="GraphCanonicalizationCertificate.source_payload_digest",
        )
        require_canonical_digest(
            self.canonical_payload_digest,
            label="GraphCanonicalizationCertificate.canonical_payload_digest",
        )
        _require_permutation(
            self.old_to_new, label="GraphCanonicalizationCertificate.old_to_new"
        )
        if type(self.canonical_bits) is not str or any(
            bit not in "01" for bit in self.canonical_bits
        ):
            raise GraphSchemaError(
                "GraphCanonicalizationCertificate.canonical_bits must be a bit string"
            )

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "GraphCanonicalizationCertificate":
        require_exact_keys(value, cls._FIELDS, label="GraphCanonicalizationCertificate")
        require_schema_version(
            value["schema_version"],
            label="GraphCanonicalizationCertificate.schema_version",
        )
        raw = value["old_to_new"]
        if type(raw) is not list:
            raise GraphSchemaError(
                "GraphCanonicalizationCertificate.old_to_new must be an array"
            )
        return cls(
            algorithm=require_string(
                value["algorithm"],
                label="GraphCanonicalizationCertificate.algorithm",
            ),
            source_payload_digest=require_canonical_digest(
                value["source_payload_digest"],
                label="GraphCanonicalizationCertificate.source_payload_digest",
            ),
            canonical_payload_digest=require_canonical_digest(
                value["canonical_payload_digest"],
                label="GraphCanonicalizationCertificate.canonical_payload_digest",
            ),
            old_to_new=tuple(
                require_int(
                    item,
                    label=f"GraphCanonicalizationCertificate.old_to_new[{index}]",
                    minimum=0,
                )
                for index, item in enumerate(raw)
            ),
            canonical_bits=_require_string_value(
                value["canonical_bits"],
                label="GraphCanonicalizationCertificate.canonical_bits",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "GraphCanonicalizationCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="GraphCanonicalizationCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "canonical_bits": self.canonical_bits,
            "canonical_payload_digest": self.canonical_payload_digest,
            "old_to_new": list(self.old_to_new),
            "schema_version": self.schema_version,
            "source_payload_digest": self.source_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="GraphCanonicalizationCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class OddCycleWitness:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "graph_payload_digest", "cycle_vertices"}
    )

    graph_payload_digest: str
    cycle_vertices: tuple[int, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="OddCycleWitness.schema_version")
        require_canonical_digest(
            self.graph_payload_digest, label="OddCycleWitness.graph_payload_digest"
        )
        if type(self.cycle_vertices) is not tuple:
            raise GraphSchemaError("OddCycleWitness.cycle_vertices must be a tuple")
        for index, vertex in enumerate(self.cycle_vertices):
            require_int(
                vertex,
                label=f"OddCycleWitness.cycle_vertices[{index}]",
                minimum=0,
            )
        if len(self.cycle_vertices) < 3 or len(self.cycle_vertices) % 2 == 0:
            raise GraphSchemaError(
                "OddCycleWitness.cycle_vertices must have odd length at least three"
            )
        if len(set(self.cycle_vertices)) != len(self.cycle_vertices):
            raise GraphSchemaError("OddCycleWitness.cycle_vertices must be distinct")
        if self.cycle_vertices[0] != min(self.cycle_vertices):
            raise GraphSchemaError(
                "OddCycleWitness cycle must start at its least vertex"
            )
        reverse = (self.cycle_vertices[0], *reversed(self.cycle_vertices[1:]))
        if self.cycle_vertices > reverse:
            raise GraphSchemaError(
                "OddCycleWitness cycle direction must be lexicographically canonical"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "OddCycleWitness":
        require_exact_keys(value, cls._FIELDS, label="OddCycleWitness")
        require_schema_version(value["schema_version"], label="OddCycleWitness.schema_version")
        raw = value["cycle_vertices"]
        if type(raw) is not list:
            raise GraphSchemaError("OddCycleWitness.cycle_vertices must be an array")
        return cls(
            graph_payload_digest=require_canonical_digest(
                value["graph_payload_digest"],
                label="OddCycleWitness.graph_payload_digest",
            ),
            cycle_vertices=tuple(
                require_int(
                    item,
                    label=f"OddCycleWitness.cycle_vertices[{index}]",
                    minimum=0,
                )
                for index, item in enumerate(raw)
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "OddCycleWitness":
        return cls.from_dict(decode_canonical_object(payload, label="OddCycleWitness"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_vertices": list(self.cycle_vertices),
            "graph_payload_digest": self.graph_payload_digest,
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="OddCycleWitness")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class MaskRange:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"vertex_count", "start_mask", "stop_mask"}
    )

    vertex_count: int
    start_mask: int
    stop_mask: int

    def __post_init__(self) -> None:
        require_int(self.vertex_count, label="MaskRange.vertex_count", minimum=0)
        require_int(self.start_mask, label="MaskRange.start_mask", minimum=0)
        require_int(self.stop_mask, label="MaskRange.stop_mask", minimum=1)
        if self.stop_mask <= self.start_mask:
            raise GraphSchemaError("MaskRange.stop_mask must exceed start_mask")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "MaskRange":
        require_exact_keys(value, cls._FIELDS, label="MaskRange")
        return cls(
            vertex_count=require_int(
                value["vertex_count"], label="MaskRange.vertex_count", minimum=0
            ),
            start_mask=require_int(
                value["start_mask"], label="MaskRange.start_mask", minimum=0
            ),
            stop_mask=require_int(
                value["stop_mask"], label="MaskRange.stop_mask", minimum=1
            ),
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "start_mask": self.start_mask,
            "stop_mask": self.stop_mask,
            "vertex_count": self.vertex_count,
        }


@dataclass(frozen=True, slots=True)
class VertexMinimalityCertificate:
    PREDICATE: ClassVar[str] = "triangle-free-and-non-bipartite-v1"
    MEASURE: ClassVar[str] = "vertex_count"
    ENCODING: ClassVar[str] = "upper-triangle-mask-lsb0-v1"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "counterexample_graph_payload_digest",
            "predicate",
            "measure",
            "encoding",
            "ranges",
            "checked_count",
            "counterexample_masks",
        }
    )

    counterexample_graph_payload_digest: str
    ranges: tuple[MaskRange, ...]
    checked_count: int
    counterexample_masks: tuple[tuple[int, int], ...]
    predicate: str = PREDICATE
    measure: str = MEASURE
    encoding: str = ENCODING
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="VertexMinimalityCertificate.schema_version"
        )
        require_canonical_digest(
            self.counterexample_graph_payload_digest,
            label="VertexMinimalityCertificate.counterexample_graph_payload_digest",
        )
        if self.predicate != self.PREDICATE:
            raise GraphSchemaError("VertexMinimalityCertificate.predicate is unsupported")
        if self.measure != self.MEASURE:
            raise GraphSchemaError("VertexMinimalityCertificate.measure is unsupported")
        if self.encoding != self.ENCODING:
            raise GraphSchemaError("VertexMinimalityCertificate.encoding is unsupported")
        if type(self.ranges) is not tuple or not self.ranges:
            raise GraphSchemaError("VertexMinimalityCertificate.ranges must be nonempty")
        if any(type(item) is not MaskRange for item in self.ranges):
            raise GraphSchemaError(
                "VertexMinimalityCertificate.ranges must contain only MaskRange values"
            )
        orders = tuple(item.vertex_count for item in self.ranges)
        if orders != tuple(sorted(set(orders))):
            raise GraphSchemaError(
                "VertexMinimalityCertificate.ranges must have increasing unique orders"
            )
        require_int(
            self.checked_count,
            label="VertexMinimalityCertificate.checked_count",
            minimum=1,
        )
        if type(self.counterexample_masks) is not tuple:
            raise GraphSchemaError(
                "VertexMinimalityCertificate.counterexample_masks must be a tuple"
            )
        normalized: list[tuple[int, int]] = []
        for index, item in enumerate(self.counterexample_masks):
            if type(item) is not tuple or len(item) != 2:
                raise GraphSchemaError(
                    "VertexMinimalityCertificate.counterexample_masks entries "
                    "must be two-integer tuples"
                )
            normalized.append(
                (
                    require_int(
                        item[0],
                        label=f"VertexMinimalityCertificate.counterexample_masks[{index}][0]",
                        minimum=0,
                    ),
                    require_int(
                        item[1],
                        label=f"VertexMinimalityCertificate.counterexample_masks[{index}][1]",
                        minimum=0,
                    ),
                )
            )
        if tuple(normalized) != tuple(sorted(set(normalized))):
            raise GraphSchemaError(
                "VertexMinimalityCertificate.counterexample_masks must be sorted and unique"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "VertexMinimalityCertificate":
        require_exact_keys(value, cls._FIELDS, label="VertexMinimalityCertificate")
        require_schema_version(
            value["schema_version"],
            label="VertexMinimalityCertificate.schema_version",
        )
        raw_ranges = value["ranges"]
        raw_masks = value["counterexample_masks"]
        if type(raw_ranges) is not list:
            raise GraphSchemaError("VertexMinimalityCertificate.ranges must be an array")
        if type(raw_masks) is not list:
            raise GraphSchemaError(
                "VertexMinimalityCertificate.counterexample_masks must be an array"
            )
        masks: list[tuple[int, int]] = []
        for index, item in enumerate(raw_masks):
            if type(item) is not list or len(item) != 2:
                raise GraphSchemaError(
                    f"VertexMinimalityCertificate.counterexample_masks[{index}] "
                    "must be a two-element array"
                )
            masks.append(
                (
                    require_int(
                        item[0],
                        label=f"VertexMinimalityCertificate.counterexample_masks[{index}][0]",
                        minimum=0,
                    ),
                    require_int(
                        item[1],
                        label=f"VertexMinimalityCertificate.counterexample_masks[{index}][1]",
                        minimum=0,
                    ),
                )
            )
        return cls(
            counterexample_graph_payload_digest=require_canonical_digest(
                value["counterexample_graph_payload_digest"],
                label="VertexMinimalityCertificate.counterexample_graph_payload_digest",
            ),
            predicate=require_string(
                value["predicate"], label="VertexMinimalityCertificate.predicate"
            ),
            measure=require_string(
                value["measure"], label="VertexMinimalityCertificate.measure"
            ),
            encoding=require_string(
                value["encoding"], label="VertexMinimalityCertificate.encoding"
            ),
            ranges=tuple(MaskRange.from_dict(item) for item in raw_ranges),
            checked_count=require_int(
                value["checked_count"],
                label="VertexMinimalityCertificate.checked_count",
                minimum=1,
            ),
            counterexample_masks=tuple(masks),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "VertexMinimalityCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="VertexMinimalityCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "checked_count": self.checked_count,
            "counterexample_graph_payload_digest": (
                self.counterexample_graph_payload_digest
            ),
            "counterexample_masks": [list(item) for item in self.counterexample_masks],
            "encoding": self.encoding,
            "measure": self.measure,
            "predicate": self.predicate,
            "ranges": [item.to_dict() for item in self.ranges],
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="VertexMinimalityCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class C5Counterexample:
    """Atomic, canonical evidence for the fixed C5 calibration target.

    The envelope keeps the four independently meaningful graph objects
    together while retaining each nested object's exact wire schema and
    digest links.  Mathematical acceptance remains the responsibility of the
    primary and independent C5 validators; this model enforces only the
    closed representation and the cross-object identity invariants.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "graph",
            "odd_cycle_witness",
            "canonicalization_certificate",
            "vertex_minimality_certificate",
        }
    )

    graph: SimpleGraph
    odd_cycle_witness: OddCycleWitness
    canonicalization_certificate: GraphCanonicalizationCertificate
    vertex_minimality_certificate: VertexMinimalityCertificate
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="C5Counterexample.schema_version"
        )
        nested = (
            ("graph", self.graph, SimpleGraph),
            ("odd_cycle_witness", self.odd_cycle_witness, OddCycleWitness),
            (
                "canonicalization_certificate",
                self.canonicalization_certificate,
                GraphCanonicalizationCertificate,
            ),
            (
                "vertex_minimality_certificate",
                self.vertex_minimality_certificate,
                VertexMinimalityCertificate,
            ),
        )
        for name, value, expected_type in nested:
            if type(value) is not expected_type:
                raise GraphSchemaError(
                    f"C5Counterexample.{name} must be an exact "
                    f"{expected_type.__name__} value"
                )
        if self.graph.vertex_count != 5:
            raise GraphSchemaError("C5Counterexample.graph must have five vertices")

        graph_digest = self.graph.payload_digest
        if self.odd_cycle_witness.graph_payload_digest != graph_digest:
            raise GraphSchemaError(
                "C5Counterexample odd-cycle witness is bound to another graph"
            )
        canonical = self.canonicalization_certificate
        if (
            canonical.source_payload_digest != graph_digest
            or canonical.canonical_payload_digest != graph_digest
            or canonical.old_to_new != tuple(range(self.graph.vertex_count))
        ):
            raise GraphSchemaError(
                "C5Counterexample graph must carry its identity canonicalization binding"
            )
        if (
            self.vertex_minimality_certificate.counterexample_graph_payload_digest
            != graph_digest
        ):
            raise GraphSchemaError(
                "C5Counterexample minimality certificate is bound to another graph"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "C5Counterexample":
        require_exact_keys(value, cls._FIELDS, label="C5Counterexample")
        require_schema_version(
            value["schema_version"], label="C5Counterexample.schema_version"
        )
        return cls(
            graph=SimpleGraph.from_dict(value["graph"]),
            odd_cycle_witness=OddCycleWitness.from_dict(
                value["odd_cycle_witness"]
            ),
            canonicalization_certificate=GraphCanonicalizationCertificate.from_dict(
                value["canonicalization_certificate"]
            ),
            vertex_minimality_certificate=VertexMinimalityCertificate.from_dict(
                value["vertex_minimality_certificate"]
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "C5Counterexample":
        return cls.from_dict(
            decode_canonical_object(payload, label="C5Counterexample")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonicalization_certificate": (
                self.canonicalization_certificate.to_dict()
            ),
            "graph": self.graph.to_dict(),
            "odd_cycle_witness": self.odd_cycle_witness.to_dict(),
            "schema_version": self.schema_version,
            "vertex_minimality_certificate": (
                self.vertex_minimality_certificate.to_dict()
            ),
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="C5Counterexample")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "C5Counterexample",
    "GraphCanonicalizationCertificate",
    "GraphIsomorphismCertificate",
    "MaskRange",
    "OddCycleWitness",
    "SimpleGraph",
    "VertexMinimalityCertificate",
]
