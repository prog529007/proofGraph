"""Strict wire models for the exact cubic 3-decomposition POC.

This is an additive research domain.  It is intentionally not registered in
the frozen ``proofgraph.graphs@1`` pack.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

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
    require_string,
)

from .graph6 import GRAPH6_SMALL_ORDER_PROFILE, decode_graph6


EXACT_HOG_IDS = (30869, 30871, 30873)
EXACT_VERTEX_COUNT = 30
EXACT_EDGE_COUNT = 45
EXACT_PROBLEM_ID = "hoffmann-ostenhof-3-decomposition-exact-hog-30-v1"
EXACT_MANIFEST_TYPE = "proofgraph.cubic3dc/ExactInstanceManifest@1"
EXACT_SOURCE_NAME = "House of Graphs"
EXACT_SOURCE_FIELD = "entity.canonicalForm"
FROZEN_RETRIEVAL_DATE = "2026-08-22"
EDGE_COLOR_ORDER_PROFILE = "simple-graph-lexicographic-edges-g-r-b-v1"
EDGE_COLORS = frozenset({"G", "R", "B"})


@dataclass(frozen=True, slots=True)
class ExactCubicInstance:
    """One exact House of Graphs input and its decoded graph identity."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "edge_count",
            "graph6",
            "graph6_ascii_digest",
            "graph_payload_digest",
            "house_of_graphs_id",
            "source_field",
            "source_url",
            "vertex_count",
        }
    )

    house_of_graphs_id: int
    source_url: str
    source_field: str
    graph6: str
    graph6_ascii_digest: str
    graph_payload_digest: str
    vertex_count: int = EXACT_VERTEX_COUNT
    edge_count: int = EXACT_EDGE_COUNT

    def __post_init__(self) -> None:
        require_int(
            self.house_of_graphs_id,
            label="ExactCubicInstance.house_of_graphs_id",
            minimum=1,
        )
        expected_url = (
            f"https://houseofgraphs.org/api/graphs/{self.house_of_graphs_id}"
        )
        if self.source_url != expected_url:
            raise GraphSchemaError(
                "ExactCubicInstance.source_url is not bound to its graph id"
            )
        if self.source_field != EXACT_SOURCE_FIELD:
            raise GraphSchemaError("ExactCubicInstance.source_field is unsupported")
        require_string(self.graph6, label="ExactCubicInstance.graph6")
        require_canonical_digest(
            self.graph6_ascii_digest,
            label="ExactCubicInstance.graph6_ascii_digest",
        )
        require_canonical_digest(
            self.graph_payload_digest,
            label="ExactCubicInstance.graph_payload_digest",
        )
        if self.vertex_count != EXACT_VERTEX_COUNT:
            raise GraphSchemaError(
                f"ExactCubicInstance.vertex_count must be {EXACT_VERTEX_COUNT}"
            )
        if self.edge_count != EXACT_EDGE_COUNT:
            raise GraphSchemaError(
                f"ExactCubicInstance.edge_count must be {EXACT_EDGE_COUNT}"
            )
        try:
            graph6_payload = self.graph6.encode("ascii", errors="strict")
        except UnicodeEncodeError as exc:
            raise GraphSchemaError(
                "ExactCubicInstance.graph6 must contain only ASCII"
            ) from exc
        if sha256_digest(graph6_payload) != self.graph6_ascii_digest:
            raise GraphSchemaError(
                "ExactCubicInstance.graph6 ASCII digest does not match"
            )

        graph = decode_graph6(self.graph6)
        if (
            graph.vertex_count != self.vertex_count
            or len(graph.edges) != self.edge_count
            or graph.payload_digest != self.graph_payload_digest
        ):
            raise GraphSchemaError(
                "ExactCubicInstance decoded graph identity does not match"
            )
        neighbors = [set() for _ in range(graph.vertex_count)]
        for left, right in graph.edges:
            neighbors[left].add(right)
            neighbors[right].add(left)
        if any(len(row) != 3 for row in neighbors):
            raise GraphSchemaError("ExactCubicInstance decoded graph is not cubic")
        reached = {0}
        frontier = [0]
        while frontier:
            vertex = frontier.pop()
            for adjacent in neighbors[vertex]:
                if adjacent not in reached:
                    reached.add(adjacent)
                    frontier.append(adjacent)
        if len(reached) != graph.vertex_count:
            raise GraphSchemaError(
                "ExactCubicInstance decoded graph is not connected"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExactCubicInstance":
        require_exact_keys(value, cls._FIELDS, label="ExactCubicInstance")
        return cls(
            house_of_graphs_id=require_int(
                value["house_of_graphs_id"],
                label="ExactCubicInstance.house_of_graphs_id",
                minimum=1,
            ),
            source_url=require_string(
                value["source_url"], label="ExactCubicInstance.source_url"
            ),
            source_field=require_string(
                value["source_field"], label="ExactCubicInstance.source_field"
            ),
            graph6=require_string(
                value["graph6"], label="ExactCubicInstance.graph6"
            ),
            graph6_ascii_digest=require_canonical_digest(
                value["graph6_ascii_digest"],
                label="ExactCubicInstance.graph6_ascii_digest",
            ),
            graph_payload_digest=require_canonical_digest(
                value["graph_payload_digest"],
                label="ExactCubicInstance.graph_payload_digest",
            ),
            vertex_count=require_int(
                value["vertex_count"],
                label="ExactCubicInstance.vertex_count",
                minimum=0,
            ),
            edge_count=require_int(
                value["edge_count"],
                label="ExactCubicInstance.edge_count",
                minimum=0,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "edge_count": self.edge_count,
            "graph6": self.graph6,
            "graph6_ascii_digest": self.graph6_ascii_digest,
            "graph_payload_digest": self.graph_payload_digest,
            "house_of_graphs_id": self.house_of_graphs_id,
            "source_field": self.source_field,
            "source_url": self.source_url,
            "vertex_count": self.vertex_count,
        }


@dataclass(frozen=True, slots=True)
class ExactInstanceManifest:
    """The frozen ordered three-instance experiment input."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "graph6_profile",
            "instances",
            "problem_id",
            "retrieved_on",
            "schema_version",
            "source_name",
            "type",
        }
    )

    instances: tuple[ExactCubicInstance, ...]
    manifest_type: str = EXACT_MANIFEST_TYPE
    problem_id: str = EXACT_PROBLEM_ID
    source_name: str = EXACT_SOURCE_NAME
    retrieved_on: str = FROZEN_RETRIEVAL_DATE
    graph6_profile: str = GRAPH6_SMALL_ORDER_PROFILE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="ExactInstanceManifest.schema_version"
        )
        if self.manifest_type != EXACT_MANIFEST_TYPE:
            raise GraphSchemaError("ExactInstanceManifest.type is unsupported")
        if self.problem_id != EXACT_PROBLEM_ID:
            raise GraphSchemaError("ExactInstanceManifest.problem_id is unsupported")
        if self.source_name != EXACT_SOURCE_NAME:
            raise GraphSchemaError("ExactInstanceManifest.source_name is unsupported")
        if self.retrieved_on != FROZEN_RETRIEVAL_DATE:
            raise GraphSchemaError(
                "ExactInstanceManifest.retrieved_on is not the frozen date"
            )
        if self.graph6_profile != GRAPH6_SMALL_ORDER_PROFILE:
            raise GraphSchemaError(
                "ExactInstanceManifest.graph6_profile is unsupported"
            )
        if type(self.instances) is not tuple or any(
            type(item) is not ExactCubicInstance for item in self.instances
        ):
            raise GraphSchemaError(
                "ExactInstanceManifest.instances must contain exact instance records"
            )
        if tuple(item.house_of_graphs_id for item in self.instances) != EXACT_HOG_IDS:
            raise GraphSchemaError(
                "ExactInstanceManifest.instances must be the ordered exact HoG ids"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExactInstanceManifest":
        require_exact_keys(value, cls._FIELDS, label="ExactInstanceManifest")
        require_schema_version(
            value["schema_version"], label="ExactInstanceManifest.schema_version"
        )
        raw_instances = value["instances"]
        if type(raw_instances) is not list:
            raise GraphSchemaError("ExactInstanceManifest.instances must be an array")
        return cls(
            instances=tuple(
                ExactCubicInstance.from_dict(item) for item in raw_instances
            ),
            manifest_type=require_string(
                value["type"], label="ExactInstanceManifest.type"
            ),
            problem_id=require_string(
                value["problem_id"], label="ExactInstanceManifest.problem_id"
            ),
            source_name=require_string(
                value["source_name"], label="ExactInstanceManifest.source_name"
            ),
            retrieved_on=require_string(
                value["retrieved_on"], label="ExactInstanceManifest.retrieved_on"
            ),
            graph6_profile=require_string(
                value["graph6_profile"],
                label="ExactInstanceManifest.graph6_profile",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactInstanceManifest":
        return cls.from_dict(
            decode_canonical_object(payload, label="ExactInstanceManifest")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "graph6_profile": self.graph6_profile,
            "instances": [item.to_dict() for item in self.instances],
            "problem_id": self.problem_id,
            "retrieved_on": self.retrieved_on,
            "schema_version": self.schema_version,
            "source_name": self.source_name,
            "type": self.manifest_type,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="ExactInstanceManifest"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class ThreeDecompositionCertificate:
    """One G/R/B color for every edge in a graph's canonical edge order.

    ``G`` denotes the proposed spanning tree, ``R`` the proposed collection
    of cycles, and ``B`` the proposed matching.  Length and all graph
    semantics remain verifier obligations.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"edge_colors", "edge_order", "graph_payload_digest", "schema_version"}
    )

    graph_payload_digest: str
    edge_colors: tuple[str, ...]
    edge_order: str = EDGE_COLOR_ORDER_PROFILE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version,
            label="ThreeDecompositionCertificate.schema_version",
        )
        require_canonical_digest(
            self.graph_payload_digest,
            label="ThreeDecompositionCertificate.graph_payload_digest",
        )
        if self.edge_order != EDGE_COLOR_ORDER_PROFILE:
            raise GraphSchemaError(
                "ThreeDecompositionCertificate.edge_order is unsupported"
            )
        if type(self.edge_colors) is not tuple:
            raise GraphSchemaError(
                "ThreeDecompositionCertificate.edge_colors must be a tuple"
            )
        for index, color in enumerate(self.edge_colors):
            if type(color) is not str or color not in EDGE_COLORS:
                raise GraphSchemaError(
                    "ThreeDecompositionCertificate.edge_colors"
                    f"[{index}] must be one of B, G, R"
                )

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "ThreeDecompositionCertificate":
        require_exact_keys(
            value, cls._FIELDS, label="ThreeDecompositionCertificate"
        )
        require_schema_version(
            value["schema_version"],
            label="ThreeDecompositionCertificate.schema_version",
        )
        raw_colors = value["edge_colors"]
        if type(raw_colors) is not list:
            raise GraphSchemaError(
                "ThreeDecompositionCertificate.edge_colors must be an array"
            )
        return cls(
            graph_payload_digest=require_canonical_digest(
                value["graph_payload_digest"],
                label="ThreeDecompositionCertificate.graph_payload_digest",
            ),
            edge_colors=tuple(raw_colors),
            edge_order=require_string(
                value["edge_order"],
                label="ThreeDecompositionCertificate.edge_order",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ThreeDecompositionCertificate":
        return cls.from_dict(
            decode_canonical_object(
                payload, label="ThreeDecompositionCertificate"
            )
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "edge_colors": list(self.edge_colors),
            "edge_order": self.edge_order,
            "graph_payload_digest": self.graph_payload_digest,
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="ThreeDecompositionCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "EDGE_COLORS",
    "EDGE_COLOR_ORDER_PROFILE",
    "EXACT_EDGE_COUNT",
    "EXACT_HOG_IDS",
    "EXACT_MANIFEST_TYPE",
    "EXACT_PROBLEM_ID",
    "EXACT_SOURCE_FIELD",
    "EXACT_SOURCE_NAME",
    "EXACT_VERTEX_COUNT",
    "ExactCubicInstance",
    "ExactInstanceManifest",
    "FROZEN_RETRIEVAL_DATE",
    "ThreeDecompositionCertificate",
]
