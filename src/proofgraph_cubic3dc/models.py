"""Strict wire models for the exact cubic 3-decomposition POC.

This is an additive research domain.  It is intentionally not registered in
the frozen ``proofgraph.graphs@1`` pack.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
import re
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


EXACT_HOG_IDS = (25159, 31145, 31147)
EXACT_CANDIDATE_HOG_IDS = (
    25159,
    31145,
    31147,
    31149,
    31151,
    31153,
    31155,
    31157,
    31159,
    31161,
    31163,
    31165,
    31167,
    31169,
    31171,
    31173,
    31175,
    31177,
    31179,
    31181,
    31183,
    31185,
    31187,
    31190,
    31192,
    31194,
    31196,
    31198,
    31200,
    31202,
    31204,
)
EXACT_VERTEX_COUNT = 44
EXACT_EDGE_COUNT = 66
EXACT_GIRTH = 5
EXACT_PROBLEM_ID = "hoffmann-ostenhof-3-decomposition-exact-hog-44-batch2-v1"
EXACT_MANIFEST_TYPE = "proofgraph.cubic3dc/ExactInstanceManifest@1"
EXACT_SOURCE_NAME = "House of Graphs"
EXACT_SOURCE_FIELD = "entity.canonicalForm"
FROZEN_RETRIEVAL_DATE = "2026-08-22"
EXACT_SELECTION_COUNT = 3
EXACT_SELECTION_QUERY_DIGEST = (
    "sha256:c8862e7f241138d33062dab7574e3ab028b67582fbc9a6f1cc841843b82e3033"
)
EXACT_SELECTION_POOL_DIGEST = (
    "sha256:b8651d7043e41e0bfae15af334752a7c0268b1d40229cbcfc4cf0f021e0f6630"
)
EXACT_SELECTION_SORT = "house_of_graphs_id_ascending"
EXACT_LOCAL_EXCLUSION = "no_petersen_graph_minus_one_vertex_subgraph"
EDGE_COLOR_ORDER_PROFILE = "simple-graph-lexicographic-edges-g-r-b-v1"
EDGE_COLORS = frozenset({"G", "R", "B"})

_PROBLEM_ID = re.compile(r"\A[a-z][a-z0-9-]{0,127}\Z")
EXACT_BATCH_SIZE = 3


def _girth(neighbors: list[set[int]]) -> int | None:
    """Return the length of a shortest cycle in a finite simple graph."""

    best: int | None = None
    for root in range(len(neighbors)):
        distances = [-1] * len(neighbors)
        parents = [-1] * len(neighbors)
        distances[root] = 0
        frontier = [root]
        cursor = 0
        while cursor < len(frontier):
            vertex = frontier[cursor]
            cursor += 1
            for adjacent in neighbors[vertex]:
                if distances[adjacent] == -1:
                    distances[adjacent] = distances[vertex] + 1
                    parents[adjacent] = vertex
                    frontier.append(adjacent)
                elif parents[vertex] != adjacent:
                    length = distances[vertex] + distances[adjacent] + 1
                    if best is None or length < best:
                        best = length
        if best == 3:
            return best
    return best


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
        if _girth(neighbors) != EXACT_GIRTH:
            raise GraphSchemaError(
                f"ExactCubicInstance decoded graph must have girth {EXACT_GIRTH}"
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
class ExactSelectionPool:
    """Result-free projection of the frozen House of Graphs query result."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "candidate_ids",
            "local_exclusion",
            "query_sha256",
            "retrieved_on",
            "sort",
        }
    )

    candidate_ids: tuple[int, ...]
    local_exclusion: str = EXACT_LOCAL_EXCLUSION
    query_sha256: str = EXACT_SELECTION_QUERY_DIGEST
    retrieved_on: str = FROZEN_RETRIEVAL_DATE
    sort: str = EXACT_SELECTION_SORT

    def __post_init__(self) -> None:
        if type(self.candidate_ids) is not tuple or not self.candidate_ids:
            raise GraphSchemaError(
                "ExactSelectionPool.candidate_ids must be a nonempty tuple"
            )
        for index, value in enumerate(self.candidate_ids):
            require_int(
                value,
                label=f"ExactSelectionPool.candidate_ids[{index}]",
                minimum=1,
            )
        if tuple(sorted(set(self.candidate_ids))) != self.candidate_ids:
            raise GraphSchemaError(
                "ExactSelectionPool.candidate_ids must be unique and ascending"
            )
        if self.local_exclusion != EXACT_LOCAL_EXCLUSION:
            raise GraphSchemaError("ExactSelectionPool.local_exclusion is unsupported")
        require_canonical_digest(
            self.query_sha256, label="ExactSelectionPool.query_sha256"
        )
        if self.query_sha256 != EXACT_SELECTION_QUERY_DIGEST:
            raise GraphSchemaError(
                "ExactSelectionPool.query_sha256 is not the frozen query digest"
            )
        if self.retrieved_on != FROZEN_RETRIEVAL_DATE:
            raise GraphSchemaError(
                "ExactSelectionPool.retrieved_on is not the frozen date"
            )
        if self.sort != EXACT_SELECTION_SORT:
            raise GraphSchemaError("ExactSelectionPool.sort is unsupported")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExactSelectionPool":
        require_exact_keys(value, cls._FIELDS, label="ExactSelectionPool")
        raw_ids = value["candidate_ids"]
        if type(raw_ids) is not list:
            raise GraphSchemaError(
                "ExactSelectionPool.candidate_ids must be an array"
            )
        return cls(
            candidate_ids=tuple(raw_ids),
            local_exclusion=require_string(
                value["local_exclusion"],
                label="ExactSelectionPool.local_exclusion",
            ),
            query_sha256=require_canonical_digest(
                value["query_sha256"], label="ExactSelectionPool.query_sha256"
            ),
            retrieved_on=require_string(
                value["retrieved_on"], label="ExactSelectionPool.retrieved_on"
            ),
            sort=require_string(value["sort"], label="ExactSelectionPool.sort"),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSelectionPool":
        return cls.from_dict(
            decode_canonical_object(payload, label="ExactSelectionPool")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "candidate_ids": list(self.candidate_ids),
            "local_exclusion": self.local_exclusion,
            "query_sha256": self.query_sha256,
            "retrieved_on": self.retrieved_on,
            "sort": self.sort,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="ExactSelectionPool")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class ExactInstanceManifest:
    """One frozen ordered three-instance experiment input.

    The original batch-2 values remain the defaults and are still required by
    :func:`proofgraph_cubic3dc.instances.load_frozen_manifest`.  The wire
    model itself accepts another prospectively frozen order-44 batch so the
    research runtime can be manifest-driven instead of recompiling result
    identities into module globals.
    """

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
        if (
            type(self.problem_id) is not str
            or _PROBLEM_ID.fullmatch(self.problem_id) is None
        ):
            raise GraphSchemaError(
                "ExactInstanceManifest.problem_id must be a bounded lowercase id"
            )
        if self.source_name != EXACT_SOURCE_NAME:
            raise GraphSchemaError("ExactInstanceManifest.source_name is unsupported")
        if type(self.retrieved_on) is not str:
            raise GraphSchemaError(
                "ExactInstanceManifest.retrieved_on must be an ISO date"
            )
        try:
            parsed_date = date.fromisoformat(self.retrieved_on)
        except ValueError as exc:
            raise GraphSchemaError(
                "ExactInstanceManifest.retrieved_on must be an ISO date"
            ) from exc
        if parsed_date.isoformat() != self.retrieved_on:
            raise GraphSchemaError(
                "ExactInstanceManifest.retrieved_on must be a canonical ISO date"
            )
        if self.graph6_profile != GRAPH6_SMALL_ORDER_PROFILE:
            raise GraphSchemaError(
                "ExactInstanceManifest.graph6_profile is unsupported"
            )
        if (
            type(self.instances) is not tuple
            or len(self.instances) != EXACT_BATCH_SIZE
            or any(type(item) is not ExactCubicInstance for item in self.instances)
        ):
            raise GraphSchemaError(
                "ExactInstanceManifest.instances must contain exactly three records"
            )
        for item in self.instances:
            item.__post_init__()
        selected_ids = tuple(
            item.house_of_graphs_id for item in self.instances
        )
        if selected_ids != tuple(sorted(set(selected_ids))):
            raise GraphSchemaError(
                "ExactInstanceManifest.instances must have ascending unique HoG ids"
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
    "EXACT_CANDIDATE_HOG_IDS",
    "EXACT_BATCH_SIZE",
    "EXACT_EDGE_COUNT",
    "EXACT_GIRTH",
    "EXACT_HOG_IDS",
    "EXACT_LOCAL_EXCLUSION",
    "EXACT_MANIFEST_TYPE",
    "EXACT_PROBLEM_ID",
    "EXACT_SELECTION_COUNT",
    "EXACT_SELECTION_POOL_DIGEST",
    "EXACT_SELECTION_QUERY_DIGEST",
    "EXACT_SELECTION_SORT",
    "EXACT_SOURCE_FIELD",
    "EXACT_SOURCE_NAME",
    "EXACT_VERTEX_COUNT",
    "ExactCubicInstance",
    "ExactInstanceManifest",
    "ExactSelectionPool",
    "FROZEN_RETRIEVAL_DATE",
    "ThreeDecompositionCertificate",
]
