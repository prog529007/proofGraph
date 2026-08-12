"""Bounded exhaustive graph canonicalization for candidate production."""

from __future__ import annotations

from itertools import permutations

from .errors import GraphCertificateError, GraphLimitError
from .models import (
    GraphCanonicalizationCertificate,
    GraphIsomorphismCertificate,
    SimpleGraph,
)
from .predicates import relabel_graph, upper_triangle_bits


EXHAUSTIVE_CANONICALIZATION_LIMIT = 8


def _require_supported(graph: SimpleGraph) -> None:
    if graph.vertex_count > EXHAUSTIVE_CANONICALIZATION_LIMIT:
        raise GraphLimitError(
            "exhaustive graph canonicalization supports at most "
            f"{EXHAUSTIVE_CANONICALIZATION_LIMIT} vertices"
        )


def canonicalize_graph(
    graph: SimpleGraph,
) -> tuple[SimpleGraph, GraphCanonicalizationCertificate]:
    """Produce the globally lexicographically least relabeling and certificate."""

    _require_supported(graph)
    best_graph: SimpleGraph | None = None
    best_bits: str | None = None
    best_mapping: tuple[int, ...] | None = None
    for candidate in permutations(range(graph.vertex_count)):
        transformed = relabel_graph(graph, candidate)
        bits = upper_triangle_bits(transformed)
        if best_bits is None or (bits, candidate) < (best_bits, best_mapping):
            best_graph = transformed
            best_bits = bits
            best_mapping = candidate
    assert best_graph is not None and best_bits is not None and best_mapping is not None
    return best_graph, GraphCanonicalizationCertificate(
        source_payload_digest=graph.payload_digest,
        canonical_payload_digest=best_graph.payload_digest,
        old_to_new=best_mapping,
        canonical_bits=best_bits,
    )


def make_isomorphism_certificate(
    source: SimpleGraph, target: SimpleGraph
) -> GraphIsomorphismCertificate:
    """Return the least mapping from source to target, or fail exactly."""

    _require_supported(source)
    _require_supported(target)
    if source.vertex_count != target.vertex_count:
        raise GraphCertificateError("graphs of different orders are not isomorphic")
    for candidate in permutations(range(source.vertex_count)):
        if relabel_graph(source, candidate) == target:
            return GraphIsomorphismCertificate(
                source_payload_digest=source.payload_digest,
                target_payload_digest=target.payload_digest,
                old_to_new=candidate,
            )
    raise GraphCertificateError("no graph isomorphism exists")


__all__ = [
    "EXHAUSTIVE_CANONICALIZATION_LIMIT",
    "canonicalize_graph",
    "make_isomorphism_certificate",
]
