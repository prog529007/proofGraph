"""Independent bounded verification of graph isomorphism certificates.

This module deliberately does not import the producer canonicalizer or the
primary predicate/transform module.  It reconstructs the relevant semantics
from the strict graph model using a recursive permutation enumeration.
"""

from __future__ import annotations

from collections.abc import Iterator

from .errors import GraphLimitError
from .models import (
    GraphCanonicalizationCertificate,
    GraphIsomorphismCertificate,
    SimpleGraph,
)


EXHAUSTIVE_VERIFICATION_LIMIT = 8


def _require_supported(*graphs: SimpleGraph) -> None:
    if any(graph.vertex_count > EXHAUSTIVE_VERIFICATION_LIMIT for graph in graphs):
        raise GraphLimitError(
            "exhaustive graph certificate verification supports at most "
            f"{EXHAUSTIVE_VERIFICATION_LIMIT} vertices"
        )


def _recursive_permutations(vertex_count: int) -> Iterator[tuple[int, ...]]:
    chosen = [0] * vertex_count
    used = [False] * vertex_count

    def visit(position: int) -> Iterator[tuple[int, ...]]:
        if position == vertex_count:
            yield tuple(chosen)
            return
        for image in range(vertex_count):
            if used[image]:
                continue
            used[image] = True
            chosen[position] = image
            yield from visit(position + 1)
            used[image] = False

    yield from visit(0)


def _transformed_edges(
    graph: SimpleGraph, mapping: tuple[int, ...]
) -> tuple[tuple[int, int], ...]:
    return tuple(
        sorted(
            tuple(sorted((mapping[left], mapping[right])))
            for left, right in graph.edges
        )
    )


def _bits(vertex_count: int, edges: tuple[tuple[int, int], ...]) -> str:
    edge_set = set(edges)
    return "".join(
        "1" if (left, right) in edge_set else "0"
        for left in range(vertex_count)
        for right in range(left + 1, vertex_count)
    )


def verify_isomorphism_certificate(
    source: SimpleGraph,
    target: SimpleGraph,
    certificate: GraphIsomorphismCertificate,
) -> bool:
    _require_supported(source, target)
    if source.vertex_count != target.vertex_count:
        return False
    if (
        certificate.source_payload_digest != source.payload_digest
        or certificate.target_payload_digest != target.payload_digest
        or len(certificate.old_to_new) != source.vertex_count
    ):
        return False
    return _transformed_edges(source, certificate.old_to_new) == target.edges


def verify_canonicalization_certificate(
    source: SimpleGraph,
    canonical: SimpleGraph,
    certificate: GraphCanonicalizationCertificate,
) -> bool:
    _require_supported(source, canonical)
    if source.vertex_count != canonical.vertex_count:
        return False
    edge_slots = source.vertex_count * (source.vertex_count - 1) // 2
    if (
        certificate.source_payload_digest != source.payload_digest
        or certificate.canonical_payload_digest != canonical.payload_digest
        or len(certificate.old_to_new) != source.vertex_count
        or len(certificate.canonical_bits) != edge_slots
        or _transformed_edges(source, certificate.old_to_new) != canonical.edges
        or _bits(canonical.vertex_count, canonical.edges) != certificate.canonical_bits
    ):
        return False

    best: tuple[str, tuple[int, ...]] | None = None
    for mapping in _recursive_permutations(source.vertex_count):
        candidate = (_bits(source.vertex_count, _transformed_edges(source, mapping)), mapping)
        if best is None or candidate < best:
            best = candidate
    return best == (certificate.canonical_bits, certificate.old_to_new)


__all__ = [
    "EXHAUSTIVE_VERIFICATION_LIMIT",
    "verify_canonicalization_certificate",
    "verify_isomorphism_certificate",
]
