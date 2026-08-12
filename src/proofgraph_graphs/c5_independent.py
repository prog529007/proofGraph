"""Independent bit-row checks for the fixed C5 calibration.

Only strict data models and error types are shared with the primary path.
This module does not import the primary predicates, canonicalizer, certificate
verifier, or C5 direct-check implementation.
"""

from __future__ import annotations

from .errors import GraphLimitError
from .models import OddCycleWitness, SimpleGraph, VertexMinimalityCertificate


_ORDER = 5
_BIPARTITE_ENUMERATION_LIMIT = 16
_PREDICATE = "triangle-free-and-non-bipartite-v1"
_MEASURE = "vertex_count"
_ENCODING = "upper-triangle-mask-lsb0-v1"


def _rows(graph: SimpleGraph) -> tuple[int, ...]:
    rows = [0] * graph.vertex_count
    for left, right in graph.edges:
        rows[left] |= 1 << right
        rows[right] |= 1 << left
    return tuple(rows)


def is_triangle_free_independent(graph: SimpleGraph) -> bool:
    rows = _rows(graph)
    for left, right in graph.edges:
        if rows[left] & rows[right]:
            return False
    return True


def is_bipartite_independent(graph: SimpleGraph) -> bool:
    if graph.vertex_count > _BIPARTITE_ENUMERATION_LIMIT:
        raise GraphLimitError(
            "independent exhaustive bipartite check supports at most "
            f"{_BIPARTITE_ENUMERATION_LIMIT} vertices"
        )
    for coloring in range(1 << graph.vertex_count):
        if all(
            ((coloring >> left) & 1) != ((coloring >> right) & 1)
            for left, right in graph.edges
        ):
            return True
    return False


def _odd_cycle_valid(graph: SimpleGraph, witness: OddCycleWitness) -> bool:
    if witness.graph_payload_digest != graph.payload_digest:
        return False
    cycle = witness.cycle_vertices
    if any(vertex >= graph.vertex_count for vertex in cycle):
        return False
    rows = _rows(graph)
    return all(
        rows[cycle[index]] & (1 << cycle[(index + 1) % len(cycle)])
        for index in range(len(cycle))
    )


def verify_c5_counterexample_independent(
    graph: SimpleGraph, witness: OddCycleWitness
) -> bool:
    return (
        graph.vertex_count == _ORDER
        and is_triangle_free_independent(graph)
        and not is_bipartite_independent(graph)
        and _odd_cycle_valid(graph, witness)
    )


def _slots(order: int) -> tuple[tuple[int, int], ...]:
    return tuple(
        (left, right) for left in range(order) for right in range(left + 1, order)
    )


def _graph_from_mask(order: int, mask: int) -> SimpleGraph:
    return SimpleGraph(
        vertex_count=order,
        edges=tuple(
            edge for index, edge in enumerate(_slots(order)) if mask & (1 << index)
        ),
    )


def _is_counterexample(graph: SimpleGraph) -> bool:
    return is_triangle_free_independent(graph) and not is_bipartite_independent(graph)


def verify_c5_vertex_minimality_independent(
    graph: SimpleGraph, certificate: VertexMinimalityCertificate
) -> bool:
    """Independently derive ranges and exhaust every represented graph."""

    if graph.vertex_count != _ORDER:
        raise GraphLimitError("the independent v1 C5 checker is fixed at order five")
    if (
        certificate.counterexample_graph_payload_digest != graph.payload_digest
        or certificate.predicate != _PREDICATE
        or certificate.measure != _MEASURE
        or certificate.encoding != _ENCODING
        or not _is_counterexample(graph)
    ):
        return False

    if len(certificate.ranges) != graph.vertex_count:
        return False
    observed: list[tuple[int, int]] = []
    checked = 0
    for order, declared in enumerate(certificate.ranges):
        expected_stop = 1 << len(_slots(order))
        if (
            declared.vertex_count != order
            or declared.start_mask != 0
            or declared.stop_mask != expected_stop
        ):
            return False
        for mask in range(expected_stop):
            checked += 1
            if _is_counterexample(_graph_from_mask(order, mask)):
                observed.append((order, mask))
    return (
        checked == certificate.checked_count
        and tuple(observed) == certificate.counterexample_masks
        and not observed
    )


__all__ = [
    "is_bipartite_independent",
    "is_triangle_free_independent",
    "verify_c5_counterexample_independent",
    "verify_c5_vertex_minimality_independent",
]
