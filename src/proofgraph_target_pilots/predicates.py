"""Primary local semantic replay for the Total/Tuza target bake-off."""

from __future__ import annotations

from itertools import combinations

from proofgraph_graphs.models import SimpleGraph

from .models import (
    TOTAL_COLOR_COUNT,
    Edge,
    TotalColoringCertificate,
    Triangle,
    TuzaPackingCoverCertificate,
    TuzaReducibleVertexSetCertificate,
)


TOTAL_TARGET_MAXIMUM_DEGREE = 6
TUZA_TARGET_MAXIMUM_DEGREE = 8


def _degrees(graph: SimpleGraph) -> list[int]:
    result = [0] * graph.vertex_count
    for left, right in graph.edges:
        result[left] += 1
        result[right] += 1
    return result


def _target_graph(graph: object, maximum_degree: int) -> SimpleGraph | None:
    if type(graph) is not SimpleGraph:
        return None
    if any(degree > maximum_degree for degree in _degrees(graph)):
        return None
    return graph


def _triangles(graph: SimpleGraph) -> tuple[Triangle, ...]:
    edges = set(graph.edges)
    return tuple(
        (left, middle, right)
        for left, middle, right in combinations(range(graph.vertex_count), 3)
        if (left, middle) in edges
        and (left, right) in edges
        and (middle, right) in edges
    )


def _triangle_edges(triangle: Triangle) -> tuple[Edge, Edge, Edge]:
    left, middle, right = triangle
    return ((left, middle), (left, right), (middle, right))


def _packing_is_valid(
    available_triangles: set[Triangle], packing: tuple[Triangle, ...]
) -> bool:
    used_edges: set[Edge] = set()
    for triangle in packing:
        if triangle not in available_triangles:
            return False
        edges = set(_triangle_edges(triangle))
        if used_edges & edges:
            return False
        used_edges.update(edges)
    return True


def verify_total_coloring(
    graph: SimpleGraph, certificate: TotalColoringCertificate
) -> bool:
    """Check a total eight-coloring for an exact maximum-degree-six graph."""

    selected = _target_graph(graph, TOTAL_TARGET_MAXIMUM_DEGREE)
    if selected is None or type(certificate) is not TotalColoringCertificate:
        return False
    if (
        certificate.graph_payload_digest != selected.payload_digest
        or certificate.color_count != TOTAL_COLOR_COUNT
        or len(certificate.vertex_colors) != selected.vertex_count
        or len(certificate.edge_colors) != len(selected.edges)
    ):
        return False

    incident_edge_colors: list[set[int]] = [
        set() for _ in range(selected.vertex_count)
    ]
    for edge_index, (left, right) in enumerate(selected.edges):
        edge_color = certificate.edge_colors[edge_index]
        if (
            certificate.vertex_colors[left] == certificate.vertex_colors[right]
            or edge_color == certificate.vertex_colors[left]
            or edge_color == certificate.vertex_colors[right]
            or edge_color in incident_edge_colors[left]
            or edge_color in incident_edge_colors[right]
        ):
            return False
        incident_edge_colors[left].add(edge_color)
        incident_edge_colors[right].add(edge_color)
    return True


def verify_tuza_packing_cover(
    graph: SimpleGraph, certificate: TuzaPackingCoverCertificate
) -> bool:
    """Check one direct ``tau(G) <= 2 nu(G)`` witness for ``Delta <= 8``.

    Any edge-disjoint triangle packing has size at most ``nu(G)`` and any
    triangle transversal has size at least ``tau(G)``.  Consequently the
    checked budget ``|X| <= 2|S|`` proves the desired inequality without
    requiring either supplied object to be optimal.
    """

    selected = _target_graph(graph, TUZA_TARGET_MAXIMUM_DEGREE)
    if selected is None or type(certificate) is not TuzaPackingCoverCertificate:
        return False
    if certificate.graph_payload_digest != selected.payload_digest:
        return False
    graph_edges = set(selected.edges)
    available_triangles = set(_triangles(selected))
    cover = set(certificate.cover_edges)
    return (
        len(cover) <= 2 * len(certificate.packing)
        and cover <= graph_edges
        and _packing_is_valid(available_triangles, certificate.packing)
        and all(cover & set(_triangle_edges(triangle)) for triangle in available_triangles)
    )


def verify_tuza_reducible_vertex_set(
    graph: SimpleGraph, certificate: TuzaReducibleVertexSetCertificate
) -> bool:
    """Check the three conditions for a Puleo-style reducible vertex set.

    This is the local causal object used in the degree-seven proof.  The
    certificate alone does not prove the degree-eight theorem: a campaign must
    still prove that a relevant counterexample contains such a set and must
    check the recursive handoff to ``(G-X)-V0``.
    """

    selected = _target_graph(graph, TUZA_TARGET_MAXIMUM_DEGREE)
    if (
        selected is None
        or type(certificate) is not TuzaReducibleVertexSetCertificate
        or certificate.graph_payload_digest != selected.payload_digest
        or any(vertex >= selected.vertex_count for vertex in certificate.reduced_vertices)
    ):
        return False

    graph_edges = set(selected.edges)
    available_triangles = set(_triangles(selected))
    packing = certificate.packing
    cover = set(certificate.cover_edges)
    reduced = set(certificate.reduced_vertices)
    if (
        len(cover) > 2 * len(packing)
        or not cover <= graph_edges
        or not _packing_is_valid(available_triangles, packing)
    ):
        return False

    # G-X has no triangle touching V0.
    for triangle in available_triangles:
        if reduced.intersection(triangle) and not cover.intersection(
            _triangle_edges(triangle)
        ):
            return False

    # Every packing edge entirely outside V0 has already been spent in X.
    for triangle in packing:
        for edge in _triangle_edges(triangle):
            if edge[0] not in reduced and edge[1] not in reduced and edge not in cover:
                return False
    return True


__all__ = [
    "TOTAL_TARGET_MAXIMUM_DEGREE",
    "TUZA_TARGET_MAXIMUM_DEGREE",
    "verify_total_coloring",
    "verify_tuza_packing_cover",
    "verify_tuza_reducible_vertex_set",
]
