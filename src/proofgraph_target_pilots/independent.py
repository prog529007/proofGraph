"""Differently structured semantic replay for target-pilot measurements.

This implementation shares strict value models but not the primary replay
algorithms.  It uses object-pair conflicts for total coloring and integer edge
masks for Tuza witnesses.  It is bake-off evidence, not an isolated executable
or authoritative independent validator.
"""

from __future__ import annotations

from itertools import combinations

from proofgraph_graphs.models import SimpleGraph

from .models import (
    TOTAL_COLOR_COUNT,
    Edge,
    TotalColoringCertificate,
    TuzaPackingCoverCertificate,
    TuzaReducibleVertexSetCertificate,
)


def _bounded_graph(value: object, bound: int) -> SimpleGraph | None:
    if type(value) is not SimpleGraph:
        return None
    degree = [0] * value.vertex_count
    for edge in value.edges:
        degree[edge[0]] += 1
        degree[edge[1]] += 1
    return value if max(degree, default=0) <= bound else None


def _object_conflict(
    graph_edges: set[Edge], left: tuple[str, object], right: tuple[str, object]
) -> bool:
    left_kind, left_value = left
    right_kind, right_value = right
    if left_kind == "vertex" and right_kind == "vertex":
        return tuple(sorted((left_value, right_value))) in graph_edges
    if left_kind == "edge" and right_kind == "edge":
        return bool(set(left_value).intersection(right_value))
    vertex = left_value if left_kind == "vertex" else right_value
    edge = right_value if right_kind == "edge" else left_value
    return vertex in edge


def verify_total_coloring_independent(
    graph: SimpleGraph, certificate: TotalColoringCertificate
) -> bool:
    selected = _bounded_graph(graph, 6)
    if selected is None or type(certificate) is not TotalColoringCertificate:
        return False
    if (
        certificate.graph_payload_digest != selected.payload_digest
        or certificate.color_count != TOTAL_COLOR_COUNT
        or len(certificate.vertex_colors) != selected.vertex_count
        or len(certificate.edge_colors) != len(selected.edges)
    ):
        return False

    objects = [
        (("vertex", vertex), certificate.vertex_colors[vertex])
        for vertex in range(selected.vertex_count)
    ]
    objects.extend(
        (("edge", edge), certificate.edge_colors[index])
        for index, edge in enumerate(selected.edges)
    )
    graph_edges = set(selected.edges)
    return all(
        left_color != right_color
        for (left, left_color), (right, right_color) in combinations(objects, 2)
        if _object_conflict(graph_edges, left, right)
    )


def _edge_masks(graph: SimpleGraph) -> tuple[dict[Edge, int], tuple[tuple[int, int], ...]]:
    edge_bit = {edge: 1 << index for index, edge in enumerate(graph.edges)}
    triangles: list[tuple[int, int]] = []
    for left, middle, right in combinations(range(graph.vertex_count), 3):
        triangle_edges = ((left, middle), (left, right), (middle, right))
        if all(edge in edge_bit for edge in triangle_edges):
            mask = sum(edge_bit[edge] for edge in triangle_edges)
            vertex_mask = (1 << left) | (1 << middle) | (1 << right)
            triangles.append((mask, vertex_mask))
    return edge_bit, tuple(triangles)


def _packing_mask(
    packing: tuple[tuple[int, int, int], ...],
    triangle_by_vertices: dict[tuple[int, int, int], int],
) -> int | None:
    used = 0
    for triangle in packing:
        mask = triangle_by_vertices.get(triangle)
        if mask is None or used & mask:
            return None
        used |= mask
    return used


def verify_tuza_packing_cover_independent(
    graph: SimpleGraph, certificate: TuzaPackingCoverCertificate
) -> bool:
    selected = _bounded_graph(graph, 8)
    if selected is None or type(certificate) is not TuzaPackingCoverCertificate:
        return False
    if certificate.graph_payload_digest != selected.payload_digest:
        return False
    edge_bit, triangle_masks = _edge_masks(selected)
    triangle_by_vertices: dict[tuple[int, int, int], int] = {}
    for triangle in combinations(range(selected.vertex_count), 3):
        a, b, c = triangle
        edges = ((a, b), (a, c), (b, c))
        if all(edge in edge_bit for edge in edges):
            triangle_by_vertices[triangle] = sum(edge_bit[edge] for edge in edges)
    if _packing_mask(certificate.packing, triangle_by_vertices) is None:
        return False
    try:
        cover_mask = sum(edge_bit[edge] for edge in certificate.cover_edges)
    except KeyError:
        return False
    return len(certificate.cover_edges) <= 2 * len(certificate.packing) and all(
        cover_mask & triangle_mask for triangle_mask, _ in triangle_masks
    )


def verify_tuza_reducible_vertex_set_independent(
    graph: SimpleGraph, certificate: TuzaReducibleVertexSetCertificate
) -> bool:
    selected = _bounded_graph(graph, 8)
    if (
        selected is None
        or type(certificate) is not TuzaReducibleVertexSetCertificate
        or certificate.graph_payload_digest != selected.payload_digest
        or any(vertex >= selected.vertex_count for vertex in certificate.reduced_vertices)
    ):
        return False
    edge_bit, triangle_masks = _edge_masks(selected)
    triangle_by_vertices: dict[tuple[int, int, int], int] = {}
    for triangle in combinations(range(selected.vertex_count), 3):
        a, b, c = triangle
        edges = ((a, b), (a, c), (b, c))
        if all(edge in edge_bit for edge in edges):
            triangle_by_vertices[triangle] = sum(edge_bit[edge] for edge in edges)
    packing_mask = _packing_mask(certificate.packing, triangle_by_vertices)
    if packing_mask is None:
        return False
    try:
        cover_mask = sum(edge_bit[edge] for edge in certificate.cover_edges)
    except KeyError:
        return False
    if len(certificate.cover_edges) > 2 * len(certificate.packing):
        return False
    reduced_mask = sum(1 << vertex for vertex in certificate.reduced_vertices)
    if any(
        vertex_mask & reduced_mask and not triangle_mask & cover_mask
        for triangle_mask, vertex_mask in triangle_masks
    ):
        return False

    for triangle in certificate.packing:
        for edge in combinations(triangle, 2):
            endpoints = (1 << edge[0]) | (1 << edge[1])
            if not (endpoints & reduced_mask):
                if not edge_bit[edge] & cover_mask:
                    return False
    return True


__all__ = [
    "verify_total_coloring_independent",
    "verify_tuza_packing_cover_independent",
    "verify_tuza_reducible_vertex_set_independent",
]
