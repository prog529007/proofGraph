"""Structurally independent checker for cubic graph 3-decompositions.

Only the strict shared data models are imported.  This path does not import
the primary checker, its traversal, or its degree-accounting implementation.
It uses the local color-pattern characterization and a disjoint-set tree
test instead.
"""

from __future__ import annotations

from proofgraph_graphs.models import SimpleGraph

from .models import EDGE_COLORS, ThreeDecompositionCertificate


_ALLOWED_LOCAL_PATTERNS = frozenset(
    {
        ("G", "G", "G"),
        ("B", "G", "G"),
        ("G", "R", "R"),
    }
)


def verify_three_decomposition_independent(
    graph: SimpleGraph, certificate: ThreeDecompositionCertificate
) -> bool:
    """Recheck the same theorem through local patterns plus union-find."""

    if type(graph) is not SimpleGraph or type(certificate) is not ThreeDecompositionCertificate:
        return False
    if certificate.graph_payload_digest != graph.payload_digest:
        return False
    colors = certificate.edge_colors
    if len(colors) != len(graph.edges) or any(color not in EDGE_COLORS for color in colors):
        return False
    order = graph.vertex_count
    if order == 0:
        return False

    adjacency_rows = [0] * order
    incident_colors: list[list[str]] = [[] for _ in range(order)]
    green_edges: list[tuple[int, int]] = []
    for index, edge in enumerate(graph.edges):
        left, right = edge
        color = colors[index]
        adjacency_rows[left] |= 1 << right
        adjacency_rows[right] |= 1 << left
        incident_colors[left].append(color)
        incident_colors[right].append(color)
        if color == "G":
            green_edges.append(edge)

    if any(row.bit_count() != 3 for row in adjacency_rows):
        return False
    if any(
        tuple(sorted(colors_at_vertex)) not in _ALLOWED_LOCAL_PATTERNS
        for colors_at_vertex in incident_colors
    ):
        return False
    if len(green_edges) != order - 1:
        return False

    parents = list(range(order))
    ranks = [0] * order

    def representative(vertex: int) -> int:
        while parents[vertex] != vertex:
            parents[vertex] = parents[parents[vertex]]
            vertex = parents[vertex]
        return vertex

    for left, right in green_edges:
        left_root = representative(left)
        right_root = representative(right)
        if left_root == right_root:
            return False
        if ranks[left_root] < ranks[right_root]:
            left_root, right_root = right_root, left_root
        parents[right_root] = left_root
        if ranks[left_root] == ranks[right_root]:
            ranks[left_root] += 1

    root = representative(0)
    return all(representative(vertex) == root for vertex in range(order))


__all__ = ["verify_three_decomposition_independent"]
