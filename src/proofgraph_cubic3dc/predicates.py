"""Primary semantic checker for cubic graph 3-decompositions."""

from __future__ import annotations

from collections import deque

from proofgraph_graphs.models import SimpleGraph

from .models import EDGE_COLORS, ThreeDecompositionCertificate


def verify_three_decomposition(
    graph: SimpleGraph, certificate: ThreeDecompositionCertificate
) -> bool:
    """Verify an edge partition into a spanning tree, cycles, and a matching."""

    if type(graph) is not SimpleGraph or type(certificate) is not ThreeDecompositionCertificate:
        return False
    if certificate.graph_payload_digest != graph.payload_digest:
        return False
    colors = certificate.edge_colors
    if len(colors) != len(graph.edges) or any(color not in EDGE_COLORS for color in colors):
        return False
    if graph.vertex_count == 0:
        return False

    full_neighbors = [[] for _ in range(graph.vertex_count)]
    green_neighbors = [[] for _ in range(graph.vertex_count)]
    red_degrees = [0] * graph.vertex_count
    blue_degrees = [0] * graph.vertex_count
    green_edge_count = 0
    for (left, right), color in zip(graph.edges, colors, strict=True):
        full_neighbors[left].append(right)
        full_neighbors[right].append(left)
        if color == "G":
            green_neighbors[left].append(right)
            green_neighbors[right].append(left)
            green_edge_count += 1
        elif color == "R":
            red_degrees[left] += 1
            red_degrees[right] += 1
        else:
            blue_degrees[left] += 1
            blue_degrees[right] += 1

    if any(len(row) != 3 for row in full_neighbors):
        return False
    if green_edge_count != graph.vertex_count - 1:
        return False

    reached = {0}
    frontier = deque([0])
    while frontier:
        vertex = frontier.popleft()
        for adjacent in green_neighbors[vertex]:
            if adjacent not in reached:
                reached.add(adjacent)
                frontier.append(adjacent)
    if len(reached) != graph.vertex_count:
        return False
    if any(degree not in (0, 2) for degree in red_degrees):
        return False
    if any(degree > 1 for degree in blue_degrees):
        return False
    return True


__all__ = ["verify_three_decomposition"]
