"""Primary exact predicates and transformations for finite simple graphs."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence

from .errors import GraphLimitError, GraphSchemaError
from .models import OddCycleWitness, SimpleGraph


MATERIALIZED_EDGE_SLOT_LIMIT = 65_536


def _vertex_count(value: object) -> int:
    if type(value) is not int or value < 0:
        raise GraphSchemaError("vertex_count must be a nonnegative integer")
    return value


def upper_triangle_edges(vertex_count: int) -> tuple[tuple[int, int], ...]:
    """Return the fixed lexicographic upper-triangle edge order."""

    order = _vertex_count(vertex_count)
    slot_count = order * (order - 1) // 2
    if slot_count > MATERIALIZED_EDGE_SLOT_LIMIT:
        raise GraphLimitError(
            "upper-triangle materialization exceeds the v1 limit of "
            f"{MATERIALIZED_EDGE_SLOT_LIMIT} edge slots"
        )
    return tuple((left, right) for left in range(order) for right in range(left + 1, order))


def graph_from_mask(vertex_count: int, mask: int) -> SimpleGraph:
    """Decode the LSB-first upper-triangle mask for one labeled graph."""

    order = _vertex_count(vertex_count)
    if type(mask) is not int or mask < 0:
        raise GraphSchemaError("graph mask must be a nonnegative integer")
    slots = upper_triangle_edges(order)
    if mask >= 1 << len(slots):
        raise GraphSchemaError("graph mask exceeds its upper-triangle encoding")
    return SimpleGraph(
        vertex_count=order,
        edges=tuple(edge for index, edge in enumerate(slots) if mask & (1 << index)),
    )


def upper_triangle_bits(graph: SimpleGraph) -> str:
    edge_set = set(graph.edges)
    return "".join(
        "1" if edge in edge_set else "0"
        for edge in upper_triangle_edges(graph.vertex_count)
    )


def relabel_graph(graph: SimpleGraph, old_to_new: Sequence[int]) -> SimpleGraph:
    if not isinstance(old_to_new, (tuple, list)):
        raise GraphSchemaError("old_to_new must be an integer sequence")
    mapping = tuple(old_to_new)
    if any(type(item) is not int for item in mapping):
        raise GraphSchemaError("old_to_new must contain only integers")
    if len(mapping) != graph.vertex_count or tuple(sorted(mapping)) != tuple(
        range(graph.vertex_count)
    ):
        raise GraphSchemaError("old_to_new must permute every graph vertex exactly")
    transformed = {
        tuple(sorted((mapping[left], mapping[right]))) for left, right in graph.edges
    }
    return SimpleGraph(
        vertex_count=graph.vertex_count,
        edges=tuple(sorted(transformed)),
    )


def complement(graph: SimpleGraph) -> SimpleGraph:
    edge_set = set(graph.edges)
    return SimpleGraph(
        vertex_count=graph.vertex_count,
        edges=tuple(
            edge
            for edge in upper_triangle_edges(graph.vertex_count)
            if edge not in edge_set
        ),
    )


def is_triangle_free(graph: SimpleGraph) -> bool:
    neighbors: dict[int, set[int]] = {}
    for left, right in graph.edges:
        neighbors.setdefault(left, set()).add(right)
        neighbors.setdefault(right, set()).add(left)
    return all(
        not (neighbors[left] & neighbors[right]) for left, right in graph.edges
    )


def is_bipartite(graph: SimpleGraph) -> bool:
    # Isolated vertices never constrain a two-coloring, so sparse graphs with a
    # large declared vertex universe do not require an order-sized allocation.
    neighbors: dict[int, list[int]] = {}
    for left, right in graph.edges:
        neighbors.setdefault(left, []).append(right)
        neighbors.setdefault(right, []).append(left)
    colors: dict[int, int] = {}
    for root in sorted(neighbors):
        if root in colors:
            continue
        colors[root] = 0
        frontier = deque([root])
        while frontier:
            vertex = frontier.popleft()
            color = colors[vertex]
            for adjacent in neighbors[vertex]:
                if adjacent not in colors:
                    colors[adjacent] = 1 - color
                    frontier.append(adjacent)
                elif colors[adjacent] == color:
                    return False
    return True


def verify_odd_cycle_witness(graph: SimpleGraph, witness: OddCycleWitness) -> bool:
    if witness.graph_payload_digest != graph.payload_digest:
        return False
    if any(vertex >= graph.vertex_count for vertex in witness.cycle_vertices):
        return False
    edges = set(graph.edges)
    cycle = witness.cycle_vertices
    return all(
        tuple(sorted((cycle[index], cycle[(index + 1) % len(cycle)]))) in edges
        for index in range(len(cycle))
    )


__all__ = [
    "MATERIALIZED_EDGE_SLOT_LIMIT",
    "complement",
    "graph_from_mask",
    "is_bipartite",
    "is_triangle_free",
    "relabel_graph",
    "upper_triangle_bits",
    "upper_triangle_edges",
    "verify_odd_cycle_witness",
]
