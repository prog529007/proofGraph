"""Deterministic graph realization of canonical six-arm spider profiles.

This is an unregistered incubator module.  It does not alter the frozen
``proofgraph.graphs@1`` artifact registry or the approved C5 package closure.
"""

from __future__ import annotations

from proofgraph_graphs.errors import GraphLimitError, GraphSchemaError
from proofgraph_graphs.models import SimpleGraph

from .models import SixArmSpiderInstance


MATERIALIZED_SPIDER_EDGE_LIMIT = 65_536


def _require_instance(instance: SixArmSpiderInstance) -> None:
    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "spider conversion requires an exact SixArmSpiderInstance value"
        )
    instance.__post_init__()
    if instance.edge_count > MATERIALIZED_SPIDER_EDGE_LIMIT:
        raise GraphLimitError(
            "spider graph materialization exceeds the v1 incubator limit of "
            f"{MATERIALIZED_SPIDER_EDGE_LIMIT} edges"
        )


def spider_edges(instance: SixArmSpiderInstance) -> tuple[tuple[int, int], ...]:
    """Return the exact hub-zero, contiguous-arm edge representation."""

    _require_instance(instance)
    edges: list[tuple[int, int]] = []
    for arm_index in range(len(instance.arm_lengths)):
        previous = 0
        for vertex in instance.arm_vertices(arm_index):
            edges.append(tuple(sorted((previous, vertex))))
            previous = vertex
    return tuple(sorted(edges))


def spider_graph(instance: SixArmSpiderInstance) -> SimpleGraph:
    """Convert one canonical profile to its deterministic labeled graph."""

    return SimpleGraph(
        vertex_count=instance.vertex_count,
        edges=spider_edges(instance),
    )


__all__ = [
    "MATERIALIZED_SPIDER_EDGE_LIMIT",
    "spider_edges",
    "spider_graph",
]
