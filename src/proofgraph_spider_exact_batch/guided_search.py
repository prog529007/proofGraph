"""Exact-batch deterministic DFS with one optional traversal-order hint.

The generic spider search is retained byte-for-byte because historical
experiments bind that producer's exact source.  This module is the separately
identified recovery implementation used by the exact-batch campaign.  With no
hint it delegates to the legacy producer exactly.  With a hint it searches the
same complete finite tree modulo label complementation, changing only the
order in which hub labels and locally admissible child labels are visited.

A hint is never a certificate or a pruning rule.  Malformed permutations fail
closed, and a found candidate is still accepted only after both existing
graceful-labeling verifiers agree.
"""

from __future__ import annotations

from proofgraph_graphs.errors import (
    GraphCertificateError,
    GraphLimitError,
    GraphSchemaError,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)
from proofgraph_spiders.search import (
    MAX_SEARCHED_SPIDER_EDGE_COUNT,
    SpiderSearchResult,
    SpiderSearchStatus,
    search_graceful_spider as _legacy_search_graceful_spider,
)


def _require_nonnegative_limit(value: object, *, label: str) -> int:
    if type(value) is not int or value < 0:
        raise GraphLimitError(f"{label} must be a nonnegative integer")
    return value


def _parent_and_assignment_order(
    instance: SixArmSpiderInstance,
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    parents = [-1] * instance.vertex_count
    arms = tuple(instance.arm_vertices(arm_index) for arm_index in range(6))
    for vertices in arms:
        parent = 0
        for vertex in vertices:
            parents[vertex] = parent
            parent = vertex

    assignment_order = tuple(
        arms[arm_index][depth]
        for depth in range(max(instance.arm_lengths))
        for arm_index in range(6)
        if depth < len(arms[arm_index])
    )
    return tuple(parents), assignment_order


def search_graceful_spider_guided(
    instance: SixArmSpiderInstance,
    *,
    node_limit: int,
    preferred_vertex_labels: tuple[int, ...] | None = None,
) -> SpiderSearchResult:
    """Run the legacy DFS order or a complete hint-prioritized variant."""

    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "search_graceful_spider_guided requires an exact "
            "SixArmSpiderInstance"
        )
    instance.__post_init__()
    limit = _require_nonnegative_limit(node_limit, label="node_limit")
    edge_count = instance.edge_count
    if edge_count > MAX_SEARCHED_SPIDER_EDGE_COUNT:
        raise GraphLimitError(
            "guided graceful-spider DFS exceeds the Phase-2 limit of "
            f"{MAX_SEARCHED_SPIDER_EDGE_COUNT} edges"
        )
    if preferred_vertex_labels is None:
        return _legacy_search_graceful_spider(instance, node_limit=limit)
    if type(preferred_vertex_labels) is not tuple:
        raise GraphSchemaError(
            "preferred_vertex_labels must be an exact tuple when present"
        )
    if (
        len(preferred_vertex_labels) != instance.vertex_count
        or any(type(label) is not int for label in preferred_vertex_labels)
        or tuple(sorted(preferred_vertex_labels))
        != tuple(range(edge_count + 1))
    ):
        raise GraphSchemaError(
            "preferred_vertex_labels must be an exact permutation for the "
            "searched instance"
        )

    preferred = preferred_vertex_labels
    if preferred[0] > edge_count // 2:
        preferred = tuple(edge_count - label for label in preferred)

    graph = spider_graph(instance)
    parents, assignment_order = _parent_and_assignment_order(instance)
    labels = [-1] * instance.vertex_count
    used_labels = [False] * (edge_count + 1)
    used_differences = [False] * (edge_count + 1)
    nodes_visited = 0
    hit_limit = False
    found_labels: tuple[int, ...] | None = None

    def visit(position: int) -> bool:
        nonlocal found_labels, hit_limit, nodes_visited
        if nodes_visited >= limit:
            hit_limit = True
            return False
        nodes_visited += 1

        if position == len(assignment_order):
            found_labels = tuple(labels)
            return True

        vertex = assignment_order[position]
        parent_label = labels[parents[vertex]]
        candidates = [
            candidate
            for candidate in range(edge_count + 1)
            if not used_labels[candidate]
            and not used_differences[abs(parent_label - candidate)]
        ]
        preferred_label = preferred[vertex]
        candidates.sort(
            key=lambda candidate: (
                candidate != preferred_label,
                -abs(parent_label - candidate),
                candidate,
            )
        )

        for candidate in candidates:
            difference = abs(parent_label - candidate)
            labels[vertex] = candidate
            used_labels[candidate] = True
            used_differences[difference] = True

            if visit(position + 1):
                return True

            labels[vertex] = -1
            used_labels[candidate] = False
            used_differences[difference] = False
            if hit_limit:
                return False
        return False

    hub_labels = tuple(range(edge_count // 2 + 1))
    preferred_hub = preferred[0]
    hub_labels = (
        preferred_hub,
        *(label for label in hub_labels if label != preferred_hub),
    )
    for hub_label in hub_labels:
        labels[0] = hub_label
        used_labels[hub_label] = True
        if visit(0):
            break
        labels[0] = -1
        used_labels[hub_label] = False
        if hit_limit:
            break

    if found_labels is None:
        return SpiderSearchResult(
            instance=instance,
            status=(
                SpiderSearchStatus.NODE_LIMIT
                if hit_limit
                else SpiderSearchStatus.EXHAUSTED
            ),
            nodes_visited=nodes_visited,
            node_limit=limit,
        )

    certificate = GracefulLabelingCertificate(
        instance_payload_digest=instance.payload_digest,
        graph_payload_digest=graph.payload_digest,
        vertex_labels=found_labels,
    )
    if not verify_graceful_labeling(instance, certificate):
        raise GraphCertificateError(
            "internal guided spider search candidate failed the primary checker"
        )
    if not verify_graceful_labeling_independent(instance, certificate):
        raise GraphCertificateError(
            "internal guided spider search candidate failed the independent checker"
        )
    return SpiderSearchResult(
        instance=instance,
        status=SpiderSearchStatus.FOUND,
        nodes_visited=nodes_visited,
        node_limit=limit,
        certificate=certificate,
    )


__all__ = ["search_graceful_spider_guided"]
