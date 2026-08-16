"""Deterministic bounded positive search for graceful six-arm spiders.

This module is deliberately an untrusted producer.  A ``found`` result is
returned only after the produced certificate has passed both the primary and
independently implemented graceful-labeling checkers.  An ``exhausted`` status
is untrusted producer telemetry about this complete DFS; it is never a
negative certificate.  Budget exhaustion is reported only as ``node_limit``.
Neither status carries a truth-value implication.

The DFS assigns vertices in a fixed parent-before-child, breadth-across-arms
order.  At each vertex it tries unused labels in decreasing order of the new
edge difference (then increasing label order).  This preference changes only
the traversal order: every locally admissible label is eventually explored.
The sole symmetry reduction fixes the hub label to ``0 .. floor(M / 2)``.
This is complete because label complementation ``x |-> M - x`` preserves all
edge differences and moves every larger hub label into that interval.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from itertools import combinations_with_replacement

from proofgraph_graphs.errors import GraphCertificateError, GraphLimitError, GraphSchemaError

from .graceful import verify_graceful_labeling
from .graphs import spider_graph
from .independent import verify_graceful_labeling_independent
from .models import GracefulLabelingCertificate, SixArmSpiderInstance


MAX_ENUMERATED_SPIDER_EDGE_COUNT = 32
MAX_SEARCHED_SPIDER_EDGE_COUNT = 128


class SpiderSearchStatus(str, Enum):
    """Exact interpretation of a bounded search termination."""

    FOUND = "found"
    EXHAUSTED = "exhausted"
    NODE_LIMIT = "node_limit"


@dataclass(frozen=True, slots=True)
class SpiderSearchResult:
    """Typed result of one bounded exact DFS.

    When returned by :func:`search_graceful_spider`, ``EXHAUSTED`` reports
    that its implementation traversed all labelings modulo the complement
    symmetry.  This dataclass and its counters are freely constructible
    telemetry, not replayable exhaustion evidence.  ``NODE_LIMIT`` is
    inconclusive.  Exactly ``FOUND`` results carry a locally checkable
    certificate.
    """

    instance: SixArmSpiderInstance
    status: SpiderSearchStatus
    nodes_visited: int
    node_limit: int
    certificate: GracefulLabelingCertificate | None = None

    def __post_init__(self) -> None:
        if type(self.instance) is not SixArmSpiderInstance:
            raise GraphSchemaError(
                "SpiderSearchResult.instance must be an exact "
                "SixArmSpiderInstance"
            )
        self.instance.__post_init__()
        if type(self.status) is not SpiderSearchStatus:
            raise GraphSchemaError(
                "SpiderSearchResult.status must be an exact SpiderSearchStatus"
            )
        _require_nonnegative_limit(self.node_limit, label="node_limit")
        _require_nonnegative_limit(self.nodes_visited, label="nodes_visited")
        if self.nodes_visited > self.node_limit:
            raise GraphSchemaError(
                "SpiderSearchResult.nodes_visited cannot exceed node_limit"
            )
        found = self.status is SpiderSearchStatus.FOUND
        if found != (self.certificate is not None):
            raise GraphCertificateError(
                "exactly a found spider-search result must carry a certificate"
            )
        if (
            self.certificate is not None
            and type(self.certificate) is not GracefulLabelingCertificate
        ):
            raise GraphSchemaError(
                "SpiderSearchResult.certificate must be an exact "
                "GracefulLabelingCertificate"
            )
        if self.certificate is not None and (
            not verify_graceful_labeling(self.instance, self.certificate)
            or not verify_graceful_labeling_independent(
                self.instance, self.certificate
            )
        ):
            raise GraphCertificateError(
                "a found spider-search result requires a certificate accepted "
                "by both checkers"
            )


def _require_nonnegative_limit(value: object, *, label: str) -> int:
    if type(value) is not int or value < 0:
        raise GraphLimitError(f"{label} must be a nonnegative integer")
    return value


def enumerate_six_arm_profiles(
    maximum_edge_count: int,
) -> tuple[SixArmSpiderInstance, ...]:
    """Enumerate every sorted six-arm profile with at most the given size.

    The result is finite, unique, and lexicographically ordered.  A bound below
    twelve is valid and produces the empty tuple because every one of the six
    nontrivial arms has length at least two.
    """

    bound = _require_nonnegative_limit(
        maximum_edge_count, label="maximum_edge_count"
    )
    if bound > MAX_ENUMERATED_SPIDER_EDGE_COUNT:
        raise GraphLimitError(
            "profile enumeration exceeds the Phase-2 limit of "
            f"{MAX_ENUMERATED_SPIDER_EDGE_COUNT} edges"
        )
    if bound < 12:
        return ()

    # Five arms consume at least ten edges, so no arm can exceed bound - 10.
    possible_lengths = range(2, bound - 9)
    return tuple(
        SixArmSpiderInstance(arm_lengths=profile)
        for profile in combinations_with_replacement(possible_lengths, 6)
        if sum(profile) <= bound
    )


def _parent_and_assignment_order(
    instance: SixArmSpiderInstance,
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Return canonical parents and a deterministic parent-before-child order."""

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


def search_graceful_spider(
    instance: SixArmSpiderInstance,
    *,
    node_limit: int,
) -> SpiderSearchResult:
    """Run a deterministic, complete-until-budget DFS for one spider.

    A node is one entered partial-assignment state after a hub label has been
    chosen; the completely assigned state is also a node.  Consequently a
    zero-node budget performs no search and is always inconclusive.
    """

    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "search_graceful_spider requires an exact SixArmSpiderInstance"
        )
    instance.__post_init__()
    limit = _require_nonnegative_limit(node_limit, label="node_limit")
    edge_count = instance.edge_count
    if edge_count > MAX_SEARCHED_SPIDER_EDGE_COUNT:
        raise GraphLimitError(
            "graceful-spider DFS exceeds the Phase-2 limit of "
            f"{MAX_SEARCHED_SPIDER_EDGE_COUNT} edges"
        )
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
        candidates.sort(
            key=lambda candidate: (-abs(parent_label - candidate), candidate)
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

    # Complementing all labels preserves every difference, so these are
    # representatives of all complement pairs (including the fixed midpoint).
    for hub_label in range(edge_count // 2 + 1):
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
            "internal spider search candidate failed the primary checker"
        )
    if not verify_graceful_labeling_independent(instance, certificate):
        raise GraphCertificateError(
            "internal spider search candidate failed the independent checker"
        )
    return SpiderSearchResult(
        instance=instance,
        status=SpiderSearchStatus.FOUND,
        nodes_visited=nodes_visited,
        node_limit=limit,
        certificate=certificate,
    )


__all__ = [
    "MAX_ENUMERATED_SPIDER_EDGE_COUNT",
    "MAX_SEARCHED_SPIDER_EDGE_COUNT",
    "SpiderSearchResult",
    "SpiderSearchStatus",
    "enumerate_six_arm_profiles",
    "search_graceful_spider",
]
