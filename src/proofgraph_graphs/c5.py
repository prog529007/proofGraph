"""Known-false C5 calibration primitives and direct exhaustive checks."""

from __future__ import annotations

from itertools import permutations

from .errors import GraphCertificateError, GraphLimitError
from .canonicalize import canonicalize_graph
from .models import (
    C5Counterexample,
    GraphCanonicalizationCertificate,
    MaskRange,
    OddCycleWitness,
    SimpleGraph,
    VertexMinimalityCertificate,
)
from .predicates import (
    graph_from_mask,
    is_bipartite,
    is_triangle_free,
    verify_odd_cycle_witness,
)


C5_MINIMALITY_ORDER = 5
C5_SMALLER_GRAPH_COUNT = 76


def c5_graph() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=5,
        edges=((0, 1), (0, 4), (1, 2), (2, 3), (3, 4)),
    )


def c5_odd_cycle_witness(graph: SimpleGraph | None = None) -> OddCycleWitness:
    selected = c5_graph() if graph is None else graph
    if (
        selected.vertex_count != C5_MINIMALITY_ORDER
        or not is_triangle_free(selected)
        or is_bipartite(selected)
    ):
        raise GraphCertificateError(
            "C5 odd-cycle construction requires an order-five, triangle-free, "
            "non-bipartite graph"
        )
    edges = set(selected.edges)
    least = 0
    for tail in permutations(range(1, selected.vertex_count)):
        cycle = (least, *tail)
        reverse = (least, *reversed(tail))
        if cycle > reverse:
            continue
        if all(
            tuple(sorted((cycle[index], cycle[(index + 1) % len(cycle)])))
            in edges
            for index in range(len(cycle))
        ):
            return OddCycleWitness(
                graph_payload_digest=selected.payload_digest,
                cycle_vertices=cycle,
            )
    raise GraphCertificateError("no canonical five-cycle witness exists")


def verify_c5_counterexample(graph: SimpleGraph, witness: OddCycleWitness) -> bool:
    """Check the exact negation: triangle-free and non-bipartite."""

    return (
        graph.vertex_count == C5_MINIMALITY_ORDER
        and is_triangle_free(graph)
        and not is_bipartite(graph)
        and verify_odd_cycle_witness(graph, witness)
    )


def c5_vertex_minimality_certificate(
    graph: SimpleGraph | None = None,
) -> VertexMinimalityCertificate:
    selected = c5_graph() if graph is None else graph
    if (
        selected.vertex_count != C5_MINIMALITY_ORDER
        or not is_triangle_free(selected)
        or is_bipartite(selected)
    ):
        raise GraphCertificateError(
            "C5 minimality construction requires an order-five, triangle-free, "
            "non-bipartite graph"
        )
    ranges = tuple(
        MaskRange(
            vertex_count=order,
            start_mask=0,
            stop_mask=1 << (order * (order - 1) // 2),
        )
        for order in range(C5_MINIMALITY_ORDER)
    )
    return VertexMinimalityCertificate(
        counterexample_graph_payload_digest=selected.payload_digest,
        ranges=ranges,
        checked_count=sum(item.stop_mask - item.start_mask for item in ranges),
        counterexample_masks=(),
    )


def c5_counterexample_evidence() -> C5Counterexample:
    """Produce the one canonical, fully minimized C5 calibration artifact."""

    canonical, _ = canonicalize_graph(c5_graph())
    observed, canonicalization = canonicalize_graph(canonical)
    if observed != canonical:
        raise GraphCertificateError("canonical C5 construction is not idempotent")
    return C5Counterexample(
        graph=canonical,
        odd_cycle_witness=c5_odd_cycle_witness(canonical),
        canonicalization_certificate=GraphCanonicalizationCertificate(
            source_payload_digest=canonicalization.source_payload_digest,
            canonical_payload_digest=canonicalization.canonical_payload_digest,
            old_to_new=canonicalization.old_to_new,
            canonical_bits=canonicalization.canonical_bits,
        ),
        vertex_minimality_certificate=c5_vertex_minimality_certificate(canonical),
    )


def verify_c5_counterexample_evidence(evidence: C5Counterexample) -> bool:
    """Recompute every semantic, canonicalization, and minimality obligation."""

    if type(evidence) is not C5Counterexample:
        raise GraphCertificateError(
            "C5 evidence verification requires an exact C5Counterexample value"
        )
    canonical, certificate = canonicalize_graph(evidence.graph)
    return (
        canonical == evidence.graph
        and certificate == evidence.canonicalization_certificate
        and verify_c5_counterexample(
            evidence.graph, evidence.odd_cycle_witness
        )
        and verify_c5_vertex_minimality(
            evidence.graph, evidence.vertex_minimality_certificate
        )
    )


def _is_counterexample(graph: SimpleGraph) -> bool:
    return is_triangle_free(graph) and not is_bipartite(graph)


def verify_c5_vertex_minimality(
    graph: SimpleGraph, certificate: VertexMinimalityCertificate
) -> bool:
    """Re-enumerate all 76 smaller graphs; declarations alone prove nothing."""

    if graph.vertex_count != C5_MINIMALITY_ORDER:
        raise GraphLimitError("the v1 C5 minimality checker is fixed at order five")
    if (
        certificate.counterexample_graph_payload_digest != graph.payload_digest
        or not _is_counterexample(graph)
    ):
        return False
    expected_ranges = tuple(
        MaskRange(
            vertex_count=order,
            start_mask=0,
            stop_mask=1 << (order * (order - 1) // 2),
        )
        for order in range(graph.vertex_count)
    )
    if certificate.ranges != expected_ranges:
        return False
    expected_count = sum(item.stop_mask - item.start_mask for item in expected_ranges)
    if certificate.checked_count != expected_count:
        return False

    observed: list[tuple[int, int]] = []
    checked = 0
    for declared in certificate.ranges:
        for mask in range(declared.start_mask, declared.stop_mask):
            checked += 1
            if _is_counterexample(graph_from_mask(declared.vertex_count, mask)):
                observed.append((declared.vertex_count, mask))
    return (
        checked == certificate.checked_count
        and tuple(observed) == certificate.counterexample_masks
        and not observed
    )


__all__ = [
    "C5_MINIMALITY_ORDER",
    "C5_SMALLER_GRAPH_COUNT",
    "c5_counterexample_evidence",
    "c5_graph",
    "c5_odd_cycle_witness",
    "c5_vertex_minimality_certificate",
    "verify_c5_counterexample",
    "verify_c5_counterexample_evidence",
    "verify_c5_vertex_minimality",
]
