"""Independent verification for graceful six-arm spider certificates.

Only the strict spider wire models and graph-pack error types are shared with
the primary implementation.  This module does not import ``spiders``,
``graceful``, ``SimpleGraph``, the primary graph predicates, or their canonical
JSON helpers.  It reconstructs the deterministic edges and digest directly.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from proofgraph_graphs.errors import GraphCertificateError, GraphLimitError, GraphSchemaError

from .models import GracefulLabelingCertificate, SixArmSpiderInstance


_MATERIALIZED_EDGE_LIMIT = 65_536


def _canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _require_instance(instance: SixArmSpiderInstance) -> None:
    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "independent verification requires an exact SixArmSpiderInstance value"
        )
    instance.__post_init__()
    if sum(instance.arm_lengths) > _MATERIALIZED_EDGE_LIMIT:
        raise GraphLimitError(
            "independent spider verification exceeds the v1 incubator limit of "
            f"{_MATERIALIZED_EDGE_LIMIT} edges"
        )


def independent_spider_edges(
    instance: SixArmSpiderInstance,
) -> tuple[tuple[int, int], ...]:
    """Reconstruct deterministic edges without calling the producer converter."""

    _require_instance(instance)
    edges: list[tuple[int, int]] = []
    next_vertex = 1
    for arm_length in instance.arm_lengths:
        previous = 0
        for _ in range(arm_length):
            vertex = next_vertex
            next_vertex += 1
            edge = (previous, vertex) if previous < vertex else (vertex, previous)
            edges.append(edge)
            previous = vertex
    return tuple(sorted(edges))


def independent_spider_graph_payload_digest(
    instance: SixArmSpiderInstance,
) -> str:
    """Recreate the exact ``SimpleGraph`` payload identity independently."""

    edges = independent_spider_edges(instance)
    graph_payload = {
        "edges": [[left, right] for left, right in edges],
        "schema_version": 1,
        "vertex_count": sum(instance.arm_lengths) + 1,
    }
    return _digest(_canonical_bytes(graph_payload))


def _independent_instance_payload_digest(instance: SixArmSpiderInstance) -> str:
    payload = {
        "arm_lengths": list(instance.arm_lengths),
        "schema_version": 1,
        "vertex_encoding": instance.vertex_encoding,
    }
    return _digest(_canonical_bytes(payload))


def verify_graceful_labeling_independent(
    instance: SixArmSpiderInstance,
    certificate: GracefulLabelingCertificate,
) -> bool:
    """Independently check identity bindings, bijection, and all differences."""

    _require_instance(instance)
    if type(certificate) is not GracefulLabelingCertificate:
        raise GraphCertificateError(
            "independent verification requires an exact "
            "GracefulLabelingCertificate value"
        )
    certificate.__post_init__()

    edge_count = sum(instance.arm_lengths)
    labels = certificate.vertex_labels
    if (
        certificate.instance_payload_digest
        != _independent_instance_payload_digest(instance)
        or certificate.graph_payload_digest
        != independent_spider_graph_payload_digest(instance)
        or len(labels) != edge_count + 1
        or any(type(label) is not int for label in labels)
        or any(label < 0 or label > edge_count for label in labels)
        or len(set(labels)) != edge_count + 1
    ):
        return False

    differences: set[int] = set()
    for left, right in independent_spider_edges(instance):
        difference = abs(labels[left] - labels[right])
        if difference < 1 or difference > edge_count or difference in differences:
            return False
        differences.add(difference)
    return len(differences) == edge_count


__all__ = [
    "independent_spider_edges",
    "independent_spider_graph_payload_digest",
    "verify_graceful_labeling_independent",
]
