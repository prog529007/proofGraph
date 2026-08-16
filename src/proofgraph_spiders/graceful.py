"""Primary executable semantics for graceful six-arm spider labelings.

Candidate production and checking are separate: the constructor below merely
binds candidate labels to deterministic input identities, while the verifier
recomputes every mathematical obligation.
"""

from __future__ import annotations

from collections.abc import Sequence

from proofgraph_graphs.errors import GraphCertificateError, GraphSchemaError

from .graphs import spider_graph
from .models import GracefulLabelingCertificate, SixArmSpiderInstance


def _require_instance(instance: SixArmSpiderInstance) -> None:
    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "graceful labeling requires an exact SixArmSpiderInstance value"
        )
    instance.__post_init__()


def make_graceful_labeling_certificate(
    instance: SixArmSpiderInstance,
    vertex_labels: Sequence[int],
) -> GracefulLabelingCertificate:
    """Bind proposed labels to one exact profile and deterministic graph.

    This producer does not assert that the labels are graceful.  That decision
    belongs solely to ``verify_graceful_labeling`` and independent checkers.
    """

    _require_instance(instance)
    if not isinstance(vertex_labels, (tuple, list)):
        raise GraphSchemaError("vertex_labels must be an integer sequence")
    graph = spider_graph(instance)
    return GracefulLabelingCertificate(
        instance_payload_digest=instance.payload_digest,
        graph_payload_digest=graph.payload_digest,
        vertex_labels=tuple(vertex_labels),
    )


def graceful_edge_differences(
    instance: SixArmSpiderInstance,
    vertex_labels: Sequence[int],
) -> tuple[int, ...]:
    """Return differences in the deterministic graph's sorted edge order."""

    _require_instance(instance)
    if not isinstance(vertex_labels, (tuple, list)):
        raise GraphSchemaError("vertex_labels must be an integer sequence")
    labels = tuple(vertex_labels)
    if len(labels) != instance.vertex_count or any(
        type(label) is not int for label in labels
    ):
        raise GraphSchemaError(
            "edge differences require one integer label per spider vertex"
        )
    graph = spider_graph(instance)
    return tuple(abs(labels[left] - labels[right]) for left, right in graph.edges)


def is_graceful_labeling(
    instance: SixArmSpiderInstance,
    vertex_labels: Sequence[int],
) -> bool:
    """Check the bijection and exact edge-difference definition of gracefulness."""

    _require_instance(instance)
    if not isinstance(vertex_labels, (tuple, list)):
        return False
    labels = tuple(vertex_labels)
    edge_count = instance.edge_count
    if (
        len(labels) != instance.vertex_count
        or any(type(label) is not int for label in labels)
        or any(label < 0 or label > edge_count for label in labels)
        or len(set(labels)) != instance.vertex_count
    ):
        return False

    differences = graceful_edge_differences(instance, labels)
    return (
        len(differences) == edge_count
        and len(set(differences)) == edge_count
        and all(1 <= difference <= edge_count for difference in differences)
    )


def verify_graceful_labeling(
    instance: SixArmSpiderInstance,
    certificate: GracefulLabelingCertificate,
) -> bool:
    """Recompute both digest bindings and every graceful-labeling obligation."""

    _require_instance(instance)
    if type(certificate) is not GracefulLabelingCertificate:
        raise GraphCertificateError(
            "verification requires an exact GracefulLabelingCertificate value"
        )
    certificate.__post_init__()
    graph = spider_graph(instance)
    return (
        certificate.instance_payload_digest == instance.payload_digest
        and certificate.graph_payload_digest == graph.payload_digest
        and is_graceful_labeling(instance, certificate.vertex_labels)
    )


__all__ = [
    "graceful_edge_differences",
    "is_graceful_labeling",
    "make_graceful_labeling_certificate",
    "verify_graceful_labeling",
]
