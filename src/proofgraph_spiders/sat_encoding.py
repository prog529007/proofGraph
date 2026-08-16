"""Deterministic complete SAT encoding for bounded graceful spiders.

This module is a problem-specific Phase-2 incubator.  It creates and checks
exact DIMACS bytes but does not invoke a solver, interpret UNSAT, register an
artifact, or close a ProofGraph claim.

For a spider with ``M`` edges and ``M+1`` vertices, variables are:

* ``X[v,l]`` in vertex-major then label order for labels ``0..M``;
* ``D[e,d]`` in deterministic edge-major then difference order ``1..M``.

Clauses, in order, assert exactly one label per vertex, exactly one vertex per
label, exactly one difference per edge, exactly one edge per difference, and
then bind every ordered endpoint-label pair to the corresponding edge
difference.  Thus SAT models and graceful labelings translate in both
directions without relying on a search heuristic.
"""

from __future__ import annotations

from itertools import combinations

from proofgraph_graphs.errors import GraphCertificateError, GraphLimitError, GraphSchemaError
from proofgraph_sat.dimacs import CanonicalDimacsCNF
from proofgraph_sat.independent import independent_verify_sat_model_certificate
from proofgraph_sat.models import SATModelCertificate
from proofgraph_sat.sat import verify_sat_model_certificate

from .graceful import make_graceful_labeling_certificate, verify_graceful_labeling
from .graphs import spider_edges, spider_graph
from .independent import verify_graceful_labeling_independent
from .models import GracefulLabelingCertificate, SixArmSpiderInstance
from .sat_models import GracefulSpiderCNFEncoding


MAX_ENCODED_SPIDER_EDGE_COUNT = 32


def _require_instance(instance: SixArmSpiderInstance) -> None:
    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "spider SAT encoding requires an exact SixArmSpiderInstance"
        )
    instance.__post_init__()
    if instance.edge_count > MAX_ENCODED_SPIDER_EDGE_COUNT:
        raise GraphLimitError(
            "spider SAT encoding exceeds the incubator limit of "
            f"{MAX_ENCODED_SPIDER_EDGE_COUNT} edges"
        )


def vertex_label_variable(
    instance: SixArmSpiderInstance, vertex: int, label: int
) -> int:
    """Return the one-based DIMACS variable for ``X[vertex,label]``."""

    _require_instance(instance)
    if type(vertex) is not int or not 0 <= vertex < instance.vertex_count:
        raise GraphSchemaError("vertex is outside the encoded spider")
    if type(label) is not int or not 0 <= label <= instance.edge_count:
        raise GraphSchemaError("label is outside 0..M")
    return 1 + vertex * instance.vertex_count + label


def edge_difference_variable(
    instance: SixArmSpiderInstance, edge_index: int, difference: int
) -> int:
    """Return the one-based DIMACS variable for ``D[edge,difference]``."""

    _require_instance(instance)
    if type(edge_index) is not int or not 0 <= edge_index < instance.edge_count:
        raise GraphSchemaError("edge_index is outside the encoded spider")
    if type(difference) is not int or not 1 <= difference <= instance.edge_count:
        raise GraphSchemaError("difference is outside 1..M")
    label_variables = instance.vertex_count * instance.vertex_count
    return 1 + label_variables + edge_index * instance.edge_count + difference - 1


def _exactly_one(variables: tuple[int, ...]) -> list[tuple[int, ...]]:
    return [variables] + [(-left, -right) for left, right in combinations(variables, 2)]


def _formula_clauses(instance: SixArmSpiderInstance) -> tuple[tuple[int, ...], ...]:
    edge_count = instance.edge_count
    vertex_count = instance.vertex_count
    clauses: list[tuple[int, ...]] = []

    for vertex in range(vertex_count):
        clauses.extend(
            _exactly_one(
                tuple(
                    vertex_label_variable(instance, vertex, label)
                    for label in range(vertex_count)
                )
            )
        )
    for label in range(vertex_count):
        clauses.extend(
            _exactly_one(
                tuple(
                    vertex_label_variable(instance, vertex, label)
                    for vertex in range(vertex_count)
                )
            )
        )
    for edge_index in range(edge_count):
        clauses.extend(
            _exactly_one(
                tuple(
                    edge_difference_variable(instance, edge_index, difference)
                    for difference in range(1, edge_count + 1)
                )
            )
        )
    for difference in range(1, edge_count + 1):
        clauses.extend(
            _exactly_one(
                tuple(
                    edge_difference_variable(instance, edge_index, difference)
                    for edge_index in range(edge_count)
                )
            )
        )

    for edge_index, (left, right) in enumerate(spider_edges(instance)):
        for left_label in range(vertex_count):
            left_variable = vertex_label_variable(instance, left, left_label)
            for right_label in range(vertex_count):
                right_variable = vertex_label_variable(instance, right, right_label)
                difference = abs(left_label - right_label)
                if difference == 0:
                    clauses.append((-left_variable, -right_variable))
                else:
                    clauses.append(
                        (
                            -left_variable,
                            -right_variable,
                            edge_difference_variable(
                                instance, edge_index, difference
                            ),
                        )
                    )
    return tuple(clauses)


def build_graceful_spider_cnf(
    instance: SixArmSpiderInstance,
) -> tuple[GracefulSpiderCNFEncoding, bytes]:
    """Build the exact encoding record and canonical DIMACS bytes."""

    _require_instance(instance)
    variable_count = (
        instance.vertex_count * instance.vertex_count
        + instance.edge_count * instance.edge_count
    )
    formula = CanonicalDimacsCNF.from_clauses(
        variable_count=variable_count,
        clauses=_formula_clauses(instance),
    )
    graph = spider_graph(instance)
    encoding = GracefulSpiderCNFEncoding(
        instance_payload_digest=instance.payload_digest,
        graph_payload_digest=graph.payload_digest,
        formula_payload_digest=formula.payload_digest,
        vertex_count=instance.vertex_count,
        edge_count=instance.edge_count,
        variable_count=formula.variable_count,
        clause_count=formula.clause_count,
        total_literal_count=formula.total_literal_count,
    )
    return encoding, formula.to_dimacs_bytes()


def verify_graceful_spider_cnf(
    instance: SixArmSpiderInstance,
    encoding: GracefulSpiderCNFEncoding,
    formula_payload: bytes,
) -> bool:
    """Regenerate and compare every metadata field and formula byte."""

    _require_instance(instance)
    if type(encoding) is not GracefulSpiderCNFEncoding:
        raise GraphSchemaError(
            "encoding must be an exact GracefulSpiderCNFEncoding"
        )
    encoding.__post_init__()
    if type(formula_payload) is not bytes:
        raise GraphSchemaError("formula_payload must be exactly bytes")
    expected_encoding, expected_payload = build_graceful_spider_cnf(instance)
    return encoding == expected_encoding and formula_payload == expected_payload


def sat_model_for_graceful_labeling(
    instance: SixArmSpiderInstance,
    certificate: GracefulLabelingCertificate,
) -> tuple[GracefulSpiderCNFEncoding, bytes, SATModelCertificate]:
    """Construct and double-check a SAT model from a graceful labeling."""

    _require_instance(instance)
    if type(certificate) is not GracefulLabelingCertificate:
        raise GraphCertificateError(
            "certificate must be an exact GracefulLabelingCertificate"
        )
    certificate.__post_init__()
    if not verify_graceful_labeling(
        instance, certificate
    ) or not verify_graceful_labeling_independent(instance, certificate):
        raise GraphCertificateError(
            "SAT model construction requires a doubly checked graceful labeling"
        )
    encoding, formula_payload = build_graceful_spider_cnf(instance)
    bits = ["0"] * encoding.variable_count
    for vertex, label in enumerate(certificate.vertex_labels):
        bits[vertex_label_variable(instance, vertex, label) - 1] = "1"
    for edge_index, (left, right) in enumerate(spider_edges(instance)):
        difference = abs(
            certificate.vertex_labels[left] - certificate.vertex_labels[right]
        )
        bits[edge_difference_variable(instance, edge_index, difference) - 1] = "1"
    model = SATModelCertificate(
        formula_payload_digest=encoding.formula_payload_digest,
        values="".join(bits),
        variable_count=encoding.variable_count,
    )
    model_payload = model.to_bytes()
    if not verify_sat_model_certificate(
        formula_payload, model_payload
    ) or not independent_verify_sat_model_certificate(formula_payload, model_payload):
        raise GraphCertificateError("constructed graceful-spider SAT model failed")
    return encoding, formula_payload, model


def graceful_labeling_from_sat_model(
    instance: SixArmSpiderInstance,
    encoding: GracefulSpiderCNFEncoding,
    formula_payload: bytes,
    model_payload: bytes,
) -> GracefulLabelingCertificate:
    """Decode a checked exact model back to a doubly checked labeling."""

    if not verify_graceful_spider_cnf(instance, encoding, formula_payload):
        raise GraphCertificateError("SAT formula is not the exact spider encoding")
    if type(model_payload) is not bytes:
        raise GraphSchemaError("model_payload must be exactly bytes")
    if not verify_sat_model_certificate(
        formula_payload, model_payload
    ) or not independent_verify_sat_model_certificate(formula_payload, model_payload):
        raise GraphCertificateError("SAT model is not accepted by both replayers")
    model = SATModelCertificate.from_bytes(model_payload)
    labels: list[int] = []
    for vertex in range(instance.vertex_count):
        selected = tuple(
            label
            for label in range(instance.vertex_count)
            if model.values[vertex_label_variable(instance, vertex, label) - 1]
            == "1"
        )
        if len(selected) != 1:
            raise GraphCertificateError("SAT model does not select one vertex label")
        labels.append(selected[0])
    certificate = make_graceful_labeling_certificate(instance, tuple(labels))
    if not verify_graceful_labeling(
        instance, certificate
    ) or not verify_graceful_labeling_independent(instance, certificate):
        raise GraphCertificateError("decoded SAT model is not a graceful labeling")
    return certificate


__all__ = [
    "MAX_ENCODED_SPIDER_EDGE_COUNT",
    "build_graceful_spider_cnf",
    "edge_difference_variable",
    "graceful_labeling_from_sat_model",
    "sat_model_for_graceful_labeling",
    "verify_graceful_spider_cnf",
    "vertex_label_variable",
]
