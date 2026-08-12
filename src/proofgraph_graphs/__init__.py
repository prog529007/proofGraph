"""ProofGraph's dependency-free finite simple-graph domain primitives.

Public names are resolved lazily.  This is a trust-boundary property, not an
import-time optimization: importing an independent checker submodule must not
execute the producer canonicalizer or the primary C5/predicate path through
package initialization.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any, Final

from proofgraph.canonical import SCHEMA_VERSION


DOMAIN_PACK_AND_VERSION = "proofgraph.graphs@1"

_EXPORTS: Final[dict[str, tuple[str, str]]] = {
    "C5Counterexample": (".models", "C5Counterexample"),
    "C5_MINIMALITY_ORDER": (".c5", "C5_MINIMALITY_ORDER"),
    "C5_SMALLER_GRAPH_COUNT": (".c5", "C5_SMALLER_GRAPH_COUNT"),
    "EXHAUSTIVE_CANONICALIZATION_LIMIT": (
        ".canonicalize",
        "EXHAUSTIVE_CANONICALIZATION_LIMIT",
    ),
    "EXHAUSTIVE_VERIFICATION_LIMIT": (".verify", "EXHAUSTIVE_VERIFICATION_LIMIT"),
    "GraphCanonicalizationCertificate": (
        ".models",
        "GraphCanonicalizationCertificate",
    ),
    "GraphArtifactKindRegistration": (
        ".artifacts",
        "GraphArtifactKindRegistration",
    ),
    "GraphCertificateError": (".errors", "GraphCertificateError"),
    "GraphIsomorphismCertificate": (".models", "GraphIsomorphismCertificate"),
    "GraphLimitError": (".errors", "GraphLimitError"),
    "GraphPackError": (".errors", "GraphPackError"),
    "GraphSchemaError": (".errors", "GraphSchemaError"),
    "GraphDomainPack": (".domain_pack", "GraphDomainPack"),
    "FiniteSimpleGraphScope": (".scope", "FiniteSimpleGraphScope"),
    "FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA": (
        ".scope",
        "FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA",
    ),
    "FINITE_SIMPLE_GRAPH_SCOPE_TYPE": (
        ".scope",
        "FINITE_SIMPLE_GRAPH_SCOPE_TYPE",
    ),
    "GRAPH_ARTIFACT_KIND_REGISTRY": (
        ".artifacts",
        "GRAPH_ARTIFACT_KIND_REGISTRY",
    ),
    "GRAPH_DOMAIN_PACK": (".domain_pack", "GRAPH_DOMAIN_PACK"),
    "MATERIALIZED_EDGE_SLOT_LIMIT": (
        ".predicates",
        "MATERIALIZED_EDGE_SLOT_LIMIT",
    ),
    "MaskRange": (".models", "MaskRange"),
    "OddCycleWitness": (".models", "OddCycleWitness"),
    "SimpleGraph": (".models", "SimpleGraph"),
    "VertexMinimalityCertificate": (".models", "VertexMinimalityCertificate"),
    "c5_graph": (".c5", "c5_graph"),
    "c5_counterexample_evidence": (".c5", "c5_counterexample_evidence"),
    "c5_odd_cycle_witness": (".c5", "c5_odd_cycle_witness"),
    "c5_vertex_minimality_certificate": (
        ".c5",
        "c5_vertex_minimality_certificate",
    ),
    "canonicalize_graph": (".canonicalize", "canonicalize_graph"),
    "complement": (".predicates", "complement"),
    "decode_registered_artifact": (
        ".artifacts",
        "decode_registered_artifact",
    ),
    "graph_from_mask": (".predicates", "graph_from_mask"),
    "get_artifact_kind_registration": (
        ".artifacts",
        "get_artifact_kind_registration",
    ),
    "is_bipartite": (".predicates", "is_bipartite"),
    "is_bipartite_independent": (
        ".c5_independent",
        "is_bipartite_independent",
    ),
    "is_triangle_free": (".predicates", "is_triangle_free"),
    "is_triangle_free_independent": (
        ".c5_independent",
        "is_triangle_free_independent",
    ),
    "make_isomorphism_certificate": (
        ".canonicalize",
        "make_isomorphism_certificate",
    ),
    "relabel_graph": (".predicates", "relabel_graph"),
    "upper_triangle_bits": (".predicates", "upper_triangle_bits"),
    "upper_triangle_edges": (".predicates", "upper_triangle_edges"),
    "verify_c5_counterexample": (".c5", "verify_c5_counterexample"),
    "verify_c5_counterexample_evidence": (
        ".c5",
        "verify_c5_counterexample_evidence",
    ),
    "verify_c5_counterexample_evidence_independent": (
        ".c5_independent",
        "verify_c5_counterexample_evidence_independent",
    ),
    "verify_c5_counterexample_independent": (
        ".c5_independent",
        "verify_c5_counterexample_independent",
    ),
    "verify_c5_vertex_minimality": (".c5", "verify_c5_vertex_minimality"),
    "verify_c5_vertex_minimality_independent": (
        ".c5_independent",
        "verify_c5_vertex_minimality_independent",
    ),
    "verify_canonicalization_certificate": (
        ".verify",
        "verify_canonicalization_certificate",
    ),
    "verify_isomorphism_certificate": (".verify", "verify_isomorphism_certificate"),
    "verify_odd_cycle_witness": (".predicates", "verify_odd_cycle_witness"),
}


def __getattr__(name: str) -> Any:
    selected = _EXPORTS.get(name)
    if selected is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute_name = selected
    value = getattr(import_module(module_name, __name__), attribute_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_EXPORTS})


__all__ = [
    "C5Counterexample",
    "C5_MINIMALITY_ORDER",
    "C5_SMALLER_GRAPH_COUNT",
    "DOMAIN_PACK_AND_VERSION",
    "EXHAUSTIVE_CANONICALIZATION_LIMIT",
    "EXHAUSTIVE_VERIFICATION_LIMIT",
    "GraphCanonicalizationCertificate",
    "GraphArtifactKindRegistration",
    "GraphCertificateError",
    "GraphDomainPack",
    "GraphIsomorphismCertificate",
    "GraphLimitError",
    "GraphPackError",
    "GraphSchemaError",
    "FiniteSimpleGraphScope",
    "FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA",
    "FINITE_SIMPLE_GRAPH_SCOPE_TYPE",
    "GRAPH_ARTIFACT_KIND_REGISTRY",
    "GRAPH_DOMAIN_PACK",
    "MATERIALIZED_EDGE_SLOT_LIMIT",
    "MaskRange",
    "OddCycleWitness",
    "SCHEMA_VERSION",
    "SimpleGraph",
    "VertexMinimalityCertificate",
    "c5_graph",
    "c5_counterexample_evidence",
    "c5_odd_cycle_witness",
    "c5_vertex_minimality_certificate",
    "canonicalize_graph",
    "complement",
    "decode_registered_artifact",
    "graph_from_mask",
    "get_artifact_kind_registration",
    "is_bipartite",
    "is_bipartite_independent",
    "is_triangle_free",
    "is_triangle_free_independent",
    "make_isomorphism_certificate",
    "relabel_graph",
    "upper_triangle_bits",
    "upper_triangle_edges",
    "verify_c5_counterexample",
    "verify_c5_counterexample_evidence",
    "verify_c5_counterexample_evidence_independent",
    "verify_c5_counterexample_independent",
    "verify_c5_vertex_minimality",
    "verify_c5_vertex_minimality_independent",
    "verify_canonicalization_certificate",
    "verify_isomorphism_certificate",
    "verify_odd_cycle_witness",
]
