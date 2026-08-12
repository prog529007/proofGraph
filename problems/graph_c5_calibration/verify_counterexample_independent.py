"""Independent semantic checker for the composite C5 evidence.

This path does not import the package producer, package composite alias,
primary C5 predicates, or the primary checker.  It shares only the committed
wire models and the independently implemented graph-pack verifier paths.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from pathlib import Path
import sys
from typing import Any

from proofgraph.canonical import canonical_json_bytes
from proofgraph_graphs.c5_independent import (
    verify_c5_counterexample_evidence_independent,
)
from proofgraph_graphs.errors import GraphPackError, GraphSchemaError
from proofgraph_graphs.models import (
    C5Counterexample,
    GraphCanonicalizationCertificate,
    OddCycleWitness,
    SimpleGraph,
    VertexMinimalityCertificate,
)
from proofgraph_graphs.wire import (
    decode_canonical_object,
    require_exact_keys,
    require_schema_version,
)


_FIELDS = frozenset(
    {
        "schema_version",
        "graph",
        "odd_cycle_witness",
        "canonicalization_certificate",
        "vertex_minimality_certificate",
    }
)


def _nested(value: Mapping[str, Any], name: str) -> dict[str, Any]:
    selected = value[name]
    if type(selected) is not dict:
        raise GraphSchemaError(f"C5Counterexample.{name} must be an object")
    return selected


def _parse(candidate: object) -> C5Counterexample:
    require_exact_keys(candidate, _FIELDS, label="C5Counterexample")  # type: ignore[arg-type]
    raw: Mapping[str, Any] = candidate  # type: ignore[assignment]
    require_schema_version(raw["schema_version"], label="C5Counterexample.schema_version")
    graph = SimpleGraph.from_dict(_nested(raw, "graph"))
    odd_cycle = OddCycleWitness.from_dict(_nested(raw, "odd_cycle_witness"))
    canonicalization = GraphCanonicalizationCertificate.from_dict(
        _nested(raw, "canonicalization_certificate")
    )
    minimality = VertexMinimalityCertificate.from_dict(
        _nested(raw, "vertex_minimality_certificate")
    )

    graph_digest = graph.payload_digest
    if graph.vertex_count != 5:
        raise GraphSchemaError("C5Counterexample graph must have five vertices")
    if odd_cycle.graph_payload_digest != graph_digest:
        raise GraphSchemaError("odd-cycle witness targets another graph")
    if (
        canonicalization.source_payload_digest != graph_digest
        or canonicalization.canonical_payload_digest != graph_digest
        or canonicalization.old_to_new != tuple(range(graph.vertex_count))
    ):
        raise GraphSchemaError("canonical graph lacks its identity binding")
    if minimality.counterexample_graph_payload_digest != graph_digest:
        raise GraphSchemaError("minimality certificate targets another graph")
    return C5Counterexample(
        graph=graph,
        odd_cycle_witness=odd_cycle,
        canonicalization_certificate=canonicalization,
        vertex_minimality_certificate=minimality,
    )


def check(candidate: object) -> tuple[bool, str]:
    try:
        evidence = _parse(candidate)
    except (GraphPackError, KeyError, TypeError, ValueError) as exc:
        return False, f"invalid C5Counterexample schema: {exc}"

    if not verify_c5_counterexample_evidence_independent(evidence):
        return False, "independent complete C5 evidence replay failed"
    return True, "independent checks accept every bound C5 evidence component"


def _result(accepted: bool, reason: str) -> bytes:
    return canonical_json_bytes(
        {"accepted": accepted, "reason": reason, "schema_version": 1}
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(arguments)
    try:
        raw = decode_canonical_object(
            args.candidate.read_bytes(), label="C5Counterexample"
        )
    except (OSError, UnicodeError, GraphPackError, TypeError, ValueError) as exc:
        sys.stdout.buffer.write(_result(False, f"invalid candidate bytes: {exc}") + b"\n")
        return 2
    accepted, reason = check(raw)
    sys.stdout.buffer.write(_result(accepted, reason) + b"\n")
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
