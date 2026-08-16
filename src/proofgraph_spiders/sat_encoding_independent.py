"""Independent byte regeneration for the graceful-spider CNF encoding.

This module does not import the primary encoder, graph converter, DIMACS
encoder/parser, or graceful semantics.  It separately reconstructs the graph,
variable map, clause order, raw DIMACS bytes, and all manifest identities.
"""

from __future__ import annotations

import hashlib
from itertools import combinations
import json

from proofgraph_graphs.errors import GraphLimitError, GraphSchemaError

from .models import SixArmSpiderInstance
from .sat_models import GracefulSpiderCNFEncoding


_EDGE_LIMIT = 32


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _require(instance: SixArmSpiderInstance) -> None:
    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError(
            "independent SAT encoding requires an exact SixArmSpiderInstance"
        )
    instance.__post_init__()
    if sum(instance.arm_lengths) > _EDGE_LIMIT:
        raise GraphLimitError(
            f"independent SAT encoding exceeds the {_EDGE_LIMIT}-edge limit"
        )


def _edges(instance: SixArmSpiderInstance) -> tuple[tuple[int, int], ...]:
    answer: list[tuple[int, int]] = []
    next_vertex = 1
    for length in instance.arm_lengths:
        previous = 0
        for _ in range(length):
            current = next_vertex
            next_vertex += 1
            answer.append((previous, current))
            previous = current
    return tuple(sorted(answer))


def _x(vertex_count: int, vertex: int, label: int) -> int:
    return 1 + vertex * vertex_count + label


def _d(vertex_count: int, edge_count: int, edge: int, difference: int) -> int:
    return 1 + vertex_count * vertex_count + edge * edge_count + difference - 1


def _one(values: tuple[int, ...]) -> list[tuple[int, ...]]:
    return [values] + [(-a, -b) for a, b in combinations(values, 2)]


def _clauses(instance: SixArmSpiderInstance) -> tuple[tuple[int, ...], ...]:
    m = sum(instance.arm_lengths)
    n = m + 1
    answer: list[tuple[int, ...]] = []
    for vertex in range(n):
        answer.extend(_one(tuple(_x(n, vertex, label) for label in range(n))))
    for label in range(n):
        answer.extend(_one(tuple(_x(n, vertex, label) for vertex in range(n))))
    for edge in range(m):
        answer.extend(_one(tuple(_d(n, m, edge, value) for value in range(1, m + 1))))
    for value in range(1, m + 1):
        answer.extend(_one(tuple(_d(n, m, edge, value) for edge in range(m))))
    for edge, (left, right) in enumerate(_edges(instance)):
        for a in range(n):
            for b in range(n):
                prefix = (-_x(n, left, a), -_x(n, right, b))
                difference = abs(a - b)
                answer.append(prefix if difference == 0 else prefix + (_d(n, m, edge, difference),))
    return tuple(answer)


def _render(variable_count: int, clauses: tuple[tuple[int, ...], ...]) -> bytes:
    lines = [f"p cnf {variable_count} {len(clauses)}"]
    lines.extend(" ".join((*map(str, clause), "0")) for clause in clauses)
    return ("\n".join(lines) + "\n").encode("ascii")


def _instance_digest(instance: SixArmSpiderInstance) -> str:
    value = {
        "arm_lengths": list(instance.arm_lengths),
        "schema_version": 1,
        "vertex_encoding": instance.vertex_encoding,
    }
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    return _digest(payload)


def _graph_digest(instance: SixArmSpiderInstance) -> str:
    value = {
        "edges": [[left, right] for left, right in _edges(instance)],
        "schema_version": 1,
        "vertex_count": sum(instance.arm_lengths) + 1,
    }
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    return _digest(payload)


def verify_graceful_spider_cnf_independent(
    instance: SixArmSpiderInstance,
    encoding: GracefulSpiderCNFEncoding,
    formula_payload: bytes,
) -> bool:
    """Independently regenerate the complete formula and all bound metadata."""

    _require(instance)
    if type(encoding) is not GracefulSpiderCNFEncoding:
        raise GraphSchemaError(
            "encoding must be an exact GracefulSpiderCNFEncoding"
        )
    if type(formula_payload) is not bytes:
        raise GraphSchemaError("formula_payload must be exactly bytes")
    encoding.__post_init__()
    m = sum(instance.arm_lengths)
    n = m + 1
    clauses = _clauses(instance)
    variable_count = n * n + m * m
    payload = _render(variable_count, clauses)
    expected = GracefulSpiderCNFEncoding(
        instance_payload_digest=_instance_digest(instance),
        graph_payload_digest=_graph_digest(instance),
        formula_payload_digest=_digest(payload),
        vertex_count=n,
        edge_count=m,
        variable_count=variable_count,
        clause_count=len(clauses),
        total_literal_count=sum(len(clause) for clause in clauses),
    )
    return encoding == expected and formula_payload == payload


__all__ = ["verify_graceful_spider_cnf_independent"]
