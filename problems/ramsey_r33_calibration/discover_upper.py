"""Untrusted stdlib-only producer for the exact K6 branching refutation."""

from __future__ import annotations

from itertools import combinations
import json
import os
from pathlib import Path
import sys
from typing import Any


sys.dont_write_bytecode = True


def _clauses() -> tuple[tuple[int, int, int], ...]:
    edge_list = tuple(combinations(range(6), 2))
    variable = {edge: index + 1 for index, edge in enumerate(edge_list)}
    result: list[tuple[int, int, int]] = []
    for left, middle, right in combinations(range(6), 3):
        variables = (
            variable[(left, middle)],
            variable[(left, right)],
            variable[(middle, right)],
        )
        result.append(tuple(-item for item in variables))
        result.append(variables)
    return tuple(result)


def _least_false(
    clauses: tuple[tuple[int, int, int], ...], prefix: tuple[bool, ...]
) -> int | None:
    for index, clause in enumerate(clauses):
        if all(
            abs(literal) <= len(prefix)
            and (literal > 0) != prefix[abs(literal) - 1]
            for literal in clause
        ):
            return index
    return None


def generate() -> bytes:
    clauses = _clauses()
    nodes: list[dict[str, Any] | None] = []
    prefix: list[bool] = []

    def visit() -> int:
        node_id = len(nodes)
        false_clause = _least_false(clauses, tuple(prefix))
        if false_clause is not None:
            nodes.append({"clause_index": false_clause, "kind": "leaf"})
            return node_id
        if len(prefix) == 15:
            raise RuntimeError("exact K6 formula unexpectedly has a model")
        nodes.append(None)
        variable = len(prefix) + 1
        prefix.append(False)
        false_child = visit()
        prefix.pop()
        prefix.append(True)
        true_child = visit()
        prefix.pop()
        nodes[node_id] = {
            "false_child": false_child,
            "kind": "split",
            "true_child": true_child,
            "variable": variable,
        }
        return node_id

    root = visit()
    value = {
        "algorithm": "fixed-lex-false-first-least-falsified-clause-tree-v1",
        "cnf_encoding": "triangle-order-negative-then-positive-dimacs-v1",
        "formula_dimacs_digest": "sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e",
        "nodes": nodes,
        "root_node": root,
        "schema_version": 1,
        "variable_encoding": "lex-edge-order-red-bit-lsb-first-v1",
        "vertex_count": 6,
    }
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def emit(payload: bytes) -> None:
    output = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
    if output is None:
        sys.stdout.buffer.write(payload)
    else:
        (Path(output) / "refutation.json").write_bytes(payload)


def main() -> int:
    emit(generate())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
