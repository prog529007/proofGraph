"""Stdlib-only exact R33 models, producers, and replay helpers.

This module is package-local source.  It deliberately imports no repository
package, so discovery and validation can be staged with this file plus one
small entry-point wrapper and run with an empty ``PYTHONPATH``.
"""

from __future__ import annotations

import hashlib
from itertools import combinations
import json
import re
from typing import Any


SCHEMA_VERSION = 1
ASSIGNMENT_ALGORITHM = "complete-satisfying-assignment-v1"
REFUTATION_ALGORITHM = (
    "fixed-lex-false-first-least-falsified-clause-tree-v1"
)
CNF_ENCODING = "triangle-order-negative-then-positive-dimacs-v1"
VARIABLE_ENCODING = "lex-edge-order-red-bit-lsb-first-v1"
K5_DIMACS_DIGEST = (
    "sha256:9777c3f26ee788b44c93167eeb0d675e8aeebf02d13080f29a31d885a08e4fe8"
)
K6_DIMACS_DIGEST = (
    "sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e"
)
K5_ASSIGNMENT_CODE = 220
MAX_REFUTATION_NODES = 65_535
MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
SHA256 = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

ASSIGNMENT_FIELDS = {
    "algorithm",
    "assignment_code",
    "cnf_encoding",
    "formula_dimacs_digest",
    "schema_version",
    "variable_encoding",
    "vertex_count",
}
REFUTATION_FIELDS = {
    "algorithm",
    "cnf_encoding",
    "formula_dimacs_digest",
    "nodes",
    "root_node",
    "schema_version",
    "variable_encoding",
    "vertex_count",
}
LEAF_FIELDS = {"clause_index", "kind"}
SPLIT_FIELDS = {"false_child", "kind", "true_child", "variable"}


class EvidenceError(ValueError):
    pass


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise EvidenceError(f"value is not canonical JSON: {exc}") from exc


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _duplicates(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise EvidenceError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def decode(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes:
        raise EvidenceError("payload must be exact bytes")
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise EvidenceError("payload exceeds 8 MiB")
    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > 64:
                raise EvidenceError("JSON nesting is too deep")
        elif byte in (0x5D, 0x7D):
            depth -= 1
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_duplicates,
            parse_constant=lambda item: (_ for _ in ()).throw(
                EvidenceError(f"non-finite JSON constant {item!r}")
            ),
        )
    except RecursionError as exc:
        raise EvidenceError("JSON nesting is too deep") from exc
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"payload is not strict JSON: {exc}") from exc
    try:
        encoded = canonical(value)
    except RecursionError as exc:
        raise EvidenceError("JSON nesting is too deep") from exc
    if type(value) is not dict or encoded != payload:
        raise EvidenceError("payload is not one canonical JSON object")
    return value


def _integer(value: object, minimum: int, maximum: int, label: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise EvidenceError(
            f"{label} must be an integer in [{minimum}, {maximum}]"
        )
    return value


def edges(vertex_count: int) -> tuple[tuple[int, int], ...]:
    return tuple(combinations(range(vertex_count), 2))


def formula(
    vertex_count: int,
) -> tuple[int, tuple[tuple[int, int, int], ...], bytes, str]:
    if type(vertex_count) is not int or vertex_count not in (5, 6):
        raise EvidenceError("only exact K5 and K6 are in package scope")
    edge_list = edges(vertex_count)
    variable = {edge: index + 1 for index, edge in enumerate(edge_list)}
    clauses: list[tuple[int, int, int]] = []
    for left, middle, right in combinations(range(vertex_count), 3):
        variables = (
            variable[(left, middle)],
            variable[(left, right)],
            variable[(middle, right)],
        )
        clauses.append(tuple(-item for item in variables))
        clauses.append(variables)
    lines = [f"p cnf {len(edge_list)} {len(clauses)}"]
    lines.extend(" ".join(map(str, clause)) + " 0" for clause in clauses)
    dimacs = ("\n".join(lines) + "\n").encode("ascii")
    return len(edge_list), tuple(clauses), dimacs, digest(dimacs)


def assignment_object(code: int = K5_ASSIGNMENT_CODE) -> dict[str, Any]:
    return {
        "algorithm": ASSIGNMENT_ALGORITHM,
        "assignment_code": code,
        "cnf_encoding": CNF_ENCODING,
        "formula_dimacs_digest": K5_DIMACS_DIGEST,
        "schema_version": SCHEMA_VERSION,
        "variable_encoding": VARIABLE_ENCODING,
        "vertex_count": 5,
    }


def assignment_bytes() -> bytes:
    return canonical(assignment_object())


def _literal_true(literal: int, code: int) -> bool:
    bit = bool(code & (1 << (abs(literal) - 1)))
    return bit if literal > 0 else not bit


def direct_assignment_check(value: object) -> bool:
    """Replay assignment as red/blue graph semantics, not via CNF clauses."""

    if not assignment_shape(value):
        return False
    assert type(value) is dict
    code = value["assignment_code"]
    edge_list = edges(5)
    red = {
        edge for index, edge in enumerate(edge_list) if code & (1 << index)
    }
    for triple in combinations(range(5), 3):
        triple_edges = (
            (triple[0], triple[1]),
            (triple[0], triple[2]),
            (triple[1], triple[2]),
        )
        colors = tuple(edge in red for edge in triple_edges)
        if all(colors) or not any(colors):
            return False
    return True


def assignment_shape(value: object) -> bool:
    if type(value) is not dict or set(value) != ASSIGNMENT_FIELDS:
        return False
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        return False
    if type(value["vertex_count"]) is not int or value["vertex_count"] != 5:
        return False
    if type(value["assignment_code"]) is not int:
        return False
    if not 0 <= value["assignment_code"] < 1 << 10:
        return False
    return (
        type(value["formula_dimacs_digest"]) is str
        and SHA256.fullmatch(value["formula_dimacs_digest"]) is not None
        and value["formula_dimacs_digest"] == K5_DIMACS_DIGEST
        and type(value["algorithm"]) is str
        and value["algorithm"] == ASSIGNMENT_ALGORITHM
        and type(value["cnf_encoding"]) is str
        and value["cnf_encoding"] == CNF_ENCODING
        and type(value["variable_encoding"]) is str
        and value["variable_encoding"] == VARIABLE_ENCODING
    )


def cnf_assignment_check(value: object) -> bool:
    if not assignment_shape(value):
        return False
    assert type(value) is dict
    _, clauses, _, formula_digest = formula(5)
    if formula_digest != value["formula_dimacs_digest"]:
        return False
    return all(
        any(_literal_true(literal, value["assignment_code"]) for literal in clause)
        for clause in clauses
    )


def least_false_clause(
    clauses: tuple[tuple[int, int, int], ...], prefix: tuple[bool, ...]
) -> int | None:
    for clause_index, clause in enumerate(clauses):
        false = True
        for literal in clause:
            variable = abs(literal)
            if variable > len(prefix):
                false = False
                break
            if (literal > 0) == prefix[variable - 1]:
                false = False
                break
        if false:
            return clause_index
    return None


def generate_refutation() -> tuple[dict[str, Any], int]:
    variable_count, clauses, _, formula_digest = formula(6)
    nodes: list[dict[str, Any] | None] = []
    prefix: list[bool] = []
    entered = 0

    def visit() -> int:
        nonlocal entered
        entered += 1
        node_id = len(nodes)
        false_clause = least_false_clause(clauses, tuple(prefix))
        if false_clause is not None:
            nodes.append({"clause_index": false_clause, "kind": "leaf"})
            return node_id
        if len(prefix) == variable_count:
            raise RuntimeError("K6 formula unexpectedly has a model")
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
    assert root == 0 and len(nodes) == entered
    return {
        "algorithm": REFUTATION_ALGORITHM,
        "cnf_encoding": CNF_ENCODING,
        "formula_dimacs_digest": formula_digest,
        "nodes": nodes,
        "root_node": root,
        "schema_version": SCHEMA_VERSION,
        "variable_encoding": VARIABLE_ENCODING,
        "vertex_count": 6,
    }, entered


def refutation_bytes() -> bytes:
    value, _ = generate_refutation()
    return canonical(value)


def refutation_shape(value: object) -> bool:
    if type(value) is not dict or set(value) != REFUTATION_FIELDS:
        return False
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        return False
    if type(value["vertex_count"]) is not int or value["vertex_count"] != 6:
        return False
    if type(value["root_node"]) is not int or value["root_node"] != 0:
        return False
    nodes = value["nodes"]
    if type(nodes) is not list or not 0 < len(nodes) <= MAX_REFUTATION_NODES:
        return False
    if not (
        type(value["formula_dimacs_digest"]) is str
        and SHA256.fullmatch(value["formula_dimacs_digest"]) is not None
        and value["formula_dimacs_digest"] == K6_DIMACS_DIGEST
        and type(value["algorithm"]) is str
        and value["algorithm"] == REFUTATION_ALGORITHM
        and type(value["cnf_encoding"]) is str
        and value["cnf_encoding"] == CNF_ENCODING
        and type(value["variable_encoding"]) is str
        and value["variable_encoding"] == VARIABLE_ENCODING
    ):
        return False
    for node in nodes:
        if type(node) is not dict:
            return False
        if node.get("kind") == "leaf":
            if set(node) != LEAF_FIELDS:
                return False
            if type(node["clause_index"]) is not int:
                return False
            if not 0 <= node["clause_index"] < 40:
                return False
        elif node.get("kind") == "split":
            if set(node) != SPLIT_FIELDS:
                return False
            for field in ("variable", "false_child", "true_child"):
                if type(node[field]) is not int:
                    return False
            if not 1 <= node["variable"] <= 15:
                return False
            if not 0 <= node["false_child"] < len(nodes):
                return False
            if not 0 <= node["true_child"] < len(nodes):
                return False
        else:
            return False
    return True


def _least_monochromatic_code(prefix: tuple[bool, ...]) -> int | None:
    """Interpret a partial assignment directly as colored K6 edges.

    This path does not construct CNF clauses.  Witness codes use the package
    convention: twice the lexicographic triangle index for red and that value
    plus one for blue.
    """

    edge_index = {edge: index for index, edge in enumerate(edges(6))}
    for triangle_index, (left, middle, right) in enumerate(
        combinations(range(6), 3)
    ):
        indices = (
            edge_index[(left, middle)],
            edge_index[(left, right)],
            edge_index[(middle, right)],
        )
        if any(index >= len(prefix) for index in indices):
            continue
        colors = tuple(prefix[index] for index in indices)
        if all(colors):
            return 2 * triangle_index
        if not any(colors):
            return 2 * triangle_index + 1
    return None


def verify_refutation_direct(value: object) -> bool:
    """Replay a K6 tree through direct red/blue graph semantics."""

    if not refutation_shape(value):
        return False
    assert type(value) is dict and type(value["nodes"]) is list
    nodes = value["nodes"]
    parents = [0] * len(nodes)
    expected_id = 0
    visited: set[int] = set()

    class InvalidDirectTree(Exception):
        pass

    def visit(node_id: int, prefix: tuple[bool, ...]) -> None:
        nonlocal expected_id
        if node_id != expected_id or node_id in visited:
            raise InvalidDirectTree
        visited.add(node_id)
        expected_id += 1
        node = nodes[node_id]
        witness_code = _least_monochromatic_code(prefix)
        if witness_code is not None:
            if node["kind"] != "leaf" or node["clause_index"] != witness_code:
                raise InvalidDirectTree
            return
        if node["kind"] != "split":
            raise InvalidDirectTree
        expected_variable = len(prefix) + 1
        if expected_variable > 15 or node["variable"] != expected_variable:
            raise InvalidDirectTree
        false_child = node["false_child"]
        true_child = node["true_child"]
        parents[false_child] += 1
        parents[true_child] += 1
        if false_child != expected_id:
            raise InvalidDirectTree
        visit(false_child, prefix + (False,))
        if true_child != expected_id:
            raise InvalidDirectTree
        visit(true_child, prefix + (True,))

    try:
        visit(0, ())
    except (
        IndexError,
        KeyError,
        TypeError,
        RecursionError,
        InvalidDirectTree,
    ):
        return False
    return (
        expected_id == len(nodes)
        and len(visited) == len(nodes)
        and parents[0] == 0
        and all(count == 1 for count in parents[1:])
    )


def verify_refutation_cnf(value: object) -> bool:
    """Replay a K6 tree by regenerating and evaluating exact CNF clauses."""

    if not refutation_shape(value):
        return False
    assert type(value) is dict and type(value["nodes"]) is list
    variable_count, clauses, _, formula_digest = formula(6)
    if value["formula_dimacs_digest"] != formula_digest:
        return False
    nodes = value["nodes"]
    parents = [0] * len(nodes)
    expected_id = 0
    visited: set[int] = set()

    class InvalidTree(Exception):
        pass

    def visit(node_id: int, prefix: tuple[bool, ...]) -> None:
        nonlocal expected_id
        if node_id != expected_id or node_id in visited:
            raise InvalidTree
        visited.add(node_id)
        expected_id += 1
        node = nodes[node_id]
        first_false = least_false_clause(clauses, prefix)
        if first_false is not None:
            if node["kind"] != "leaf" or node["clause_index"] != first_false:
                raise InvalidTree
            return
        if node["kind"] != "split":
            raise InvalidTree
        variable = len(prefix) + 1
        if variable > variable_count or node["variable"] != variable:
            raise InvalidTree
        for child in (node["false_child"], node["true_child"]):
            parents[child] += 1
        if node["false_child"] != expected_id:
            raise InvalidTree
        visit(node["false_child"], prefix + (False,))
        if node["true_child"] != expected_id:
            raise InvalidTree
        visit(node["true_child"], prefix + (True,))

    try:
        visit(0, ())
    except (IndexError, KeyError, TypeError, RecursionError, InvalidTree):
        return False
    return (
        expected_id == len(nodes)
        and len(visited) == len(nodes)
        and parents[0] == 0
        and all(count == 1 for count in parents[1:])
    )


def detect_kind(value: object) -> str | None:
    if type(value) is not dict:
        return None
    if set(value) == ASSIGNMENT_FIELDS:
        return "assignment"
    if set(value) == REFUTATION_FIELDS:
        return "refutation"
    return None


def result(accepted: bool, reason: str, checker: str) -> bytes:
    return canonical(
        {
            "accepted": accepted,
            "checker": checker,
            "reason": reason,
            "schema_version": SCHEMA_VERSION,
        }
    )
