"""Independent stdlib-only replay for the exact R33 package evidence.

This file intentionally does not import ``_self_contained`` or any repository
module. Formula generation, canonical JSON, and certificate traversal are
implemented again here.
"""

from __future__ import annotations

import argparse
import hashlib
from itertools import combinations
import json
from pathlib import Path
import re
import sys
from typing import Any


sys.dont_write_bytecode = True
ASSIGNMENT_ALGORITHM = "complete-satisfying-assignment-v1"
REFUTATION_ALGORITHM = "fixed-lex-false-first-least-falsified-clause-tree-v1"
CNF_ENCODING = "triangle-order-negative-then-positive-dimacs-v1"
VARIABLE_ENCODING = "lex-edge-order-red-bit-lsb-first-v1"
MAX_BYTES = 8 * 1024 * 1024
MAX_NODES = 65_535
SHA256 = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
A_FIELDS = {"algorithm", "assignment_code", "cnf_encoding", "formula_dimacs_digest", "schema_version", "variable_encoding", "vertex_count"}
R_FIELDS = {"algorithm", "cnf_encoding", "formula_dimacs_digest", "nodes", "root_node", "schema_version", "variable_encoding", "vertex_count"}


class IndependentError(ValueError):
    pass


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise IndependentError(str(exc)) from exc


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise IndependentError("duplicate JSON key")
        result[key] = value
    return result


def _decode(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or len(payload) > MAX_BYTES:
        raise IndependentError("invalid payload size or type")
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
                raise IndependentError("JSON nesting is too deep")
        elif byte in (0x5D, 0x7D):
            depth -= 1
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=lambda item: (_ for _ in ()).throw(IndependentError(item)),
        )
    except RecursionError as exc:
        raise IndependentError("JSON nesting is too deep") from exc
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise IndependentError(str(exc)) from exc
    try:
        encoded = _canonical(value)
    except RecursionError as exc:
        raise IndependentError("JSON nesting is too deep") from exc
    if type(value) is not dict or encoded != payload:
        raise IndependentError("noncanonical JSON object")
    return value


def _formula(n: int) -> tuple[int, tuple[tuple[int, int, int], ...], str]:
    edge_list = tuple(combinations(range(n), 2))
    variables = {edge: index + 1 for index, edge in enumerate(edge_list)}
    clauses: list[tuple[int, int, int]] = []
    for a, b, c in combinations(range(n), 3):
        triple = (variables[(a, b)], variables[(a, c)], variables[(b, c)])
        clauses.append(tuple(-literal for literal in triple))
        clauses.append(triple)
    lines = [f"p cnf {len(edge_list)} {len(clauses)}"]
    lines += [" ".join(str(literal) for literal in clause) + " 0" for clause in clauses]
    dimacs = ("\n".join(lines) + "\n").encode("ascii")
    return len(edge_list), tuple(clauses), "sha256:" + hashlib.sha256(dimacs).hexdigest()


def _metadata(value: dict[str, Any], n: int, algorithm: str, digest: str) -> bool:
    return (
        type(value["schema_version"]) is int and value["schema_version"] == 1
        and type(value["vertex_count"]) is int and value["vertex_count"] == n
        and type(value["algorithm"]) is str and value["algorithm"] == algorithm
        and type(value["cnf_encoding"]) is str and value["cnf_encoding"] == CNF_ENCODING
        and type(value["variable_encoding"]) is str and value["variable_encoding"] == VARIABLE_ENCODING
        and type(value["formula_dimacs_digest"]) is str
        and SHA256.fullmatch(value["formula_dimacs_digest"]) is not None
        and value["formula_dimacs_digest"] == digest
    )


def _assignment(value: object) -> bool:
    if type(value) is not dict or set(value) != A_FIELDS:
        return False
    variable_count, clauses, formula_digest = _formula(5)
    if not _metadata(value, 5, ASSIGNMENT_ALGORITHM, formula_digest):
        return False
    code = value["assignment_code"]
    if type(code) is not int or not 0 <= code < 1 << variable_count:
        return False
    for clause in clauses:
        if not any(
            ((literal > 0) == bool(code & (1 << (abs(literal) - 1))))
            for literal in clause
        ):
            return False
    return True


def _least_false(clauses: tuple[tuple[int, int, int], ...], prefix: tuple[bool, ...]) -> int | None:
    for index, clause in enumerate(clauses):
        if all(
            abs(literal) <= len(prefix)
            and (literal > 0) != prefix[abs(literal) - 1]
            for literal in clause
        ):
            return index
    return None


def _refutation(value: object) -> bool:
    if type(value) is not dict or set(value) != R_FIELDS:
        return False
    variable_count, clauses, formula_digest = _formula(6)
    if not _metadata(value, 6, REFUTATION_ALGORITHM, formula_digest):
        return False
    if type(value["root_node"]) is not int or value["root_node"] != 0:
        return False
    nodes = value["nodes"]
    if type(nodes) is not list or not 0 < len(nodes) <= MAX_NODES:
        return False
    for node in nodes:
        if type(node) is not dict or type(node.get("kind")) is not str:
            return False
        if node["kind"] == "leaf":
            if set(node) != {"clause_index", "kind"}:
                return False
            if type(node["clause_index"]) is not int or not 0 <= node["clause_index"] < len(clauses):
                return False
        elif node["kind"] == "split":
            if set(node) != {"false_child", "kind", "true_child", "variable"}:
                return False
            if any(type(node[field]) is not int for field in ("false_child", "true_child", "variable")):
                return False
            if not 1 <= node["variable"] <= variable_count:
                return False
            if not all(0 <= node[field] < len(nodes) for field in ("false_child", "true_child")):
                return False
        else:
            return False
    parents = [0] * len(nodes)
    next_id = 0
    seen: set[int] = set()

    class Invalid(Exception):
        pass

    def replay(node_id: int, prefix: tuple[bool, ...]) -> None:
        nonlocal next_id
        if node_id != next_id or node_id in seen:
            raise Invalid
        seen.add(node_id)
        next_id += 1
        node = nodes[node_id]
        least = _least_false(clauses, prefix)
        if least is not None:
            if node["kind"] != "leaf" or node["clause_index"] != least:
                raise Invalid
            for literal in clauses[least]:
                if abs(literal) > len(prefix) or (literal > 0) == prefix[abs(literal) - 1]:
                    raise Invalid
            return
        if node["kind"] != "split" or node["variable"] != len(prefix) + 1:
            raise Invalid
        if len(prefix) >= variable_count:
            raise Invalid
        for child in (node["false_child"], node["true_child"]):
            parents[child] += 1
        if node["false_child"] != next_id:
            raise Invalid
        replay(node["false_child"], prefix + (False,))
        if node["true_child"] != next_id:
            raise Invalid
        replay(node["true_child"], prefix + (True,))

    try:
        replay(0, ())
    except (IndexError, KeyError, TypeError, RecursionError, Invalid):
        return False
    return next_id == len(nodes) and len(seen) == len(nodes) and parents[0] == 0 and all(count == 1 for count in parents[1:])


def check(value: object) -> tuple[bool, str]:
    if type(value) is dict and set(value) == A_FIELDS:
        accepted = _assignment(value)
        return accepted, "independent K5 assignment replay" if accepted else "independent K5 replay rejected"
    if type(value) is dict and set(value) == R_FIELDS:
        accepted = _refutation(value)
        return accepted, "independent K6 refutation replay" if accepted else "independent K6 replay rejected"
    return False, "unrecognized exact evidence schema"


def _result(accepted: bool, reason: str) -> bytes:
    return _canonical({"accepted": accepted, "checker": "independent-v1", "reason": reason, "schema_version": 1})


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(arguments)
    try:
        value = _decode(args.candidate.read_bytes())
        accepted, reason = check(value)
        code = 0 if accepted else 1
    except (OSError, UnicodeError, IndependentError, TypeError, ValueError) as exc:
        accepted, reason, code = False, f"invalid evidence bytes: {exc}", 2
    sys.stdout.buffer.write(_result(accepted, reason) + b"\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
