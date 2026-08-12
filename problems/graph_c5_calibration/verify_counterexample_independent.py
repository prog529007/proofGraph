"""Independent stdlib-only checker for the composite C5 evidence.

This path intentionally does not share the primary checker's algorithms.  It
uses integer adjacency rows, exhaustive colorings, a local recursive
permutation generator, and direct mask rows for the smaller-graph replay.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterator


sys.dont_write_bytecode = True

SCHEMA_VERSION = 1
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
COMPOSITE_FIELDS = {
    "schema_version",
    "graph",
    "odd_cycle_witness",
    "canonicalization_certificate",
    "vertex_minimality_certificate",
}
GRAPH_FIELDS = {"schema_version", "vertex_count", "edges"}
ODD_FIELDS = {"schema_version", "graph_payload_digest", "cycle_vertices"}
CANONICAL_FIELDS = {
    "schema_version",
    "algorithm",
    "source_payload_digest",
    "canonical_payload_digest",
    "old_to_new",
    "canonical_bits",
}
MINIMALITY_FIELDS = {
    "schema_version",
    "counterexample_graph_payload_digest",
    "predicate",
    "measure",
    "encoding",
    "ranges",
    "checked_count",
    "counterexample_masks",
}
RANGE_FIELDS = {"vertex_count", "start_mask", "stop_mask"}


class IndependentCheckError(ValueError):
    pass


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise IndependentCheckError(
            f"value is not canonicalizable JSON: {exc}"
        ) from exc


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _reject_constant(value: str) -> Any:
    raise IndependentCheckError(f"non-finite JSON constant {value!r}")


def _reject_duplicates(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise IndependentCheckError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _decode(payload: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise IndependentCheckError(f"candidate is not strict JSON: {exc}") from exc
    if type(value) is not dict or _canonical(value) != payload:
        raise IndependentCheckError(
            "candidate is not an exact canonical JSON object"
        )
    return value


def _object(value: Any, fields: set[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != fields:
        raise IndependentCheckError(f"{label} has an inexact schema")
    return value


def _schema(value: Any, label: str) -> None:
    if type(value) is not int or value != SCHEMA_VERSION:
        raise IndependentCheckError(f"{label} schema version is unsupported")


def _integer(value: Any, minimum: int, label: str) -> int:
    if type(value) is not int or value < minimum:
        raise IndependentCheckError(
            f"{label} must be an integer at least {minimum}"
        )
    return value


def _sha(value: Any, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise IndependentCheckError(
            f"{label} is not a canonical SHA-256 digest"
        )
    return value


def _graph(
    value: Any,
) -> tuple[int, tuple[tuple[int, int], ...], tuple[int, ...], str]:
    raw = _object(value, GRAPH_FIELDS, "SimpleGraph")
    _schema(raw["schema_version"], "SimpleGraph")
    order = _integer(raw["vertex_count"], 0, "vertex_count")
    if type(raw["edges"]) is not list:
        raise IndependentCheckError("edges must be an array")
    edges: list[tuple[int, int]] = []
    rows = [0] * order
    for index, item in enumerate(raw["edges"]):
        if type(item) is not list or len(item) != 2:
            raise IndependentCheckError(f"edge {index} must have two endpoints")
        left = _integer(item[0], 0, f"edge {index} left")
        right = _integer(item[1], 0, f"edge {index} right")
        if left >= right or right >= order:
            raise IndependentCheckError(f"edge {index} has invalid endpoints")
        edges.append((left, right))
        rows[left] |= 1 << right
        rows[right] |= 1 << left
    if tuple(edges) != tuple(sorted(set(edges))):
        raise IndependentCheckError("edges must be sorted and unique")
    return order, tuple(edges), tuple(rows), _digest(_canonical(raw))


def _triangle_free(
    edges: tuple[tuple[int, int], ...], rows: tuple[int, ...]
) -> bool:
    return all(not (rows[left] & rows[right]) for left, right in edges)


def _bipartite(
    order: int, edges: tuple[tuple[int, int], ...]
) -> bool:
    for coloring in range(1 << order):
        if all(
            ((coloring >> left) & 1) != ((coloring >> right) & 1)
            for left, right in edges
        ):
            return True
    return False


def _slots(order: int) -> tuple[tuple[int, int], ...]:
    return tuple(
        (left, right) for left in range(order) for right in range(left + 1, order)
    )


def _mask_graph(
    order: int, mask: int
) -> tuple[tuple[tuple[int, int], ...], tuple[int, ...]]:
    edges: list[tuple[int, int]] = []
    rows = [0] * order
    for index, (left, right) in enumerate(_slots(order)):
        if mask & (1 << index):
            edges.append((left, right))
            rows[left] |= 1 << right
            rows[right] |= 1 << left
    return tuple(edges), tuple(rows)


def _permutations(order: int) -> Iterator[tuple[int, ...]]:
    selected = [0] * order
    used = [False] * order

    def visit(position: int) -> Iterator[tuple[int, ...]]:
        if position == order:
            yield tuple(selected)
            return
        for image in range(order):
            if used[image]:
                continue
            used[image] = True
            selected[position] = image
            yield from visit(position + 1)
            used[image] = False

    yield from visit(0)


def _relabelled_bits(
    order: int,
    edges: tuple[tuple[int, int], ...],
    mapping: tuple[int, ...],
) -> str:
    row_masks = [0] * order
    for left, right in edges:
        new_left = mapping[left]
        new_right = mapping[right]
        row_masks[new_left] |= 1 << new_right
        row_masks[new_right] |= 1 << new_left
    return "".join(
        "1" if row_masks[left] & (1 << right) else "0"
        for left, right in _slots(order)
    )


def _odd_cycle(
    raw_value: Any,
    order: int,
    rows: tuple[int, ...],
    graph_digest: str,
) -> bool:
    raw = _object(raw_value, ODD_FIELDS, "OddCycleWitness")
    _schema(raw["schema_version"], "OddCycleWitness")
    if _sha(raw["graph_payload_digest"], "odd-cycle graph digest") != graph_digest:
        return False
    if type(raw["cycle_vertices"]) is not list:
        raise IndependentCheckError("cycle_vertices must be an array")
    cycle = tuple(
        _integer(vertex, 0, f"cycle vertex {index}")
        for index, vertex in enumerate(raw["cycle_vertices"])
    )
    if (
        len(cycle) < 3
        or not (len(cycle) & 1)
        or len(set(cycle)) != len(cycle)
        or any(vertex >= order for vertex in cycle)
        or cycle[0] != min(cycle)
        or cycle > (cycle[0], *reversed(cycle[1:]))
    ):
        return False
    return all(
        rows[cycle[index]] & (1 << cycle[(index + 1) % len(cycle)])
        for index in range(len(cycle))
    )


def _canonicalization(
    raw_value: Any,
    order: int,
    edges: tuple[tuple[int, int], ...],
    graph_digest: str,
) -> bool:
    raw = _object(raw_value, CANONICAL_FIELDS, "GraphCanonicalizationCertificate")
    _schema(raw["schema_version"], "GraphCanonicalizationCertificate")
    if raw["algorithm"] != "exhaustive-lex-upper-triangle-v1":
        return False
    if (
        _sha(raw["source_payload_digest"], "source digest") != graph_digest
        or _sha(raw["canonical_payload_digest"], "canonical digest")
        != graph_digest
    ):
        return False
    if type(raw["old_to_new"]) is not list:
        raise IndependentCheckError("old_to_new must be an array")
    mapping = tuple(
        _integer(image, 0, f"mapping image {index}")
        for index, image in enumerate(raw["old_to_new"])
    )
    if mapping != tuple(range(order)):
        return False
    bits = raw["canonical_bits"]
    if (
        type(bits) is not str
        or len(bits) != len(_slots(order))
        or set(bits) - {"0", "1"}
    ):
        return False
    best: tuple[str, tuple[int, ...]] | None = None
    for candidate in _permutations(order):
        observed = (_relabelled_bits(order, edges, candidate), candidate)
        if best is None or observed < best:
            best = observed
    return best == (bits, mapping)


def _minimality(
    raw_value: Any,
    order: int,
    edges: tuple[tuple[int, int], ...],
    rows: tuple[int, ...],
    graph_digest: str,
) -> bool:
    raw = _object(raw_value, MINIMALITY_FIELDS, "VertexMinimalityCertificate")
    _schema(raw["schema_version"], "VertexMinimalityCertificate")
    if (
        _sha(raw["counterexample_graph_payload_digest"], "minimality graph digest")
        != graph_digest
        or raw["predicate"] != "triangle-free-and-non-bipartite-v1"
        or raw["measure"] != "vertex_count"
        or raw["encoding"] != "upper-triangle-mask-lsb0-v1"
        or not _triangle_free(edges, rows)
        or _bipartite(order, edges)
    ):
        return False
    raw_ranges = raw["ranges"]
    if type(raw_ranges) is not list or len(raw_ranges) != order:
        return False
    expected_ranges: list[tuple[int, int, int]] = []
    for expected_order, item in enumerate(raw_ranges):
        declared = _object(item, RANGE_FIELDS, "MaskRange")
        selected_order = _integer(declared["vertex_count"], 0, "range order")
        start = _integer(declared["start_mask"], 0, "range start")
        stop = _integer(declared["stop_mask"], 1, "range stop")
        expected_stop = 1 << (expected_order * (expected_order - 1) // 2)
        if selected_order != expected_order or start != 0 or stop != expected_stop:
            return False
        expected_ranges.append((selected_order, start, stop))
    checked_count = _integer(raw["checked_count"], 1, "checked_count")
    if type(raw["counterexample_masks"]) is not list:
        raise IndependentCheckError("counterexample_masks must be an array")
    declared_masks: list[tuple[int, int]] = []
    for index, item in enumerate(raw["counterexample_masks"]):
        if type(item) is not list or len(item) != 2:
            raise IndependentCheckError(f"counterexample mask {index} is malformed")
        declared_masks.append(
            (_integer(item[0], 0, "mask order"), _integer(item[1], 0, "mask"))
        )
    if tuple(declared_masks) != tuple(sorted(set(declared_masks))):
        raise IndependentCheckError("counterexample masks must be sorted and unique")
    observed: list[tuple[int, int]] = []
    checked = 0
    for smaller_order, start, stop in expected_ranges:
        for mask in range(start, stop):
            checked += 1
            smaller_edges, smaller_rows = _mask_graph(smaller_order, mask)
            if _triangle_free(smaller_edges, smaller_rows) and not _bipartite(
                smaller_order, smaller_edges
            ):
                observed.append((smaller_order, mask))
    return (
        checked == checked_count
        and tuple(observed) == tuple(declared_masks)
        and not observed
    )


def check(candidate: object) -> tuple[bool, str]:
    try:
        raw = _object(candidate, COMPOSITE_FIELDS, "C5Counterexample")
        _schema(raw["schema_version"], "C5Counterexample")
        order, edges, rows, graph_digest = _graph(raw["graph"])
        accepted = (
            order == 5
            and _triangle_free(edges, rows)
            and not _bipartite(order, edges)
            and _odd_cycle(raw["odd_cycle_witness"], order, rows, graph_digest)
            and _canonicalization(
                raw["canonicalization_certificate"], order, edges, graph_digest
            )
            and _minimality(
                raw["vertex_minimality_certificate"],
                order,
                edges,
                rows,
                graph_digest,
            )
        )
    except (IndependentCheckError, KeyError, TypeError, ValueError) as exc:
        return False, f"invalid C5Counterexample schema: {exc}"
    if not accepted:
        return False, "independent complete C5 evidence replay failed"
    return True, "independent checks accept every bound C5 evidence component"


def _result(accepted: bool, reason: str) -> bytes:
    return _canonical(
        {"accepted": accepted, "reason": reason, "schema_version": SCHEMA_VERSION}
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(arguments)
    try:
        raw = _decode(args.candidate.read_bytes())
    except (
        OSError,
        UnicodeError,
        IndependentCheckError,
        TypeError,
        ValueError,
    ) as exc:
        sys.stdout.buffer.write(_result(False, f"invalid candidate bytes: {exc}") + b"\n")
        return 2
    accepted, reason = check(raw)
    sys.stdout.buffer.write(_result(accepted, reason) + b"\n")
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
