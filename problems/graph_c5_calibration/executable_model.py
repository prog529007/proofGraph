"""Self-contained executable semantics for the C5 calibration target.

This file is part of the semantic fingerprint, so its behavior deliberately
closes over the Python standard library only.  It parses and recomputes every
component of the canonical C5 evidence instead of depending on repository
modules that would sit outside that fingerprint.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
from itertools import combinations, permutations
import json
from pathlib import Path
import re
import sys
from typing import Any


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
ODD_CYCLE_FIELDS = {"schema_version", "graph_payload_digest", "cycle_vertices"}
CANONICALIZATION_FIELDS = {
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
SANITY_FIELDS = {"schema_version", "positive", "negative"}
CASE_FIELDS = {"id", "mutation"}
MUTATIONS = {
    "none",
    "graph",
    "odd_cycle_witness",
    "canonicalization_certificate",
    "vertex_minimality_certificate",
    "c4_semantics",
    "k3_semantics",
}
CANONICALIZATION_ALGORITHM = "exhaustive-lex-upper-triangle-v1"
MINIMALITY_PREDICATE = "triangle-free-and-non-bipartite-v1"
MINIMALITY_MEASURE = "vertex_count"
MINIMALITY_ENCODING = "upper-triangle-mask-lsb0-v1"


class ModelError(ValueError):
    """The executable model received malformed or false evidence."""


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
        raise ModelError(f"value is not canonicalizable JSON: {exc}") from exc


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _reject_constant(value: str) -> Any:
    raise ModelError(f"non-finite JSON constant {value!r}")


def _reject_duplicates(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ModelError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _strict_object(payload: bytes, *, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise ModelError(f"{label} is not strict JSON: {exc}") from exc
    if type(value) is not dict or _canonical(value) != payload:
        raise ModelError(f"{label} is not an exact canonical JSON object")
    return value


def _exact_object(value: Any, fields: set[str], *, label: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != fields:
        raise ModelError(f"{label} has an inexact schema")
    return value


def _schema(value: Any, *, label: str) -> None:
    if type(value) is not int or value != SCHEMA_VERSION:
        raise ModelError(f"{label} has an unsupported schema version")


def _integer(value: Any, *, minimum: int, label: str) -> int:
    if type(value) is not int or value < minimum:
        raise ModelError(f"{label} must be an integer at least {minimum}")
    return value


def _canonical_digest(value: Any, *, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ModelError(f"{label} must be a canonical SHA-256 digest")
    return value


def _parse_graph(value: Any) -> tuple[int, tuple[tuple[int, int], ...], str]:
    graph = _exact_object(value, GRAPH_FIELDS, label="SimpleGraph")
    _schema(graph["schema_version"], label="SimpleGraph")
    order = _integer(graph["vertex_count"], minimum=0, label="vertex_count")
    raw_edges = graph["edges"]
    if type(raw_edges) is not list:
        raise ModelError("SimpleGraph.edges must be an array")
    edges: list[tuple[int, int]] = []
    for index, raw_edge in enumerate(raw_edges):
        if type(raw_edge) is not list or len(raw_edge) != 2:
            raise ModelError(f"edge {index} is not a two-element array")
        left = _integer(raw_edge[0], minimum=0, label=f"edge {index} left")
        right = _integer(raw_edge[1], minimum=0, label=f"edge {index} right")
        if left >= right or right >= order:
            raise ModelError(f"edge {index} is not a valid ordered endpoint pair")
        edges.append((left, right))
    if tuple(edges) != tuple(sorted(set(edges))):
        raise ModelError("SimpleGraph.edges must be sorted and unique")
    return order, tuple(edges), _digest(_canonical(graph))


def _triangle_free(order: int, edges: tuple[tuple[int, int], ...]) -> bool:
    adjacency = set(edges)
    return all(
        not {
            tuple(sorted((left, middle))),
            tuple(sorted((left, right))),
            tuple(sorted((middle, right))),
        }
        <= adjacency
        for left, middle, right in combinations(range(order), 3)
    )


def _bipartite(order: int, edges: tuple[tuple[int, int], ...]) -> bool:
    neighbors: list[list[int]] = [[] for _ in range(order)]
    for left, right in edges:
        neighbors[left].append(right)
        neighbors[right].append(left)
    colors: list[int | None] = [None] * order
    for start in range(order):
        if colors[start] is not None:
            continue
        colors[start] = 0
        queue = [start]
        while queue:
            vertex = queue.pop()
            for neighbor in neighbors[vertex]:
                if colors[neighbor] is None:
                    colors[neighbor] = 1 - colors[vertex]  # type: ignore[operator]
                    queue.append(neighbor)
                elif colors[neighbor] == colors[vertex]:
                    return False
    return True


def _slots(order: int) -> tuple[tuple[int, int], ...]:
    return tuple(
        (left, right) for left in range(order) for right in range(left + 1, order)
    )


def _graph_from_mask(order: int, mask: int) -> tuple[tuple[int, int], ...]:
    return tuple(edge for index, edge in enumerate(_slots(order)) if mask & (1 << index))


def _bits(
    order: int,
    edges: tuple[tuple[int, int], ...],
    mapping: tuple[int, ...],
) -> str:
    transformed = {
        tuple(sorted((mapping[left], mapping[right]))) for left, right in edges
    }
    return "".join("1" if edge in transformed else "0" for edge in _slots(order))


def _verify_odd_cycle(
    value: Any,
    *,
    order: int,
    edges: tuple[tuple[int, int], ...],
    graph_digest: str,
) -> bool:
    witness = _exact_object(value, ODD_CYCLE_FIELDS, label="OddCycleWitness")
    _schema(witness["schema_version"], label="OddCycleWitness")
    if (
        _canonical_digest(
            witness["graph_payload_digest"], label="odd-cycle graph digest"
        )
        != graph_digest
    ):
        return False
    raw_cycle = witness["cycle_vertices"]
    if type(raw_cycle) is not list:
        raise ModelError("OddCycleWitness.cycle_vertices must be an array")
    cycle = tuple(
        _integer(vertex, minimum=0, label=f"cycle vertex {index}")
        for index, vertex in enumerate(raw_cycle)
    )
    if (
        len(cycle) < 3
        or len(cycle) % 2 == 0
        or len(set(cycle)) != len(cycle)
        or any(vertex >= order for vertex in cycle)
        or cycle[0] != min(cycle)
        or cycle > (cycle[0], *reversed(cycle[1:]))
    ):
        return False
    adjacency = set(edges)
    return all(
        tuple(sorted((cycle[index], cycle[(index + 1) % len(cycle)])))
        in adjacency
        for index in range(len(cycle))
    )


def _verify_canonicalization(
    value: Any,
    *,
    order: int,
    edges: tuple[tuple[int, int], ...],
    graph_digest: str,
) -> bool:
    certificate = _exact_object(
        value, CANONICALIZATION_FIELDS, label="GraphCanonicalizationCertificate"
    )
    _schema(certificate["schema_version"], label="canonicalization certificate")
    if certificate["algorithm"] != CANONICALIZATION_ALGORITHM:
        return False
    if (
        _canonical_digest(certificate["source_payload_digest"], label="source digest")
        != graph_digest
        or _canonical_digest(
            certificate["canonical_payload_digest"], label="canonical digest"
        )
        != graph_digest
    ):
        return False
    raw_mapping = certificate["old_to_new"]
    if type(raw_mapping) is not list:
        raise ModelError("old_to_new must be an array")
    mapping = tuple(
        _integer(image, minimum=0, label=f"mapping image {index}")
        for index, image in enumerate(raw_mapping)
    )
    if mapping != tuple(range(order)):
        return False
    claimed_bits = certificate["canonical_bits"]
    if (
        type(claimed_bits) is not str
        or len(claimed_bits) != len(_slots(order))
        or set(claimed_bits) - {"0", "1"}
    ):
        return False
    best = min((_bits(order, edges, candidate), candidate) for candidate in permutations(range(order)))
    return best == (claimed_bits, mapping)


def _parse_mask_pairs(value: Any) -> tuple[tuple[int, int], ...]:
    if type(value) is not list:
        raise ModelError("counterexample_masks must be an array")
    masks: list[tuple[int, int]] = []
    for index, raw_pair in enumerate(value):
        if type(raw_pair) is not list or len(raw_pair) != 2:
            raise ModelError(f"counterexample mask {index} is malformed")
        masks.append(
            (
                _integer(raw_pair[0], minimum=0, label="counterexample order"),
                _integer(raw_pair[1], minimum=0, label="counterexample mask"),
            )
        )
    if tuple(masks) != tuple(sorted(set(masks))):
        raise ModelError("counterexample masks must be sorted and unique")
    return tuple(masks)


def _verify_minimality(
    value: Any,
    *,
    order: int,
    edges: tuple[tuple[int, int], ...],
    graph_digest: str,
) -> bool:
    certificate = _exact_object(
        value, MINIMALITY_FIELDS, label="VertexMinimalityCertificate"
    )
    _schema(certificate["schema_version"], label="minimality certificate")
    if (
        _canonical_digest(
            certificate["counterexample_graph_payload_digest"],
            label="minimality graph digest",
        )
        != graph_digest
        or certificate["predicate"] != MINIMALITY_PREDICATE
        or certificate["measure"] != MINIMALITY_MEASURE
        or certificate["encoding"] != MINIMALITY_ENCODING
    ):
        return False
    raw_ranges = certificate["ranges"]
    if type(raw_ranges) is not list or len(raw_ranges) != order:
        return False
    ranges: list[tuple[int, int, int]] = []
    for expected_order, raw_range in enumerate(raw_ranges):
        selected = _exact_object(raw_range, RANGE_FIELDS, label="MaskRange")
        declared_order = _integer(
            selected["vertex_count"], minimum=0, label="range vertex_count"
        )
        start = _integer(selected["start_mask"], minimum=0, label="range start")
        stop = _integer(selected["stop_mask"], minimum=1, label="range stop")
        if (
            declared_order != expected_order
            or start != 0
            or stop != 1 << len(_slots(expected_order))
        ):
            return False
        ranges.append((declared_order, start, stop))
    checked_count = _integer(
        certificate["checked_count"], minimum=1, label="checked_count"
    )
    declared_masks = _parse_mask_pairs(certificate["counterexample_masks"])
    observed: list[tuple[int, int]] = []
    checked = 0
    for smaller_order, start, stop in ranges:
        for mask in range(start, stop):
            checked += 1
            smaller_edges = _graph_from_mask(smaller_order, mask)
            if _triangle_free(smaller_order, smaller_edges) and not _bipartite(
                smaller_order, smaller_edges
            ):
                observed.append((smaller_order, mask))
    return (
        _triangle_free(order, edges)
        and not _bipartite(order, edges)
        and checked == checked_count
        and tuple(observed) == declared_masks
        and not observed
    )


def is_counterexample(candidate: object) -> bool:
    """Parse and recompute the complete composite C5 evidence."""

    try:
        composite = _exact_object(candidate, COMPOSITE_FIELDS, label="C5Counterexample")
        _schema(composite["schema_version"], label="C5Counterexample")
        order, edges, graph_digest = _parse_graph(composite["graph"])
        return (
            order == 5
            and _triangle_free(order, edges)
            and not _bipartite(order, edges)
            and _verify_odd_cycle(
                composite["odd_cycle_witness"],
                order=order,
                edges=edges,
                graph_digest=graph_digest,
            )
            and _verify_canonicalization(
                composite["canonicalization_certificate"],
                order=order,
                edges=edges,
                graph_digest=graph_digest,
            )
            and _verify_minimality(
                composite["vertex_minimality_certificate"],
                order=order,
                edges=edges,
                graph_digest=graph_digest,
            )
        )
    except (KeyError, ModelError, TypeError, ValueError):
        return False


def _baseline_candidate() -> dict[str, Any]:
    graph_digest = (
        "sha256:103817bf0e9a6e06d30a6adfc4d87cf95462d065bcf0f28a87e49d23fa62364c"
    )
    return {
        "canonicalization_certificate": {
            "algorithm": CANONICALIZATION_ALGORITHM,
            "canonical_bits": "0011101100",
            "canonical_payload_digest": graph_digest,
            "old_to_new": [0, 1, 2, 3, 4],
            "schema_version": SCHEMA_VERSION,
            "source_payload_digest": graph_digest,
        },
        "graph": {
            "edges": [[0, 3], [0, 4], [1, 2], [1, 4], [2, 3]],
            "schema_version": SCHEMA_VERSION,
            "vertex_count": 5,
        },
        "odd_cycle_witness": {
            "cycle_vertices": [0, 3, 2, 1, 4],
            "graph_payload_digest": graph_digest,
            "schema_version": SCHEMA_VERSION,
        },
        "schema_version": SCHEMA_VERSION,
        "vertex_minimality_certificate": {
            "checked_count": 76,
            "counterexample_graph_payload_digest": graph_digest,
            "counterexample_masks": [],
            "encoding": MINIMALITY_ENCODING,
            "measure": MINIMALITY_MEASURE,
            "predicate": MINIMALITY_PREDICATE,
            "ranges": [
                {"start_mask": 0, "stop_mask": 1, "vertex_count": 0},
                {"start_mask": 0, "stop_mask": 1, "vertex_count": 1},
                {"start_mask": 0, "stop_mask": 2, "vertex_count": 2},
                {"start_mask": 0, "stop_mask": 8, "vertex_count": 3},
                {"start_mask": 0, "stop_mask": 64, "vertex_count": 4},
            ],
            "schema_version": SCHEMA_VERSION,
        },
    }


def target_holds() -> bool:
    """The universal target is false because the checked C5 refutes it."""

    return not is_counterexample(_baseline_candidate())


def _mutated_candidate(mutation: str) -> dict[str, Any]:
    value = deepcopy(_baseline_candidate())
    if mutation == "none":
        return value
    if mutation == "graph":
        value["graph"]["edges"] = [[0, 1], [0, 3], [1, 2], [2, 3]]
    elif mutation == "odd_cycle_witness":
        value["odd_cycle_witness"]["graph_payload_digest"] = _digest(b"wrong graph")
    elif mutation == "canonicalization_certificate":
        value["canonicalization_certificate"]["canonical_bits"] = "1010101010"
    elif mutation == "vertex_minimality_certificate":
        value["vertex_minimality_certificate"]["checked_count"] = 75
    else:
        raise ModelError(f"unsupported sanity mutation {mutation!r}")
    return value


def _evaluate_sanity_case(scenario: str) -> tuple[bool, str]:
    if scenario == "c4_semantics":
        order = 4
        edges = ((0, 1), (0, 3), (1, 2), (2, 3))
        triangle_free = _triangle_free(order, edges)
        bipartite = _bipartite(order, edges)
        return (
            triangle_free and not bipartite,
            f"C4 triangle_free={str(triangle_free).lower()} "
            f"bipartite={str(bipartite).lower()}",
        )
    if scenario == "k3_semantics":
        order = 3
        edges = ((0, 1), (0, 2), (1, 2))
        triangle_free = _triangle_free(order, edges)
        bipartite = _bipartite(order, edges)
        return (
            triangle_free and not bipartite,
            f"K3 triangle_free={str(triangle_free).lower()} "
            f"bipartite={str(bipartite).lower()}",
        )
    observed = is_counterexample(_mutated_candidate(scenario))
    return observed, (
        "complete composite C5 evidence accepted"
        if observed
        else f"composite C5 evidence rejected after {scenario} scenario"
    )


def run_sanity(path: Path) -> int:
    try:
        payload = path.read_bytes()
        suite = _strict_object(payload, label="C5SanitySuite")
        _exact_object(suite, SANITY_FIELDS, label="C5SanitySuite")
        _schema(suite["schema_version"], label="C5SanitySuite")
        identifiers: set[str] = set()
        results: list[dict[str, object]] = []
        for polarity, expected in (("positive", True), ("negative", False)):
            raw_cases = suite[polarity]
            if type(raw_cases) is not list or not raw_cases:
                raise ModelError(f"C5SanitySuite.{polarity} must be nonempty")
            for index, raw_case in enumerate(raw_cases):
                case = _exact_object(
                    raw_case, CASE_FIELDS, label=f"C5SanitySuite.{polarity}[{index}]"
                )
                identifier = case["id"]
                mutation = case["mutation"]
                if (
                    type(identifier) is not str
                    or not identifier
                    or identifier in identifiers
                ):
                    raise ModelError("sanity case IDs must be nonempty and unique")
                identifiers.add(identifier)
                if type(mutation) is not str or mutation not in MUTATIONS:
                    raise ModelError("sanity case mutation is unsupported")
                observed, reason = _evaluate_sanity_case(mutation)
                results.append(
                    {
                        "expected": expected,
                        "id": identifier,
                        "mutation": mutation,
                        "observed": observed,
                        "passed": observed is expected,
                        "polarity": polarity,
                        "reason": reason,
                    }
                )
        report = {
            "all_passed": all(item["passed"] for item in results),
            "cases": results,
            "exact_negation": MINIMALITY_PREDICATE,
            "schema_version": SCHEMA_VERSION,
            "suite_digest": _digest(payload),
        }
    except (OSError, UnicodeError, ModelError, KeyError, TypeError, ValueError):
        sys.stderr.buffer.write(
            _canonical({"error": "invalid_sanity_suite", "schema_version": 1})
            + b"\n"
        )
        return 2
    sys.stdout.buffer.write(_canonical(report) + b"\n")
    return 0 if report["all_passed"] else 1


def main(arguments: list[str]) -> int:
    if not arguments:
        return 0 if target_holds() else 1
    if len(arguments) == 2 and arguments[0] == "--sanity":
        return run_sanity(Path(arguments[1]))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
