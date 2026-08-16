"""Standalone semantics for the exact existential ``S(2^6)`` calibration."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any


SCHEMA_VERSION = 1
ARM_LENGTHS = (2, 2, 2, 2, 2, 2)
VERTEX_ENCODING = "hub-zero-arms-contiguous-outward-v1"
INSTANCE_DIGEST = (
    "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
)
GRAPH_DIGEST = (
    "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
)
# This semantic witness is not staged into the discovery sandbox.  The
# discovery program independently computes the same deterministic first DFS
# solution from the instance and node budget.
KNOWN_WITNESS = (0, 12, 5, 11, 6, 10, 7, 9, 3, 8, 4, 2, 1)
MAX_SANITY_BYTES = 64 * 1024


class ModelFailure(ValueError):
    pass


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8", errors="strict")


def digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise ModelFailure("digest input must be exactly bytes")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def instance_payload() -> bytes:
    payload = canonical(
        {
            "arm_lengths": list(ARM_LENGTHS),
            "schema_version": SCHEMA_VERSION,
            "vertex_encoding": VERTEX_ENCODING,
        }
    )
    if digest(payload) != INSTANCE_DIGEST:
        raise ModelFailure("exact instance renderer drifted")
    return payload


def graph_edges(arm_lengths: tuple[int, ...]) -> tuple[tuple[int, int], ...]:
    if (
        type(arm_lengths) is not tuple
        or len(arm_lengths) != 6
        or any(type(length) is not int or length < 2 for length in arm_lengths)
        or sum(arm_lengths) > 65_536
    ):
        raise ModelFailure("arm lengths are outside the bounded six-arm model")
    edges: list[tuple[int, int]] = []
    next_vertex = 1
    for length in arm_lengths:
        previous = 0
        for vertex in range(next_vertex, next_vertex + length):
            edges.append((min(previous, vertex), max(previous, vertex)))
            previous = vertex
        next_vertex += length
    return tuple(sorted(edges))


def graph_payload() -> bytes:
    payload = canonical(
        {
            "edges": [list(edge) for edge in graph_edges(ARM_LENGTHS)],
            "schema_version": SCHEMA_VERSION,
            "vertex_count": sum(ARM_LENGTHS) + 1,
        }
    )
    if digest(payload) != GRAPH_DIGEST:
        raise ModelFailure("exact graph renderer drifted")
    return payload


def is_graceful(
    arm_lengths: tuple[int, ...], vertex_labels: tuple[int, ...]
) -> bool:
    try:
        edge_count = sum(arm_lengths)
        if (
            type(vertex_labels) is not tuple
            or len(vertex_labels) != edge_count + 1
            or any(type(label) is not int for label in vertex_labels)
            or tuple(sorted(vertex_labels)) != tuple(range(edge_count + 1))
        ):
            return False
        differences = tuple(
            abs(vertex_labels[left] - vertex_labels[right])
            for left, right in graph_edges(arm_lengths)
        )
        return tuple(sorted(differences)) == tuple(range(1, edge_count + 1))
    except (ModelFailure, TypeError, ValueError):
        return False


def claim_holds(
    arm_lengths: tuple[int, ...], vertex_labels: tuple[int, ...]
) -> bool:
    """A valid witness establishes existence for exactly the singleton graph."""

    return (
        type(arm_lengths) is tuple
        and arm_lengths == ARM_LENGTHS
        and type(vertex_labels) is tuple
        and is_graceful(arm_lengths, vertex_labels)
    )


def target_holds() -> bool:
    instance_payload()
    graph_payload()
    return claim_holds(ARM_LENGTHS, KNOWN_WITNESS)


def _strict_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > MAX_SANITY_BYTES:
        raise ModelFailure(f"{label} exceeds its exact byte boundary")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        answer: dict[str, Any] = {}
        for key, value in items:
            if key in answer:
                raise ModelFailure(f"{label} repeats a key")
            answer[key] = value
        return answer

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ModelFailure(f"{label} contains {token}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ModelFailure(f"{label} is not strict JSON") from exc
    if type(value) is not dict or canonical(value) + b"\n" != payload:
        raise ModelFailure(f"{label} is not one canonical JSON line")
    return value


def run_sanity(path: Path) -> dict[str, Any]:
    try:
        if path.is_symlink() or not path.is_file():
            raise ModelFailure("sanity suite must be a regular non-symlink file")
        payload = path.read_bytes()
    except OSError as exc:
        raise ModelFailure("sanity suite could not be read") from exc
    suite = _strict_object(payload, label="sanity suite")
    if set(suite) != {"negative", "positive", "schema_version"}:
        raise ModelFailure("sanity suite has an inexact schema")
    if type(suite["schema_version"]) is not int or suite["schema_version"] != 1:
        raise ModelFailure("sanity suite version is unsupported")
    results: list[dict[str, Any]] = []
    for polarity, expected in (("negative", False), ("positive", True)):
        cases = suite[polarity]
        if type(cases) is not list or not cases:
            raise ModelFailure("both sanity polarities must be nonempty arrays")
        for case in cases:
            if type(case) is not dict or set(case) != {
                "arm_lengths",
                "expected_claim_holds",
                "id",
                "schema_version",
                "vertex_labels",
            }:
                raise ModelFailure("sanity case has an inexact schema")
            if case["expected_claim_holds"] is not expected:
                raise ModelFailure("sanity case has the wrong polarity")
            arms = tuple(case["arm_lengths"])
            labels = tuple(case["vertex_labels"])
            observed = claim_holds(arms, labels)
            results.append(
                {
                    "expected": expected,
                    "id": case["id"],
                    "observed": observed,
                    "passed": observed is expected,
                }
            )
    return {
        "all_passed": all(item["passed"] for item in results),
        "cases": results,
        "graph_payload_digest": digest(graph_payload()),
        "instance_payload_digest": digest(instance_payload()),
        "schema_version": 1,
        "target_holds": target_holds(),
    }


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sanity", type=Path, required=True)
    try:
        report = run_sanity(parser.parse_args(arguments).sanity)
    except (ModelFailure, TypeError, ValueError) as exc:
        sys.stderr.buffer.write(canonical({"error": str(exc), "schema_version": 1}) + b"\n")
        return 2
    sys.stdout.buffer.write(canonical(report) + b"\n")
    return 0 if report["all_passed"] and report["target_holds"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
