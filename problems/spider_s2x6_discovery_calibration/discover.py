#!/usr/bin/env python3
"""Standalone deterministic producer for the exact S(2^6) calibration.

The source intentionally contains no graceful-labeling witness.  It receives
only the exact canonical instance, a node budget, and an output name.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
from typing import Any


EXPECTED_INSTANCE = {
    "arm_lengths": [2, 2, 2, 2, 2, 2],
    "schema_version": 1,
    "vertex_encoding": "hub-zero-arms-contiguous-outward-v1",
}
EXPECTED_INSTANCE_DIGEST = (
    "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
)
EXPECTED_GRAPH_DIGEST = (
    "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
)
MAX_NODE_LIMIT = 1_000_000


class DiscoveryFailure(ValueError):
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
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def strict_instance(text: str) -> dict[str, Any]:
    if type(text) is not str or len(text.encode("utf-8")) > 4096:
        raise DiscoveryFailure("instance JSON exceeds its byte cap")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise DiscoveryFailure("instance repeats a key")
            result[key] = value
        return result

    try:
        value = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                DiscoveryFailure(f"non-finite constant {token}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise DiscoveryFailure("instance is not strict JSON") from exc
    if type(value) is not dict or canonical(value).decode("utf-8") != text:
        raise DiscoveryFailure("instance is not exact canonical JSON")
    if value != EXPECTED_INSTANCE or digest(canonical(value)) != EXPECTED_INSTANCE_DIGEST:
        raise DiscoveryFailure("instance is not the exact S(2^6) singleton")
    return value


def search(node_limit: int) -> tuple[tuple[int, ...] | None, int, str]:
    if type(node_limit) is not int or not 0 <= node_limit <= MAX_NODE_LIMIT:
        raise DiscoveryFailure("node limit is outside its exact bound")
    arm_lengths = tuple(EXPECTED_INSTANCE["arm_lengths"])
    edge_count = sum(arm_lengths)
    vertex_count = edge_count + 1
    arms = tuple(
        tuple(range(1 + sum(arm_lengths[:index]), 1 + sum(arm_lengths[: index + 1])))
        for index in range(6)
    )
    parents = [-1] * vertex_count
    for vertices in arms:
        previous = 0
        for vertex in vertices:
            parents[vertex] = previous
            previous = vertex
    order = tuple(
        arms[arm][depth]
        for depth in range(max(arm_lengths))
        for arm in range(6)
        if depth < len(arms[arm])
    )
    labels = [-1] * vertex_count
    used_labels = [False] * (edge_count + 1)
    used_differences = [False] * (edge_count + 1)
    nodes = 0
    hit_limit = False
    answer: tuple[int, ...] | None = None

    def visit(position: int) -> bool:
        nonlocal answer, hit_limit, nodes
        if nodes >= node_limit:
            hit_limit = True
            return False
        nodes += 1
        if position == len(order):
            answer = tuple(labels)
            return True
        vertex = order[position]
        parent_label = labels[parents[vertex]]
        candidates = [
            candidate
            for candidate in range(edge_count + 1)
            if not used_labels[candidate]
            and not used_differences[abs(parent_label - candidate)]
        ]
        candidates.sort(key=lambda candidate: (-abs(parent_label - candidate), candidate))
        for candidate in candidates:
            difference = abs(parent_label - candidate)
            labels[vertex] = candidate
            used_labels[candidate] = True
            used_differences[difference] = True
            if visit(position + 1):
                return True
            labels[vertex] = -1
            used_labels[candidate] = False
            used_differences[difference] = False
            if hit_limit:
                return False
        return False

    for hub in range(edge_count // 2 + 1):
        labels[0] = hub
        used_labels[hub] = True
        if visit(0):
            break
        labels[0] = -1
        used_labels[hub] = False
        if hit_limit:
            break
    return answer, nodes, "node_limit" if answer is None and hit_limit else (
        "exhausted" if answer is None else "found"
    )


def output_path(relative: str) -> Path:
    candidate = PurePosixPath(relative)
    if (
        type(relative) is not str
        or not relative
        or candidate.is_absolute()
        or candidate.as_posix() != relative
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise DiscoveryFailure("output must be one safe relative POSIX path")
    root_text = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
    if not root_text:
        raise DiscoveryFailure("PROOFGRAPH_OUTPUT_DIR is required")
    root = Path(root_text).resolve(strict=True)
    target = root.joinpath(*candidate.parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_symlink():
        raise DiscoveryFailure("refusing to replace an output")
    return target


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--instance-json", required=True)
    parser.add_argument("--node-limit", required=True, type=int)
    parser.add_argument("--output", required=True)
    try:
        args = parser.parse_args(arguments)
        strict_instance(args.instance_json)
        labels, nodes, status = search(args.node_limit)
        if labels is None:
            sys.stderr.buffer.write(
                canonical({"nodes_visited": nodes, "schema_version": 1, "status": status})
                + b"\n"
            )
            return 2
        payload = canonical(
            {
                "graph_payload_digest": EXPECTED_GRAPH_DIGEST,
                "instance_payload_digest": EXPECTED_INSTANCE_DIGEST,
                "schema_version": 1,
                "vertex_labels": list(labels),
            }
        )
        target = output_path(args.output)
        with target.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        sys.stdout.buffer.write(
            canonical(
                {
                    "nodes_visited": nodes,
                    "output_payload_digest": digest(payload),
                    "schema_version": 1,
                    "status": status,
                }
            )
            + b"\n"
        )
        return 0
    except (DiscoveryFailure, OSError, TypeError, ValueError) as exc:
        sys.stderr.buffer.write(canonical({"error": str(exc), "schema_version": 1}) + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
