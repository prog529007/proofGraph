"""Standalone semantics for the exact solver-derived ``S(2^6)`` witness."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any


SCHEMA_VERSION = 1
ARM_LENGTHS = (2, 2, 2, 2, 2, 2)
VERTEX_LABELS = (0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)
UNIFORM_TWO_LABELS = (0, 12, 1, 10, 2, 9, 7, 4, 11, 6, 5, 3, 8)
INSTANCE_DIGEST = (
    "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
)
GRAPH_DIGEST = (
    "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
)
LABELING_DIGEST = (
    "sha256:16f0525e582c273c7c05813b0e5db1eef6a26e2eb856f696b105dde874f99df2"
)
MAX_SANITY_BYTES = 64 * 1024
MAX_SANITY_JSON_DEPTH = 6
MAX_SANITY_INTEGER_DIGITS = 20
_CONCRETE_PATH_TYPE = type(Path("."))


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
            "vertex_encoding": "hub-zero-arms-contiguous-outward-v1",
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
    edges = graph_edges(ARM_LENGTHS)
    payload = canonical(
        {
            "edges": [list(edge) for edge in edges],
            "schema_version": SCHEMA_VERSION,
            "vertex_count": sum(ARM_LENGTHS) + 1,
        }
    )
    if digest(payload) != GRAPH_DIGEST:
        raise ModelFailure("exact graph renderer drifted")
    return payload


def labeling_payload() -> bytes:
    payload = canonical(
        {
            "graph_payload_digest": digest(graph_payload()),
            "instance_payload_digest": digest(instance_payload()),
            "schema_version": SCHEMA_VERSION,
            "vertex_labels": list(VERTEX_LABELS),
        }
    )
    if digest(payload) != LABELING_DIGEST:
        raise ModelFailure("exact labeling renderer drifted")
    return payload


def graceful_differences(
    arm_lengths: tuple[int, ...], vertex_labels: tuple[int, ...]
) -> tuple[int, ...]:
    edges = graph_edges(arm_lengths)
    if (
        type(vertex_labels) is not tuple
        or len(vertex_labels) != sum(arm_lengths) + 1
        or any(type(label) is not int for label in vertex_labels)
    ):
        raise ModelFailure("labels must contain one exact integer per vertex")
    return tuple(
        abs(vertex_labels[left] - vertex_labels[right])
        for left, right in edges
    )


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
        differences = graceful_differences(arm_lengths, vertex_labels)
        return tuple(sorted(differences)) == tuple(range(1, edge_count + 1))
    except (ModelFailure, TypeError, ValueError):
        return False


def claim_holds(
    arm_lengths: tuple[int, ...], vertex_labels: tuple[int, ...]
) -> bool:
    """Decide the exact ground proposition, rejecting nearby graceful facts."""

    return (
        type(arm_lengths) is tuple
        and arm_lengths == ARM_LENGTHS
        and type(vertex_labels) is tuple
        and vertex_labels == VERTEX_LABELS
        and is_graceful(arm_lengths, vertex_labels)
    )


def target_holds() -> bool:
    instance_payload()
    graph_payload()
    labeling_payload()
    return claim_holds(ARM_LENGTHS, VERTEX_LABELS)


def _read_bounded_regular(path: Path) -> bytes:
    """Read one descriptor-pinned regular file without crossing the byte cap."""

    if type(path) is not _CONCRETE_PATH_TYPE:
        raise ModelFailure("sanity path must have the exact local concrete Path type")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ModelFailure("sanity suite could not be safely opened") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ModelFailure("sanity suite must be a regular file")
        if before.st_size <= 0 or before.st_size > MAX_SANITY_BYTES:
            raise ModelFailure("sanity suite exceeds its exact byte boundary")
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(
                    descriptor,
                    min(4096, MAX_SANITY_BYTES + 1 - total),
                )
            except OSError as exc:
                raise ModelFailure("sanity suite read failed") from exc
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SANITY_BYTES:
                raise ModelFailure("sanity suite exceeds its exact byte boundary")
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or total != before.st_size
        ):
            raise ModelFailure("sanity suite changed during its bounded read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _check_json_depth(text: str, *, label: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_SANITY_JSON_DEPTH:
                raise ModelFailure(f"{label} exceeds its JSON depth boundary")
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise ModelFailure(f"{label} has unbalanced JSON containers")
    if in_string or depth != 0:
        raise ModelFailure(f"{label} has unterminated JSON structure")


def _strict_object(payload: bytes, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > MAX_SANITY_BYTES:
        raise ModelFailure(f"{label} exceeds the exact byte boundary")

    def object_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ModelFailure(f"{label} repeats a key")
            result[key] = value
        return result

    try:
        text = payload.decode("utf-8", errors="strict")
        _check_json_depth(text, label=label)

        def parse_integer(token: str) -> int:
            digits = token[1:] if token.startswith("-") else token
            if len(digits) > MAX_SANITY_INTEGER_DIGITS:
                raise ModelFailure(f"{label} contains an oversized integer")
            return int(token)

        value = json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ModelFailure(f"{label} contains {token}")
            ),
            parse_float=lambda _token: (_ for _ in ()).throw(
                ModelFailure(f"{label} contains a float")
            ),
            parse_int=parse_integer,
        )
    except ModelFailure:
        raise
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise ModelFailure(f"{label} is not strict JSON") from exc
    if type(value) is not dict or canonical(value) + b"\n" != payload:
        raise ModelFailure(f"{label} is not one canonical JSON line")
    return value


def _case_result(case: object, expected_polarity: bool) -> dict[str, Any]:
    required = {
        "arm_lengths",
        "expected_claim_holds",
        "id",
        "schema_version",
        "vertex_labels",
    }
    if type(case) is not dict or set(case) != required:
        raise ModelFailure("sanity case has an inexact schema")
    if type(case["id"]) is not str or not case["id"]:
        raise ModelFailure("sanity case id must be a nonempty exact string")
    if type(case["schema_version"]) is not int or case["schema_version"] != 1:
        raise ModelFailure("sanity case version is unsupported")
    if (
        type(case["expected_claim_holds"]) is not bool
        or case["expected_claim_holds"] is not expected_polarity
    ):
        raise ModelFailure("sanity case expectation has the wrong polarity")
    raw_arms = case["arm_lengths"]
    raw_labels = case["vertex_labels"]
    if type(raw_arms) is not list or type(raw_labels) is not list:
        raise ModelFailure("sanity arms and labels must be exact arrays")
    arms = tuple(raw_arms)
    labels = tuple(raw_labels)
    observed = claim_holds(arms, labels)
    return {
        "expected": expected_polarity,
        "id": case["id"],
        "observed": observed,
        "passed": observed is expected_polarity,
    }


def run_sanity(path: Path) -> int:
    try:
        suite = _strict_object(_read_bounded_regular(path), "sanity suite")
        if set(suite) != {"negative", "positive", "schema_version"}:
            raise ModelFailure("sanity suite has an inexact schema")
        if type(suite["schema_version"]) is not int or suite["schema_version"] != 1:
            raise ModelFailure("sanity suite version is unsupported")
        if (
            type(suite["positive"]) is not list
            or not suite["positive"]
            or type(suite["negative"]) is not list
            or not suite["negative"]
        ):
            raise ModelFailure("both sanity polarities must be nonempty arrays")
        results = [
            *(_case_result(case, False) for case in suite["negative"]),
            *(_case_result(case, True) for case in suite["positive"]),
        ]
        report = {
            "all_passed": all(item["passed"] for item in results),
            "cases": results,
            "edge_differences": list(
                graceful_differences(ARM_LENGTHS, VERTEX_LABELS)
            ),
            "graph_payload_digest": digest(graph_payload()),
            "instance_payload_digest": digest(instance_payload()),
            "labeling_payload_digest": digest(labeling_payload()),
            "schema_version": SCHEMA_VERSION,
            "suite_payload_digest": digest(canonical(suite)),
            "target_holds": target_holds(),
            "vertex_labels": list(VERTEX_LABELS),
        }
    except (OSError, ModelFailure, RecursionError, TypeError, ValueError) as exc:
        sys.stderr.buffer.write(
            canonical({"accepted": False, "error": str(exc), "schema_version": 1})
            + b"\n"
        )
        return 2
    sys.stdout.buffer.write(canonical(report) + b"\n")
    return 0 if report["all_passed"] and report["target_holds"] else 1


def main(arguments: list[str]) -> int:
    if not arguments:
        return 0 if target_holds() else 1
    if len(arguments) == 2 and arguments[0] == "--sanity":
        return run_sanity(Path(arguments[1]))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
