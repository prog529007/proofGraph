"""Independent stdlib-only checker for the singleton discovery candidate.

This implementation deliberately shares no code with the primary checker.  It
uses bit masks for the label/difference bijections and independently renders
the exact instance and graph identities.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


MAX_PAYLOAD_BYTES = 4096
EXPECTED_FIELDS = frozenset(
    {
        "graph_payload_digest",
        "instance_payload_digest",
        "schema_version",
        "vertex_labels",
    }
)


class IndependentCheckError(ValueError):
    pass


def _wire(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _hash(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _decode(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_PAYLOAD_BYTES:
        raise IndependentCheckError("candidate byte count is outside the closed bound")

    def unique(rows: list[tuple[str, Any]]) -> dict[str, Any]:
        answer: dict[str, Any] = {}
        for name, item in rows:
            if type(name) is not str or name in answer:
                raise IndependentCheckError("candidate object keys are not unique strings")
            answer[name] = item
        return answer

    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=unique,
            parse_constant=lambda value: (_ for _ in ()).throw(
                IndependentCheckError(f"unsupported number {value}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise IndependentCheckError("candidate cannot be decoded strictly") from exc
    if type(decoded) is not dict or frozenset(decoded) != EXPECTED_FIELDS:
        raise IndependentCheckError("candidate fields differ from the closed schema")
    if _wire(decoded) != payload:
        raise IndependentCheckError("candidate transport is not canonical")
    return decoded


def check(payload: bytes) -> tuple[bool, str]:
    item = _decode(payload)
    arms = [2, 2, 2, 2, 2, 2]
    instance_bytes = _wire(
        {
            "arm_lengths": arms,
            "schema_version": 1,
            "vertex_encoding": "hub-zero-arms-contiguous-outward-v1",
        }
    )
    edge_rows: list[list[int]] = []
    next_vertex = 1
    for arm_size in arms:
        previous = 0
        for _position in range(arm_size):
            edge_rows.append([previous, next_vertex])
            previous = next_vertex
            next_vertex += 1
    edge_rows.sort()
    graph_bytes = _wire(
        {"edges": edge_rows, "schema_version": 1, "vertex_count": next_vertex}
    )
    if (
        type(item["schema_version"]) is not int
        or item["schema_version"] != 1
        or type(item["instance_payload_digest"]) is not str
        or item["instance_payload_digest"] != _hash(instance_bytes)
        or type(item["graph_payload_digest"]) is not str
        or item["graph_payload_digest"] != _hash(graph_bytes)
    ):
        return False, "independent singleton identity replay failed"
    values = item["vertex_labels"]
    if type(values) is not list or len(values) != 13:
        return False, "independent label cardinality failed"
    label_bits = 0
    for value in values:
        if type(value) is not int or not 0 <= value <= 12:
            return False, "independent label range failed"
        bit = 1 << value
        if label_bits & bit:
            return False, "independent label uniqueness failed"
        label_bits |= bit
    if label_bits != (1 << 13) - 1:
        return False, "independent label coverage failed"
    difference_bits = 0
    for left, right in edge_rows:
        difference = values[left] - values[right]
        if difference < 0:
            difference = -difference
        if not 1 <= difference <= 12 or difference_bits & (1 << difference):
            return False, "independent edge-difference uniqueness failed"
        difference_bits |= 1 << difference
    if difference_bits != ((1 << 13) - 1) ^ 1:
        return False, "independent edge-difference coverage failed"
    return True, "independent exact S(2^6) graceful semantics replayed"


__all__ = ["IndependentCheckError", "check"]
