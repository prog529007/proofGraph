"""Primary stdlib-only checker for exact-instance graceful certificates."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any


FIELDS = {
    "graph_payload_digest",
    "instance_payload_digest",
    "schema_version",
    "vertex_labels",
}
INSTANCE_DIGEST = (
    "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
)
GRAPH_DIGEST = (
    "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
)
MAX_PAYLOAD_BYTES = 4096
SHA256 = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


class CheckError(ValueError):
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


def decode(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > MAX_PAYLOAD_BYTES:
        raise CheckError("certificate exceeds its exact byte boundary")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CheckError("certificate repeats a key")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                CheckError(f"certificate contains {token}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CheckError("certificate is not strict JSON") from exc
    if type(value) is not dict or canonical(value) != payload:
        raise CheckError("certificate is not one canonical JSON object")
    if set(value) != FIELDS:
        raise CheckError("certificate has an inexact schema")
    return value


def check(payload: bytes) -> tuple[bool, str]:
    value = decode(payload)
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        return False, "unsupported certificate version"
    for field in ("instance_payload_digest", "graph_payload_digest"):
        if type(value[field]) is not str or SHA256.fullmatch(value[field]) is None:
            return False, f"{field} is not a canonical digest"
    if value["instance_payload_digest"] != INSTANCE_DIGEST:
        return False, "certificate is bound to another instance"
    if value["graph_payload_digest"] != GRAPH_DIGEST:
        return False, "certificate is bound to another graph"
    raw_labels = value["vertex_labels"]
    if (
        type(raw_labels) is not list
        or len(raw_labels) != 13
        or any(type(label) is not int for label in raw_labels)
    ):
        return False, "certificate does not contain thirteen exact integers"
    labels = tuple(raw_labels)
    if tuple(sorted(labels)) != tuple(range(13)):
        return False, "vertex labels are not exactly 0..12"
    edges = tuple(
        sorted(
            (left, right)
            for start in (1, 3, 5, 7, 9, 11)
            for left, right in ((0, start), (start, start + 1))
        )
    )
    differences = tuple(abs(labels[left] - labels[right]) for left, right in edges)
    if tuple(sorted(differences)) != tuple(range(1, 13)):
        return False, "edge differences are not exactly 1..12"
    return True, "exact S(2^6) graceful-labeling semantics replayed"


__all__ = ["CheckError", "check", "decode", "digest"]
