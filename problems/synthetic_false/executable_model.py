"""Executable semantics for the known-false synthetic target."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys


def hypothesis(value: int) -> bool:
    return type(value) is int and value >= 0 and value <= 8


def conclusion(value: int) -> bool:
    return value * value < 64


def is_counterexample(value: int) -> bool:
    return hypothesis(value) and not conclusion(value)


def target_holds() -> bool:
    return all(conclusion(value) for value in range(9))


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _sanity_suite(path: Path) -> tuple[bytes, dict[str, object]]:
    payload = path.read_bytes()

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    decoded = json.loads(
        payload.decode("utf-8", errors="strict"),
        object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(
            ValueError(f"non-finite constant {value}")
        ),
    )
    if type(decoded) is not dict or set(decoded) != {
        "negative",
        "positive",
        "schema_version",
    }:
        raise ValueError("inexact sanity suite schema")
    if decoded["schema_version"] != 1 or type(decoded["schema_version"]) is not int:
        raise ValueError("unsupported sanity suite version")
    for polarity in ("positive", "negative"):
        cases = decoded[polarity]
        if type(cases) is not list or not cases:
            raise ValueError("sanity polarity must be a nonempty array")
        for case in cases:
            if type(case) is not dict or set(case) != {"schema_version", "value"}:
                raise ValueError("inexact sanity case schema")
            if case["schema_version"] != 1 or type(case["schema_version"]) is not int:
                raise ValueError("unsupported sanity case version")
            if type(case["value"]) is not int:
                raise ValueError("sanity value must be an integer")
    return payload, decoded


def run_sanity(path: Path) -> int:
    try:
        payload, suite = _sanity_suite(path)
        results = []
        for polarity, expected in (("positive", True), ("negative", False)):
            for index, case in enumerate(suite[polarity]):
                value = case["value"]
                observed = is_counterexample(value)
                results.append(
                    {
                        "expected": expected,
                        "index": index,
                        "observed": observed,
                        "passed": observed is expected,
                        "polarity": polarity,
                        "value": value,
                    }
                )
        report = {
            "all_passed": all(result["passed"] for result in results),
            "cases": results,
            "predicate": "is_counterexample",
            "schema_version": 1,
            "suite_digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
        }
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError, TypeError):
        sys.stderr.buffer.write(
            _canonical_json({"error": "invalid_sanity_suite", "schema_version": 1})
            + b"\n"
        )
        return 2
    sys.stdout.buffer.write(_canonical_json(report) + b"\n")
    return 0 if report["all_passed"] else 1


def main(arguments: list[str]) -> int:
    if not arguments:
        return 0 if target_holds() else 1
    if len(arguments) == 2 and arguments[0] == "--sanity":
        return run_sanity(Path(arguments[1]))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
