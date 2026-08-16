"""Self-contained executable semantics and sanity harness for R(3,3)=6."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from _self_contained import (
    EvidenceError,
    assignment_object,
    canonical,
    direct_assignment_check,
    generate_refutation,
    verify_refutation_cnf,
    verify_refutation_direct,
)


sys.dont_write_bytecode = True
SUITE_FIELDS = {"negative", "positive", "schema_version"}
CASE_FIELDS = {"artifact", "id", "mutation"}
ARTIFACTS = {"assignment", "refutation"}
MUTATIONS = {
    "none",
    "assignment_zero",
    "wrong_digest",
    "truncate",
    "wrong_root_variable",
    "node_limit",
}


class ModelError(ValueError):
    pass


def target_holds() -> bool:
    refutation, _ = generate_refutation()
    return direct_assignment_check(assignment_object()) and verify_refutation_cnf(
        refutation
    )


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ModelError("duplicate JSON key")
        result[key] = value
    return result


def _suite(path: Path) -> tuple[bytes, dict[str, Any]]:
    payload = path.read_bytes()
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=lambda item: (_ for _ in ()).throw(ModelError(item)),
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise ModelError(str(exc)) from exc
    if type(value) is not dict or set(value) != SUITE_FIELDS:
        raise ModelError("inexact sanity suite")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ModelError("unsupported sanity schema")
    if canonical(value) != payload:
        raise ModelError("sanity suite is not canonical JSON")
    return payload, value


def _mutated(artifact: str, mutation: str) -> object:
    if artifact == "assignment":
        value = assignment_object()
        if mutation == "assignment_zero":
            value["assignment_code"] = 0
        elif mutation == "wrong_digest":
            value["formula_dimacs_digest"] = "sha256:" + "0" * 64
        elif mutation != "none":
            raise ModelError("assignment mutation is incompatible")
        return value

    value, _ = generate_refutation()
    if mutation == "truncate":
        value["nodes"] = value["nodes"][:-1]
    elif mutation == "wrong_root_variable":
        value["nodes"][0]["variable"] = 2
    elif mutation == "node_limit":
        return {
            "nodes_visited": 1974,
            "schema_version": 1,
            "status": "node_limit",
        }
    elif mutation != "none":
        raise ModelError("refutation mutation is incompatible")
    return value


def _accepts(artifact: str, value: object) -> bool:
    if artifact == "assignment":
        return direct_assignment_check(value)
    return verify_refutation_direct(value) and verify_refutation_cnf(value)


def run_sanity(path: Path) -> int:
    try:
        payload, suite = _suite(path)
        identifiers: set[str] = set()
        outcomes: list[dict[str, object]] = []
        for polarity, expected in (("positive", True), ("negative", False)):
            cases = suite[polarity]
            if type(cases) is not list or not cases:
                raise ModelError("each sanity polarity must be nonempty")
            for case in cases:
                if type(case) is not dict or set(case) != CASE_FIELDS:
                    raise ModelError("sanity case has inexact fields")
                identifier = case["id"]
                artifact = case["artifact"]
                mutation = case["mutation"]
                if type(identifier) is not str or not identifier or identifier in identifiers:
                    raise ModelError("sanity IDs must be nonempty and unique")
                identifiers.add(identifier)
                if type(artifact) is not str or artifact not in ARTIFACTS:
                    raise ModelError("unknown sanity artifact")
                if type(mutation) is not str or mutation not in MUTATIONS:
                    raise ModelError("unknown sanity mutation")
                observed = _accepts(artifact, _mutated(artifact, mutation))
                outcomes.append(
                    {
                        "artifact": artifact,
                        "expected": expected,
                        "id": identifier,
                        "mutation": mutation,
                        "observed": observed,
                        "passed": observed is expected,
                        "polarity": polarity,
                    }
                )
        report = {
            "all_passed": all(item["passed"] for item in outcomes),
            "cases": outcomes,
            "schema_version": 1,
            "suite_digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
            "target": "R(3,3)=6",
        }
    except (OSError, UnicodeError, EvidenceError, ModelError, TypeError, ValueError):
        sys.stderr.buffer.write(canonical({"error": "invalid_sanity_suite", "schema_version": 1}) + b"\n")
        return 2
    sys.stdout.buffer.write(canonical(report) + b"\n")
    return 0 if report["all_passed"] else 1


def main(arguments: list[str]) -> int:
    if not arguments:
        return 0 if target_holds() else 1
    if len(arguments) == 2 and arguments[0] == "--sanity":
        return run_sanity(Path(arguments[1]))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
