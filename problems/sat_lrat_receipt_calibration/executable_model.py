"""Standalone executable semantics for the exact PHP(5,4) calibration."""

from __future__ import annotations

import hashlib
import itertools
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any


SCHEMA_VERSION = 1
FORMULA_DIGEST = (
    "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a"
)
MAX_SANITY_BYTES = 16 * 1024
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
    ).encode("utf-8")


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def variable(pigeon: int, hole: int) -> int:
    if type(pigeon) is not int or pigeon < 0 or pigeon >= 5:
        raise ModelFailure("pigeon index is outside 0..4")
    if type(hole) is not int or hole < 0 or hole >= 4:
        raise ModelFailure("hole index is outside 0..3")
    return 4 * pigeon + hole + 1


def exact_clauses() -> tuple[tuple[int, ...], ...]:
    clauses: list[tuple[int, ...]] = []
    for hole in range(4):
        for first in range(5):
            for second in range(first + 1, 5):
                clauses.append((-variable(first, hole), -variable(second, hole)))
    for pigeon in range(5):
        clauses.append(tuple(variable(pigeon, hole) for hole in range(3, -1, -1)))
    return tuple(clauses)


def render_dimacs() -> bytes:
    clauses = exact_clauses()
    lines = [f"p cnf 20 {len(clauses)}"]
    lines.extend(" ".join(str(item) for item in clause) + " 0" for clause in clauses)
    payload = ("\n".join(lines) + "\n").encode("ascii")
    if len(payload) != 437 or digest(payload) != FORMULA_DIGEST:
        raise ModelFailure("exact PHP54 renderer drifted")
    return payload


def assignment_satisfies(values: str) -> bool:
    if type(values) is not str or len(values) != 20 or any(bit not in "01" for bit in values):
        raise ModelFailure("assignment must be exactly twenty bits")
    assignment = tuple(bit == "1" for bit in values)
    return all(
        any(assignment[abs(literal) - 1] is (literal > 0) for literal in clause)
        for clause in exact_clauses()
    )


def target_holds() -> bool:
    """Exhaustively decide all 4^5 total pigeon-to-hole functions."""

    render_dimacs()
    for holes in itertools.product(range(4), repeat=5):
        if len(set(holes)) == 5:
            return False
    return True


def _read_bounded_regular(path: Path) -> bytes:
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
                chunk = os.read(descriptor, min(4096, MAX_SANITY_BYTES + 1 - total))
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
    if type(payload) is not bytes:
        raise ModelFailure(f"{label} must be exactly bytes")
    if not payload or len(payload) > MAX_SANITY_BYTES:
        raise ModelFailure(f"{label} exceeds its exact byte boundary")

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
    if type(value) is not dict or canonical(value) != payload:
        raise ModelFailure(f"{label} is not exact canonical JSON")
    return value


def run_sanity(path: Path) -> int:
    try:
        payload = _read_bounded_regular(path)
        suite = _strict_object(payload, "sanity suite")
        if set(suite) != {"negative", "positive", "schema_version"}:
            raise ModelFailure("sanity suite has an inexact schema")
        if type(suite["schema_version"]) is not int or suite["schema_version"] != 1:
            raise ModelFailure("sanity suite version is unsupported")
        negative = suite["negative"]
        positive = suite["positive"]
        if type(negative) is not list or not negative or type(positive) is not list or not positive:
            raise ModelFailure("both sanity polarities must be nonempty arrays")

        results: list[dict[str, Any]] = []
        for case in negative:
            if type(case) is not dict or set(case) != {
                "expected_satisfies", "id", "schema_version", "values"
            }:
                raise ModelFailure("negative sanity case has an inexact schema")
            if type(case["expected_satisfies"]) is not bool or case["expected_satisfies"]:
                raise ModelFailure("negative sanity expectation must be false")
            observed = assignment_satisfies(case["values"])
            results.append({
                "expected": False,
                "id": case["id"],
                "observed": observed,
                "passed": observed is False,
            })
        for case in positive:
            if type(case) is not dict or set(case) != {
                "expected_digest", "id", "schema_version"
            }:
                raise ModelFailure("positive sanity case has an inexact schema")
            observed = digest(render_dimacs())
            results.append({
                "expected": case["expected_digest"],
                "id": case["id"],
                "observed": observed,
                "passed": observed == case["expected_digest"],
            })
        report = {
            "all_passed": all(item["passed"] for item in results),
            "cases": results,
            "formula_payload_digest": digest(render_dimacs()),
            "schema_version": SCHEMA_VERSION,
            "suite_digest": digest(payload),
            "target_holds": target_holds(),
        }
    except (OSError, ModelFailure, TypeError, ValueError) as exc:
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
