#!/usr/bin/env python3
"""Packed-integer verifier for GF(2) solution and inconsistency certificates."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


MAX_PAYLOAD_BYTES = 128 * 1024
MAX_DIMENSION = 256
DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
INSTANCE_KEYS = frozenset(
    {"column_count", "encoding", "field", "rhs", "row_count", "rows", "schema_version"}
)
SOLUTION_KEYS = frozenset(
    {"instance_payload_digest", "schema_version", "solution_bits"}
)
INCONSISTENCY_KEYS = frozenset(
    {"instance_payload_digest", "row_combination_bits", "schema_version"}
)


class CheckError(ValueError):
    pass


def _wire(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8", errors="strict")


def _decode(payload: bytes, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_PAYLOAD_BYTES:
        raise CheckError(f"{label} byte length is outside the closed bound")

    def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise CheckError(f"{label} repeats an object key")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=unique,
            parse_constant=lambda token: (_ for _ in ()).throw(CheckError(token)),
            parse_float=lambda token: (_ for _ in ()).throw(CheckError(token)),
            parse_int=lambda token: int(token)
            if len(token.lstrip("-")) <= 6
            else (_ for _ in ()).throw(CheckError("oversized integer")),
        )
    except CheckError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CheckError(f"{label} is not strict JSON") from exc
    if type(value) is not dict or _wire(value) != payload:
        raise CheckError(f"{label} is not one canonical JSON object")
    return value


def _bits(value: object, length: int, label: str) -> str:
    if type(value) is not str or len(value) != length or set(value) - {"0", "1"}:
        raise CheckError(f"{label} is not an exact {length}-bit string")
    return value


def _instance(payload: bytes) -> tuple[int, int, tuple[int, ...], int]:
    item = _decode(payload, "instance")
    if frozenset(item) != INSTANCE_KEYS:
        raise CheckError("instance fields differ")
    rows_count = item["row_count"]
    columns_count = item["column_count"]
    if (
        type(item["schema_version"]) is not int
        or item["schema_version"] != 1
        or type(item["field"]) is not str
        or item["field"] != "GF(2)"
        or type(item["encoding"]) is not str
        or item["encoding"] != "row-major-left-to-right-bitstrings-v1"
        or type(rows_count) is not int
        or type(columns_count) is not int
        or not 1 <= rows_count <= MAX_DIMENSION
        or not 1 <= columns_count <= MAX_DIMENSION
        or type(item["rows"]) is not list
        or len(item["rows"]) != rows_count
    ):
        raise CheckError("instance header is invalid")
    rows = tuple(
        int(_bits(row, columns_count, f"row {index}"), 2)
        for index, row in enumerate(item["rows"])
    )
    rhs = int(_bits(item["rhs"], rows_count, "right-hand side"), 2)
    return rows_count, columns_count, rows, rhs


def check(instance_payload: bytes, candidate_payload: bytes) -> tuple[bool, str]:
    try:
        row_count, column_count, rows, rhs = _instance(instance_payload)
        candidate = _decode(candidate_payload, "candidate")
        declared_digest = candidate.get("instance_payload_digest")
        expected_digest = "sha256:" + hashlib.sha256(instance_payload).hexdigest()
        if type(declared_digest) is not str or DIGEST.fullmatch(declared_digest) is None:
            return False, "candidate instance digest is malformed"
        if declared_digest != expected_digest:
            return False, "candidate is bound to another instance"
        if type(candidate.get("schema_version")) is not int or candidate["schema_version"] != 1:
            return False, "candidate schema version is unsupported"

        if frozenset(candidate) == SOLUTION_KEYS:
            solution_text = _bits(candidate["solution_bits"], column_count, "solution")
            solution = int(solution_text, 2)
            for index, row in enumerate(rows):
                expected = (rhs >> (row_count - 1 - index)) & 1
                if (row & solution).bit_count() % 2 != expected:
                    return False, f"solution fails row {index}"
            return True, "valid GF(2) solution"

        if frozenset(candidate) == INCONSISTENCY_KEYS:
            combination_text = _bits(
                candidate["row_combination_bits"], row_count, "row combination"
            )
            combination = int(combination_text, 2)
            combined_row = 0
            combined_rhs = 0
            for index, row in enumerate(rows):
                if combination & (1 << (row_count - 1 - index)):
                    combined_row ^= row
                    combined_rhs ^= (rhs >> (row_count - 1 - index)) & 1
            if combined_row != 0:
                return False, "row combination does not annihilate the matrix"
            if combined_rhs != 1:
                return False, "row combination does not derive one"
            return True, "valid GF(2) inconsistency certificate"
        return False, "candidate fields do not identify a supported certificate"
    except CheckError as exc:
        return False, str(exc)


def _read(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_PAYLOAD_BYTES:
        raise CheckError("input is not a bounded regular file")
    return path.read_bytes()


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if len(arguments) != 2:
        sys.stderr.write("usage: verify_certificate.py INSTANCE CANDIDATE\n")
        return 2
    try:
        accepted, reason = check(
            _read(Path(arguments[0])), _read(Path(arguments[1]))
        )
    except (CheckError, OSError) as exc:
        accepted, reason = False, str(exc)
    sys.stdout.buffer.write(
        _wire({"accepted": accepted, "reason": reason, "schema_version": 1})
        + b"\n"
    )
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
