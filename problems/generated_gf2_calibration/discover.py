#!/usr/bin/env python3
"""Generic bounded Gaussian elimination for one staged GF(2) instance.

The program has no package, validator, generator, network, or model dependency.
It reads the exact instance path declared by the runner and writes either a
solution certificate or an explicit row-combination inconsistency certificate.
Operation exhaustion writes no candidate and has no negative-proof meaning.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any


SCHEMA_VERSION = 1
FIELD = "GF(2)"
ENCODING = "row-major-left-to-right-bitstrings-v1"
MAX_PAYLOAD_BYTES = 128 * 1024
MAX_DIMENSION = 256
MAX_OPERATION_LIMIT = 10_000_000
EXIT_INVALID_INPUT = 2
EXIT_OPERATION_LIMIT = 3
INSTANCE_FIELDS = frozenset(
    {
        "column_count",
        "encoding",
        "field",
        "rhs",
        "row_count",
        "rows",
        "schema_version",
    }
)


class ProducerError(ValueError):
    pass


class OperationLimitExceeded(ProducerError):
    pass


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ProducerError("value is not canonical JSON") from exc


def _object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_PAYLOAD_BYTES:
        raise ProducerError(f"{label} byte length is outside the closed bound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise ProducerError(f"{label} has duplicate or invalid keys")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ProducerError(f"{label} contains {token}")
            ),
            parse_float=lambda _token: (_ for _ in ()).throw(
                ProducerError(f"{label} contains a float")
            ),
            parse_int=lambda token: int(token)
            if len(token.lstrip("-")) <= 6
            else (_ for _ in ()).throw(
                ProducerError(f"{label} contains an oversized integer")
            ),
        )
    except ProducerError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ProducerError(f"{label} is not strict JSON") from exc
    if type(value) is not dict or _canonical(value) != payload:
        raise ProducerError(f"{label} is not one canonical JSON object")
    return value


def _bitstring(value: object, *, length: int, label: str) -> str:
    if (
        type(value) is not str
        or len(value) != length
        or any(bit not in "01" for bit in value)
    ):
        raise ProducerError(f"{label} must be exactly {length} binary digits")
    return value


def _decode_instance(payload: bytes) -> tuple[int, int, tuple[int, ...], tuple[int, ...]]:
    value = _object(payload, label="instance")
    if frozenset(value) != INSTANCE_FIELDS:
        raise ProducerError("instance has an inexact schema")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ProducerError("instance schema version is unsupported")
    if type(value["field"]) is not str or value["field"] != FIELD:
        raise ProducerError("instance field is unsupported")
    if type(value["encoding"]) is not str or value["encoding"] != ENCODING:
        raise ProducerError("instance encoding is unsupported")
    row_count = value["row_count"]
    column_count = value["column_count"]
    if (
        type(row_count) is not int
        or type(column_count) is not int
        or not 1 <= row_count <= MAX_DIMENSION
        or not 1 <= column_count <= MAX_DIMENSION
    ):
        raise ProducerError("instance dimensions are outside the closed bound")
    raw_rows = value["rows"]
    if type(raw_rows) is not list or len(raw_rows) != row_count:
        raise ProducerError("instance rows do not match row_count")
    rows = tuple(
        int(_bitstring(row, length=column_count, label=f"row {index}"), 2)
        for index, row in enumerate(raw_rows)
    )
    rhs_text = _bitstring(value["rhs"], length=row_count, label="right-hand side")
    rhs = tuple(int(bit) for bit in rhs_text)
    return row_count, column_count, rows, rhs


class _OperationBudget:
    __slots__ = ("limit", "used")

    def __init__(self, limit: int) -> None:
        if type(limit) is not int or not 0 <= limit <= MAX_OPERATION_LIMIT:
            raise ProducerError(
                f"operation limit must be an integer in 0..{MAX_OPERATION_LIMIT}"
            )
        self.limit = limit
        self.used = 0

    def spend(self) -> None:
        if self.used >= self.limit:
            raise OperationLimitExceeded("elementary-row-operation limit exhausted")
        self.used += 1


def produce(instance_payload: bytes, *, operation_limit: int) -> bytes:
    """Return one canonical certificate or raise without implying polarity."""

    row_count, column_count, original_rows, original_rhs = _decode_instance(
        instance_payload
    )
    rows = list(original_rows)
    rhs = list(original_rhs)
    combinations = [1 << (row_count - 1 - index) for index in range(row_count)]
    budget = _OperationBudget(operation_limit)
    pivot_row = 0
    pivot_rows: dict[int, int] = {}
    for column in range(column_count):
        mask = 1 << (column_count - 1 - column)
        selected = next(
            (index for index in range(pivot_row, row_count) if rows[index] & mask),
            None,
        )
        if selected is None:
            continue
        if selected != pivot_row:
            budget.spend()
            rows[pivot_row], rows[selected] = rows[selected], rows[pivot_row]
            rhs[pivot_row], rhs[selected] = rhs[selected], rhs[pivot_row]
            combinations[pivot_row], combinations[selected] = (
                combinations[selected],
                combinations[pivot_row],
            )
        for index in range(row_count):
            if index != pivot_row and rows[index] & mask:
                budget.spend()
                rows[index] ^= rows[pivot_row]
                rhs[index] ^= rhs[pivot_row]
                combinations[index] ^= combinations[pivot_row]
        pivot_rows[column] = pivot_row
        pivot_row += 1
        if pivot_row == row_count:
            break

    instance_digest = "sha256:" + hashlib.sha256(instance_payload).hexdigest()
    for index in range(row_count):
        if rows[index] == 0 and rhs[index] == 1:
            combination = combinations[index]
            combined_row = 0
            combined_rhs = 0
            for source_index, source_row in enumerate(original_rows):
                if combination & (1 << (row_count - 1 - source_index)):
                    combined_row ^= source_row
                    combined_rhs ^= original_rhs[source_index]
            if combined_row != 0 or combined_rhs != 1:
                raise ProducerError("internal inconsistency witness check failed")
            return _canonical(
                {
                    "instance_payload_digest": instance_digest,
                    "row_combination_bits": format(combination, f"0{row_count}b"),
                    "schema_version": SCHEMA_VERSION,
                }
            )

    solution = [0] * column_count
    for column, row_index in pivot_rows.items():
        solution[column] = rhs[row_index]
    solution_text = "".join(str(bit) for bit in solution)
    solution_mask = int(solution_text, 2)
    if any(
        (row & solution_mask).bit_count() % 2 != expected
        for row, expected in zip(original_rows, original_rhs, strict=True)
    ):
        raise ProducerError("internal solution witness check failed")
    return _canonical(
        {
            "instance_payload_digest": instance_digest,
            "schema_version": SCHEMA_VERSION,
            "solution_bits": solution_text,
        }
    )


def _read_exact_file(path: Path, *, label: str) -> bytes:
    try:
        if path.is_symlink() or not path.is_file():
            raise ProducerError(f"{label} must be a regular non-symlink file")
        size = path.stat().st_size
        if not 0 < size <= MAX_PAYLOAD_BYTES:
            raise ProducerError(f"{label} byte length is outside the closed bound")
        payload = path.read_bytes()
    except ProducerError:
        raise
    except OSError as exc:
        raise ProducerError(f"{label} could not be read") from exc
    if len(payload) != size:
        raise ProducerError(f"{label} changed while being read")
    return payload


def _write_candidate(path: Path, payload: bytes) -> None:
    temporary = path.with_name(path.name + ".tmp")
    created_temporary = False
    try:
        if path.exists() or path.is_symlink() or temporary.exists() or temporary.is_symlink():
            raise ProducerError("candidate output path is not empty")
        with temporary.open("xb") as handle:
            created_temporary = True
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except ProducerError:
        raise
    except OSError as exc:
        raise ProducerError("candidate output could not be written atomically") from exc
    finally:
        try:
            if (
                created_temporary
                and temporary.exists()
                and not temporary.is_symlink()
            ):
                temporary.unlink()
        except OSError:
            pass


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=Path, required=True)
    parser.add_argument("--operation-limit", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(arguments)
    try:
        payload = _read_exact_file(args.instance, label="instance")
        candidate = produce(payload, operation_limit=args.operation_limit)
        _write_candidate(args.output, candidate)
    except OperationLimitExceeded:
        sys.stderr.write("operation limit exhausted; no certificate produced\n")
        return EXIT_OPERATION_LIMIT
    except ProducerError as exc:
        sys.stderr.write(f"invalid producer input: {exc}\n")
        return EXIT_INVALID_INPUT
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
