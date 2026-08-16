#!/usr/bin/env python3
"""List/boolean verifier independently checking GF(2) certificates."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any


BYTE_CEILING = 131_072
DIMENSION_CEILING = 256
SYSTEM_NAMES = {
    "column_count", "encoding", "field", "rhs", "row_count", "rows", "schema_version"
}
SOLUTION_NAMES = {"instance_payload_digest", "schema_version", "solution_bits"}
CONTRADICTION_NAMES = {
    "instance_payload_digest", "row_combination_bits", "schema_version"
}


class IndependentCheckError(ValueError):
    pass


def _serialize(item: object) -> bytes:
    try:
        text = json.dumps(
            item,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        return text.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise IndependentCheckError("value cannot be serialized canonically") from exc


def _parse(blob: bytes, description: str) -> dict[str, Any]:
    if type(blob) is not bytes or len(blob) == 0 or len(blob) > BYTE_CEILING:
        raise IndependentCheckError(f"{description} violates its byte boundary")

    def collect(entries: list[tuple[str, Any]]) -> dict[str, Any]:
        answer: dict[str, Any] = {}
        for name, value in entries:
            if type(name) is not str or name in answer:
                raise IndependentCheckError(f"{description} object keys are not unique")
            answer[name] = value
        return answer

    def integer(token: str) -> int:
        if len(token[1:] if token.startswith("-") else token) > 6:
            raise IndependentCheckError(f"{description} integer is too large")
        return int(token)

    try:
        answer = json.loads(
            blob.decode("utf-8", errors="strict"),
            object_pairs_hook=collect,
            parse_int=integer,
            parse_float=lambda _token: (_ for _ in ()).throw(
                IndependentCheckError(f"{description} contains a float")
            ),
            parse_constant=lambda _token: (_ for _ in ()).throw(
                IndependentCheckError(f"{description} contains a non-finite value")
            ),
        )
    except IndependentCheckError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise IndependentCheckError(f"{description} is not strict JSON") from exc
    if type(answer) is not dict or _serialize(answer) != blob:
        raise IndependentCheckError(f"{description} is not canonical object bytes")
    return answer


def _boolean_vector(item: object, expected: int, description: str) -> list[bool]:
    if (
        type(item) is not str
        or len(item) != expected
        or any(character != "0" and character != "1" for character in item)
    ):
        raise IndependentCheckError(
            f"{description} must have exactly {expected} binary characters"
        )
    return [character == "1" for character in item]


def _system(blob: bytes) -> tuple[list[list[bool]], list[bool], int, int]:
    value = _parse(blob, "system")
    if set(value) != SYSTEM_NAMES:
        raise IndependentCheckError("system uses unexpected fields")
    height = value["row_count"]
    width = value["column_count"]
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or type(value["field"]) is not str
        or value["field"] != "GF(2)"
        or type(value["encoding"]) is not str
        or value["encoding"] != "row-major-left-to-right-bitstrings-v1"
        or type(height) is not int
        or type(width) is not int
        or height < 1
        or height > DIMENSION_CEILING
        or width < 1
        or width > DIMENSION_CEILING
        or type(value["rows"]) is not list
        or len(value["rows"]) != height
    ):
        raise IndependentCheckError("system header is invalid")
    matrix = [
        _boolean_vector(row, width, f"matrix row {number}")
        for number, row in enumerate(value["rows"])
    ]
    right = _boolean_vector(value["rhs"], height, "right-hand side")
    return matrix, right, height, width


def _digest(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def check(system_blob: bytes, certificate_blob: bytes) -> tuple[bool, str]:
    try:
        matrix, right, height, width = _system(system_blob)
        certificate = _parse(certificate_blob, "certificate")
        names = set(certificate)
        if (
            type(certificate.get("schema_version")) is not int
            or certificate.get("schema_version") != 1
        ):
            return False, "certificate version is not one"
        binding = certificate.get("instance_payload_digest")
        if type(binding) is not str or binding != _digest(system_blob):
            return False, "certificate instance binding differs"

        if names == SOLUTION_NAMES:
            vector = _boolean_vector(certificate["solution_bits"], width, "solution")
            for row_number in range(height):
                parity = False
                for column_number in range(width):
                    if matrix[row_number][column_number] and vector[column_number]:
                        parity = not parity
                if parity != right[row_number]:
                    return False, f"solution equation fails at row {row_number}"
            return True, "independent solution check passed"

        if names == CONTRADICTION_NAMES:
            chosen = _boolean_vector(
                certificate["row_combination_bits"], height, "row selection"
            )
            for column_number in range(width):
                parity = False
                for row_number in range(height):
                    if chosen[row_number] and matrix[row_number][column_number]:
                        parity = not parity
                if parity:
                    return False, f"selected rows leave column {column_number} nonzero"
            right_parity = False
            for row_number in range(height):
                if chosen[row_number] and right[row_number]:
                    right_parity = not right_parity
            if not right_parity:
                return False, "selected rows do not derive a contradictory right side"
            return True, "independent inconsistency check passed"
        return False, "certificate field set is unsupported"
    except IndependentCheckError as exc:
        return False, str(exc)


def _load(filename: str) -> bytes:
    path = Path(filename)
    try:
        if path.is_symlink() or not path.is_file():
            raise IndependentCheckError("validator input must be a regular file")
        count = path.stat().st_size
        if count < 1 or count > BYTE_CEILING:
            raise IndependentCheckError("validator input has an invalid byte count")
        result = path.read_bytes()
    except OSError as exc:
        raise IndependentCheckError("validator input could not be read") from exc
    if len(result) != count:
        raise IndependentCheckError("validator input changed during reading")
    return result


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if len(arguments) != 2:
        sys.stderr.write(
            "usage: verify_certificate_independent.py INSTANCE CANDIDATE\n"
        )
        return 2
    try:
        accepted, reason = check(_load(arguments[0]), _load(arguments[1]))
    except IndependentCheckError as exc:
        accepted, reason = False, str(exc)
    sys.stdout.buffer.write(
        _serialize({"accepted": accepted, "reason": reason, "schema_version": 1})
        + b"\n"
    )
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
