"""Untrusted stdlib-only producer for the exact K5 lower certificate."""

from __future__ import annotations

import os
from pathlib import Path
import sys


sys.dont_write_bytecode = True

ASSIGNMENT_BYTES = (
    b'{"algorithm":"complete-satisfying-assignment-v1","assignment_code":220,'
    b'"cnf_encoding":"triangle-order-negative-then-positive-dimacs-v1",'
    b'"formula_dimacs_digest":"sha256:'
    b'9777c3f26ee788b44c93167eeb0d675e8aeebf02d13080f29a31d885a08e4fe8",'
    b'"schema_version":1,"variable_encoding":'
    b'"lex-edge-order-red-bit-lsb-first-v1","vertex_count":5}'
)


def emit(payload: bytes) -> None:
    output = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
    if output is None:
        sys.stdout.buffer.write(payload)
    else:
        (Path(output) / "assignment.json").write_bytes(payload)


def main() -> int:
    emit(ASSIGNMENT_BYTES)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
