"""Executable meaning of one exact GF(2) root statement.

The authoritative instance bytes use row-major bitstrings.  The proposition is
``there exists x with A x = b over GF(2)``.  This semantic source contains no
instance-specific witness and is never executed by the producer.
"""

from __future__ import annotations


def satisfies(rows: tuple[str, ...], rhs: str, solution: str) -> bool:
    if not rows or len(rhs) != len(rows):
        return False
    width = len(solution)
    return all(
        len(row) == width
        and sum(int(a) * int(b) for a, b in zip(row, solution, strict=True)) % 2
        == int(expected)
        for row, expected in zip(rows, rhs, strict=True)
    )

