"""Standalone public semantics for the exact PHP(5,4) statement."""

from __future__ import annotations

import hashlib
import itertools
import sys


FORMULA_DIGEST = (
    "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a"
)


def variable(pigeon: int, hole: int) -> int:
    if type(pigeon) is not int or not 0 <= pigeon < 5:
        raise ValueError("pigeon must be in 0..4")
    if type(hole) is not int or not 0 <= hole < 4:
        raise ValueError("hole must be in 0..3")
    return 4 * pigeon + hole + 1


def clauses() -> tuple[tuple[int, ...], ...]:
    result: list[tuple[int, ...]] = []
    for hole in range(4):
        for first in range(5):
            for second in range(first + 1, 5):
                result.append((-variable(first, hole), -variable(second, hole)))
    for pigeon in range(5):
        result.append(tuple(variable(pigeon, hole) for hole in range(3, -1, -1)))
    return tuple(result)


def render() -> bytes:
    body = ["p cnf 20 45"]
    body.extend(" ".join(str(value) for value in clause) + " 0" for clause in clauses())
    payload = ("\n".join(body) + "\n").encode("ascii")
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    if len(payload) != 437 or digest != FORMULA_DIGEST:
        raise ValueError("PHP(5,4) rendering drifted")
    return payload


def assignment_satisfies(bits: str) -> bool:
    if type(bits) is not str or len(bits) != 20 or set(bits) > {"0", "1"}:
        raise ValueError("assignment must be exactly twenty bits")
    values = tuple(value == "1" for value in bits)
    return all(
        any(values[abs(literal) - 1] is (literal > 0) for literal in clause)
        for clause in clauses()
    )


def root_claim_holds() -> bool:
    """Decide whether any total pigeon-to-hole function is injective."""

    render()
    return any(len(set(choice)) == 5 for choice in itertools.product(range(4), repeat=5))


def exact_negation_holds() -> bool:
    return not root_claim_holds()


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit(2)
    raise SystemExit(0 if exact_negation_holds() else 1)
