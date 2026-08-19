#!/usr/bin/env python3
"""Independent arithmetic replay for shifted S(2,2,e) at start four."""

from __future__ import annotations

from hashlib import sha256


ROWS: dict[int, tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]] = {
    5: ((8, 12), (7, 5), (9, 6, 11, 10, 4)),
    6: ((10, 5), (9, 13), (8, 6, 12, 11, 4, 7)),
    7: ((11, 7), (10, 5), (9, 12, 4, 6, 13, 14, 8)),
    8: ((12, 7), (11, 5), (10, 8, 15, 14, 6, 9, 13, 4)),
    9: ((12, 5), (11, 7), (13, 8, 16, 14, 4, 10, 9, 6, 15)),
    10: ((13, 5), (12, 7), (14, 16, 6, 10, 9, 15, 4, 11, 8, 17)),
    11: ((15, 11), (13, 7), (14, 5, 10, 8, 18, 17, 6, 9, 16, 4, 12)),
    12: ((15, 5), (14, 7), (16, 19, 8, 13, 4, 17, 9, 11, 10, 6, 18, 12)),
    13: ((17, 12), (15, 11), (16, 5, 13, 7, 14, 4, 18, 9, 6, 19, 20, 8, 10)),
    14: ((18, 11), (16, 13), (17, 5, 14, 10, 8, 21, 20, 6, 12, 7, 15, 4, 19, 9)),
    15: ((19, 13), (17, 10), (18, 5, 15, 11, 8, 22, 21, 6, 14, 12, 7, 16, 4, 20, 9)),
    16: ((20, 13), (18, 10), (19, 5, 16, 12, 7, 17, 4, 21, 9, 11, 14, 8, 23, 22, 6, 15)),
    17: ((21, 13), (19, 10), (20, 5, 17, 15, 9, 22, 4, 18, 7, 14, 11, 16, 6, 23, 24, 8, 12)),
    18: ((22, 14), (20, 10), (21, 5, 18, 12, 17, 6, 24, 25, 8, 15, 11, 9, 23, 4, 19, 7, 16, 13)),
    19: ((23, 14), (21, 10), (22, 5, 19, 25, 6, 18, 11, 13, 9, 24, 4, 20, 7, 17, 12, 15, 16, 8, 26)),
    20: ((24, 14), (22, 10), (23, 5, 20, 13, 17, 8, 27, 26, 6, 19, 11, 16, 18, 7, 21, 4, 25, 9, 15, 12)),
    21: ((25, 14), (23, 10), (24, 5, 21, 17, 9, 26, 4, 22, 7, 19, 12, 18, 8, 28, 27, 6, 20, 11, 16, 13, 15)),
    22: ((26, 14), (24, 10), (25, 5, 22, 13, 16, 12, 18, 11, 21, 6, 28, 29, 8, 19, 17, 9, 27, 4, 23, 7, 20, 15)),
    23: ((27, 14), (25, 10), (26, 5, 23, 15, 17, 12, 21, 7, 24, 4, 28, 9, 19, 13, 16, 20, 8, 30, 29, 6, 22, 11, 18)),
    24: ((28, 14), (26, 10), (27, 5, 24, 13, 17, 19, 9, 29, 4, 25, 7, 22, 15, 18, 12, 20, 11, 23, 6, 30, 31, 8, 21, 16)),
    25: ((29, 14), (27, 10), (28, 5, 25, 15, 19, 12, 23, 7, 26, 4, 30, 9, 21, 13, 18, 16, 22, 8, 32, 31, 6, 24, 11, 20, 17)),
    26: ((30, 14), (28, 10), (29, 5, 26, 15, 18, 22, 9, 31, 4, 27, 7, 24, 12, 20, 13, 19, 17, 16, 21, 11, 25, 6, 32, 23, 8, 33)),
    27: ((31, 14), (29, 10), (30, 5, 27, 15, 20, 18, 17, 21, 13, 23, 9, 32, 4, 28, 7, 25, 12, 19, 16, 22, 11, 26, 6, 33, 24, 8, 34)),
    28: ((32, 14), (30, 10), (31, 5, 28, 15, 20, 18, 17, 21, 13, 22, 12, 26, 7, 29, 4, 33, 9, 24, 35, 8, 25, 19, 16, 23, 11, 27, 6, 34)),
    29: ((33, 14), (31, 10), (32, 5, 29, 15, 18, 16, 23, 35, 6, 28, 11, 24, 19, 20, 26, 8, 36, 25, 9, 34, 4, 30, 7, 27, 12, 22, 13, 21, 17)),
    30: ((34, 14), (32, 10), (33, 5, 30, 15, 21, 16, 24, 36, 6, 29, 11, 25, 18, 19, 23, 12, 28, 7, 31, 4, 35, 9, 26, 13, 22, 20, 17, 27, 8, 37)),
    31: ((35, 14), (33, 10), (34, 5, 31, 15, 23, 18, 21, 17, 24, 13, 27, 9, 36, 4, 32, 7, 29, 12, 25, 37, 6, 30, 11, 26, 16, 22, 20, 19, 28, 8, 38)),
    32: ((36, 14), (34, 10), (35, 5, 32, 15, 23, 21, 16, 26, 12, 30, 7, 33, 4, 37, 9, 28, 13, 24, 17, 20, 29, 8, 39, 27, 11, 31, 6, 38, 25, 19, 18, 22)),
    33: ((37, 14), (35, 10), (36, 5, 33, 15, 25, 22, 17, 26, 39, 6, 32, 11, 28, 40, 8, 30, 16, 23, 19, 27, 12, 31, 7, 34, 4, 38, 9, 29, 13, 24, 18, 20, 21)),
}

CORE = ((6, 2, 7), (8, 1, 4, 3, 5))

ALPHA_BASE = (
    (23, 4),
    (25, 5),
    (24, 12, 21, 13, 16, 15, 17, 11, 18, 14, 19, 9, 20, 7, 22, 8, 26, 10, 27, 6, 28),
)

ENDPOINT_TWELVE_THIRTEEN = (12, 0, 11, 1, 10, 2, 9, 3, 8, 4, 7, 5, 6)

ENDPOINT_TWELVE_RESIDUAL_FIFTY_FOUR = (
    41, 0, 53, 1, 52, 2, 51, 3, 50, 4, 49, 5, 48, 6, 46, 7, 45, 8,
    44, 9, 43, 10, 42, 11, 40, 12, 39, 13, 38, 14, 37, 15, 36, 16, 35,
    17, 47, 30, 18, 34, 19, 33, 20, 31, 21, 29, 22, 28, 24, 27, 32, 23,
    25, 26,
)


def differences(arms: tuple[tuple[int, ...], ...]) -> list[int]:
    result: list[int] = []
    for arm in arms:
        previous = 0
        for value in arm:
            result.append(abs(previous - value))
            previous = value
    return result


def exact_shifted(e: int, arms: tuple[tuple[int, ...], ...]) -> None:
    edges = e + 4
    assert tuple(map(len, arms)) == (2, 2, e)
    assert sorted(value for arm in arms for value in arm) == list(range(4, e + 8))
    assert sorted(differences(arms)) == list(range(1, edges + 1))


def exact_composite(e: int, arms: tuple[tuple[int, ...], ...]) -> None:
    block_edges = e + 4
    lift = lambda value: value + block_edges if value >= 4 else value
    lifted_core = tuple(tuple(map(lift, arm)) for arm in CORE)
    full = (arms[0], arms[1], lifted_core[0], lifted_core[1], arms[2])
    assert tuple(map(len, full)) == (2, 2, 3, 5, e)
    assert sorted(value for arm in full for value in arm) == list(range(1, e + 13))
    assert sorted(differences(full)) == list(range(1, e + 13))


def crosses_cut(arm: tuple[int, ...], cut: int) -> bool:
    values = (0,) + arm
    return all(
        (left <= cut < right) or (right <= cut < left)
        for left, right in zip(values, values[1:])
    )


def pair_sequence(first, second, count: int) -> tuple[int, ...]:
    return tuple(value for offset in range(count) for value in (first(offset), second(offset)))


def endpoint_twelve_even_block(n: int, block: int) -> tuple[int, ...]:
    paired = pair_sequence(
        lambda offset: 25 * block + 12 - offset,
        lambda offset: n - 25 * block - 12 + offset,
        12,
    )
    return paired + (25 * block,)


def endpoint_twelve_odd_block(n: int, block: int) -> tuple[int, ...]:
    paired = pair_sequence(
        lambda offset: n - 25 * block - 25 + offset,
        lambda offset: 25 * block + 24 - offset,
        12,
    )
    return paired + (n - 25 * block - 13,)


def endpoint_twelve(n: int) -> tuple[int, ...]:
    if n == 13:
        return ENDPOINT_TWELVE_THIRTEEN
    assert n >= 38
    pairs = (n - 38) // 50
    residual_length = 13 + (n - 38) % 50
    assert residual_length == 54, "this independent audit retains only the needed n=979 residual"
    prefix: tuple[int, ...] = ()
    for block in range(pairs):
        prefix += endpoint_twelve_even_block(n, block)
        prefix += endpoint_twelve_odd_block(n, block)
    prefix += endpoint_twelve_even_block(n, pairs)
    shift = 25 * pairs + 13
    return prefix + tuple(value + shift for value in ENDPOINT_TWELVE_RESIDUAL_FIFTY_FOUR)


def exact_endpoint_twelve(n: int, values: tuple[int, ...]) -> None:
    assert len(values) == n
    assert values[0] == 12
    assert sorted(values) == list(range(n))
    assert sorted(abs(left - right) for left, right in zip(values, values[1:])) == list(range(1, n))


def extend(extension: int) -> tuple[tuple[int, ...], ...]:
    cut = 15
    tail = endpoint_twelve(extension)
    exact_endpoint_twelve(extension, tail)
    raised = tuple(
        tuple(value if value <= cut else value + extension for value in arm)
        for arm in ALPHA_BASE
    )
    translated = tuple(value + cut + 1 for value in tail)
    assert abs(raised[2][-1] - translated[0]) == extension
    return raised[0], raised[1], raised[2] + translated


def main() -> None:
    assert sorted(ROWS) == list(range(5, 34))
    for e, arms in ROWS.items():
        exact_shifted(e, arms)
        exact_composite(e, arms)

    exact_shifted(21, ALPHA_BASE)
    assert all(crosses_cut(arm, 15) for arm in ALPHA_BASE)
    assert ALPHA_BASE[2][-1] == 15 + 13

    for e in (34, 1000):
        arms = extend(e - 21)
        exact_shifted(e, arms)
        exact_composite(e, arms)

    duplicate = (ROWS[5][0], ROWS[5][1], (9, 6, 11, 10, 10))
    try:
        exact_shifted(5, duplicate)
    except AssertionError:
        pass
    else:
        raise AssertionError("duplicate-label mutation accepted")

    swap = ((12, 8), ROWS[5][1], ROWS[5][2])
    assert sorted(value for arm in swap for value in arm) == list(range(4, 13))
    assert sorted(differences(swap)) != list(range(1, 10))

    alpha_mutation = ((23, 25), ALPHA_BASE[1], ALPHA_BASE[2])
    assert not crosses_cut(alpha_mutation[0], 15)

    assert abs((28 + 13) - (16 + 11)) == 14

    endpoint_mutation = list(ENDPOINT_TWELVE_THIRTEEN)
    endpoint_mutation[0], endpoint_mutation[1] = endpoint_mutation[1], endpoint_mutation[0]
    assert sorted(endpoint_mutation) == list(range(13))
    assert sorted(abs(a - b) for a, b in zip(endpoint_mutation, endpoint_mutation[1:])) != list(range(1, 13))

    payload = "".join(
        f"{e}:" + "|".join(",".join(map(str, arm)) for arm in ROWS[e]) + "\n"
        for e in sorted(ROWS)
    ).encode("ascii")
    print(
        "PASS",
        f"finite_rows={len(ROWS)}",
        f"finite_edges={sum(e + 4 for e in ROWS)}",
        f"composites={len(ROWS) + 2}",
        "alpha_bases=1",
        "crossing_edges=25",
        "tail_examples=2",
        "large_e=1000",
        "mutations=5",
        f"row_digest={sha256(payload).hexdigest()}",
    )


if __name__ == "__main__":
    main()
