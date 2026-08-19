#!/usr/bin/env python3
"""Finite audit for the signed-splice near-diagonal strip.

This is discovery telemetry, not a proof of the cited path theorems and not an
exhaustion claim about five-arm spiders.  It independently synthesizes small
path witnesses, instantiates the symbolic interval construction, checks the
resulting hub-zero graceful labelings, and rejects deliberate mutations.
"""

from __future__ import annotations

from functools import lru_cache


def signature(arms: tuple[tuple[int, ...], ...]) -> tuple[list[int], list[int]]:
    labels = [0]
    differences: list[int] = []
    for arm in arms:
        labels.extend(arm)
        previous = 0
        for value in arm:
            differences.append(abs(value - previous))
            previous = value
    return sorted(labels), sorted(differences)


def is_hub_zero_graceful(arms: tuple[tuple[int, ...], ...]) -> bool:
    q = sum(map(len, arms))
    labels, differences = signature(arms)
    return labels == list(range(q + 1)) and differences == list(range(1, q + 1))


def is_alpha_word(word: tuple[int, ...], low_size: int) -> bool:
    n = len(word)
    return (
        sorted(word) == list(range(n))
        and sorted(abs(y - x) for x, y in zip(word, word[1:]))
        == list(range(1, n))
        and all((x < low_size) != (y < low_size) for x, y in zip(word, word[1:]))
    )


@lru_cache(maxsize=None)
def centered_alpha_path(a: int, b: int) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Find a root-zero alpha labeling of P_(a+b+1) as two arms."""
    q = a + b
    alpha = a // 2 + b // 2
    low_mask = (1 << (alpha + 1)) - 1
    high_mask = ((1 << (q + 1)) - 1) ^ low_mask
    lengths = (a, b)

    for arm_with_q in range(2):
        arms: list[list[int]] = [[], []]
        arms[arm_with_q].append(q)

        def visit(
            positions: tuple[int, int],
            lasts: tuple[int, int],
            used_vertices: int,
            used_differences: int,
        ):
            if positions == lengths:
                answer = tuple(tuple(arm) for arm in arms)
                labels, differences = signature(answer)
                cut = alpha
                if (
                    labels == list(range(q + 1))
                    and differences == list(range(1, q + 1))
                    and all(
                        (x <= cut) != (y <= cut)
                        for arm in answer
                        for x, y in zip((0,) + arm, arm)
                    )
                ):
                    return answer
                return None

            choices = []
            for index in range(2):
                if positions[index] == lengths[index]:
                    continue
                depth = positions[index] + 1
                available = (high_mask if depth % 2 else low_mask) & ~used_vertices
                candidates = []
                while available:
                    bit = available & -available
                    available ^= bit
                    value = bit.bit_length() - 1
                    delta = abs(lasts[index] - value)
                    if delta and not (used_differences >> delta) & 1:
                        candidates.append((delta, value))
                if not candidates:
                    return None
                choices.append((len(candidates), index, sorted(candidates, reverse=True)))

            _, index, candidates = min(choices)
            for delta, value in candidates:
                arms[index].append(value)
                next_positions = list(positions)
                next_lasts = list(lasts)
                next_positions[index] += 1
                next_lasts[index] = value
                answer = visit(
                    tuple(next_positions),
                    tuple(next_lasts),
                    used_vertices | 1 << value,
                    used_differences | 1 << delta,
                )
                if answer is not None:
                    return answer
                arms[index].pop()
            return None

        positions = tuple(1 if i == arm_with_q else 0 for i in range(2))
        lasts = tuple(q if i == arm_with_q else 0 for i in range(2))
        answer = visit(positions, lasts, (1 << 0) | (1 << q), 1 << q)
        if answer is not None:
            return answer
    raise AssertionError((a, b, "centered alpha path not found"))


@lru_cache(maxsize=None)
def endpoint_alpha_low_path(n: int, first: int) -> tuple[int, ...] | None:
    """Exact finite search for an alpha P_n word with its first class low."""
    low_size = (n + 1) // 2
    if not 0 <= first < low_size:
        return None
    path = [first]

    def visit(used_vertices: int, used_differences: int):
        if len(path) == n:
            answer = tuple(path)
            return answer if is_alpha_word(answer, low_size) else None
        want_low = len(path) % 2 == 0
        domain = range(low_size) if want_low else range(low_size, n)
        candidates = []
        for value in domain:
            if (used_vertices >> value) & 1:
                continue
            delta = abs(path[-1] - value)
            if delta and not (used_differences >> delta) & 1:
                candidates.append((delta, value))
        for delta, value in sorted(candidates, reverse=True):
            path.append(value)
            answer = visit(
                used_vertices | 1 << value,
                used_differences | 1 << delta,
            )
            if answer is not None:
                return answer
            path.pop()
        return None

    return visit(1 << first, 0)


@lru_cache(maxsize=None)
def endpoint_graceful_path(n: int, first: int) -> tuple[int, ...]:
    path = [first]

    def visit(used_vertices: int, used_differences: int):
        if len(path) == n:
            return tuple(path)
        x = path[-1]
        for delta in range(n - 1, 0, -1):
            if (used_differences >> delta) & 1:
                continue
            for value in (x + delta, x - delta):
                if 0 <= value < n and not (used_vertices >> value) & 1:
                    path.append(value)
                    answer = visit(
                        used_vertices | 1 << value,
                        used_differences | 1 << delta,
                    )
                    if answer is not None:
                        return answer
                    path.pop()
        return None

    answer = visit(1 << first, 0)
    if answer is None:
        raise AssertionError((n, first, "graceful endpoint path not found"))
    return answer


def walecki_word(n: int) -> tuple[int, ...]:
    word = []
    low, high = 0, n - 1
    while low <= high:
        word.append(low)
        low += 1
        if low <= high:
            word.append(high)
            high -= 1
    assert sorted(abs(y - x) for x, y in zip(word, word[1:])) == list(range(1, n))
    return tuple(word)


def walecki_panpa_core(a: int, b: int, c: int) -> tuple[tuple[int, ...], ...]:
    alpha = a // 2 + b // 2
    assert (a, b) != (2, 2) and alpha == c - 1
    short = centered_alpha_path(a, b)
    shifted_short = tuple(
        tuple(value if value <= alpha else value + c for value in arm)
        for arm in short
    )
    long = tuple(c + value for value in walecki_word(c))
    core = shifted_short + (long,)
    assert is_hub_zero_graceful(core)
    return core


def shifted_core(core: tuple[tuple[int, ...], ...], Q: int, shift_delta: int = 0):
    shift = Q + shift_delta
    return tuple(
        tuple(value + shift if depth % 2 else value for depth, value in enumerate(arm, 1))
        for arm in core
    )


def complement_arms(
    c: int,
    t: int,
    special_shift_delta: int = 0,
    middle_root_delta: int = 0,
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    e = c + t
    Q = c + e
    alpha_word = endpoint_alpha_low_path(c, t)
    if alpha_word is None:
        raise ValueError((c, t, "Cattell endpoint-alpha exception"))
    low_size = (c + 1) // 2
    special = tuple(
        c + value
        if value < low_size
        else Q + special_shift_delta + c + value
        for value in alpha_word
    )
    middle_first = t + middle_root_delta
    middle_word = endpoint_graceful_path(e, middle_first)
    middle = tuple(2 * c + value for value in middle_word)
    return special, middle


def full_labeling(
    a: int,
    b: int,
    c: int,
    t: int,
    core_shift_delta: int = 0,
    special_shift_delta: int = 0,
    middle_root_delta: int = 0,
):
    e = c + t
    Q = c + e
    core = shifted_core(walecki_panpa_core(a, b, c), Q, core_shift_delta)
    outer = complement_arms(c, t, special_shift_delta, middle_root_delta)
    return core + outer


def allowed(c: int, t: int) -> bool:
    return (
        0 <= t < (c + 1) // 2
        and not (c % 4 == 1 and t == (c - 1) // 4)
    )


def main() -> None:
    construction_instances = 0
    interval_rows = 0
    for c in range(3, 15):
        h, k = (c + 1) // 2, c // 2
        for a in range(2, c + 1):
            for b in range(a, c + 1):
                if (a, b) == (2, 2) or a // 2 + b // 2 != c - 1:
                    continue
                for t in range(h):
                    word = endpoint_alpha_low_path(c, t)
                    assert (word is not None) == allowed(c, t)
                    if not allowed(c, t):
                        continue
                    arms = full_labeling(a, b, c, t)
                    assert is_hub_zero_graceful(arms)
                    assert tuple(map(len, arms)) == (a, b, c, c, c + t)
                    construction_instances += 1

        for d in range(c, c + 4):
            for e in range(d, d + 4):
                Q = d + e
                O = set(range(c, c + h))
                E = set(range(2 * c - k, 2 * c))
                labels = O | set(range(2 * c, Q + c)) | {Q + x for x in E}
                differences = set(range(1, Q - c + 1)) | set(range(Q, Q + c))
                assert len(labels) == Q and len(differences) == Q
                interval_rows += 1

    # Exact small confirmations of the source's low-endpoint exception.
    exception_rejections = 0
    for c, t in ((5, 1), (9, 2), (13, 3)):
        assert endpoint_alpha_low_path(c, t) is None
        exception_rejections += 1

    # Deliberate one-unit corruptions of each independent shift/root seam.
    mutation_rejections = 0
    witness = (3, 4, 4, 1)
    assert is_hub_zero_graceful(full_labeling(*witness))
    for keyword in (
        {"core_shift_delta": -1},
        {"special_shift_delta": -1},
        {"middle_root_delta": -1},
    ):
        assert not is_hub_zero_graceful(full_labeling(*witness, **keyword))
        mutation_rejections += 1

    print(
        "PASS "
        f"construction_instances={construction_instances} "
        f"interval_rows={interval_rows} "
        f"exception_rejections={exception_rejections} "
        f"mutation_rejections={mutation_rejections}"
    )


if __name__ == "__main__":
    main()
