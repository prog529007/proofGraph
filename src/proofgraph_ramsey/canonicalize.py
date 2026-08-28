"""Bounded, colour-preserving canonicalization for complete two-colourings."""

from __future__ import annotations

from itertools import permutations

from .errors import RamseySafetyLimitError
from .models import ColorCanonicalizationCertificate, CompleteTwoColoring
from .semantics import coloring_from_red_bits, complete_edges, red_bits


MAX_CANONICALIZATION_VERTICES = 8


def _upper_triangle_bit_weights(
    vertex_count: int,
) -> tuple[tuple[int, ...], ...]:
    """Return big-endian bit weights for lexicographically ordered edges."""

    edge_total = vertex_count * (vertex_count - 1) // 2
    rows = [[0] * vertex_count for _ in range(vertex_count)]
    weight = 1 << (edge_total - 1) if edge_total else 0
    for left in range(vertex_count):
        for right in range(left + 1, vertex_count):
            rows[left][right] = weight
            weight >>= 1
    return tuple(tuple(row) for row in rows)


_BIT_WEIGHTS_BY_VERTEX_COUNT = tuple(
    _upper_triangle_bit_weights(vertex_count)
    for vertex_count in range(MAX_CANONICALIZATION_VERTICES + 1)
)


def relabel_coloring(
    coloring: CompleteTwoColoring, old_to_new: tuple[int, ...]
) -> CompleteTwoColoring:
    if (
        type(old_to_new) is not tuple
        or tuple(sorted(old_to_new)) != tuple(range(coloring.vertex_count))
        or any(type(value) is not int for value in old_to_new)
    ):
        raise ValueError("old_to_new must be a permutation of the colouring vertices")
    transformed = tuple(
        sorted(
            (min(old_to_new[left], old_to_new[right]), max(old_to_new[left], old_to_new[right]))
            for left, right in coloring.red_edges
        )
    )
    return CompleteTwoColoring(
        vertex_count=coloring.vertex_count,
        red_edges=transformed,
    )


def canonicalize_coloring(
    coloring: CompleteTwoColoring,
) -> tuple[CompleteTwoColoring, ColorCanonicalizationCertificate]:
    """Minimize red upper-triangle bits over vertex permutations only.

    Global colour complementation is deliberately absent.  Permutations are
    visited lexicographically, so the first minimizer is the unique certificate
    mapping selected when a colouring has automorphisms.
    """

    if coloring.vertex_count > MAX_CANONICALIZATION_VERTICES:
        raise RamseySafetyLimitError(
            "colour canonicalization is capped at 8 vertices"
        )
    edge_total = coloring.vertex_count * (coloring.vertex_count - 1) // 2
    bit_weights = _BIT_WEIGHTS_BY_VERTEX_COUNT[coloring.vertex_count]
    best_mask: int | None = None
    best_permutation: tuple[int, ...] | None = None
    for permutation in permutations(range(coloring.vertex_count)):
        candidate_mask = 0
        for source_left, source_right in coloring.red_edges:
            target_left = permutation[source_left]
            target_right = permutation[source_right]
            if target_left > target_right:
                target_left, target_right = target_right, target_left
            candidate_mask |= bit_weights[target_left][target_right]
            # Adding further set bits can only increase this unsigned mask.
            if best_mask is not None and candidate_mask > best_mask:
                break
        # Fixed-width binary strings and their unsigned integer values have
        # the same order.  Permutations are generated lexicographically and
        # ties deliberately do not replace the first minimizer.
        if best_mask is None or candidate_mask < best_mask:
            best_mask = candidate_mask
            best_permutation = permutation
    # itertools.permutations has one empty permutation at n=0.
    assert best_mask is not None and best_permutation is not None
    best_bits = "" if edge_total == 0 else f"{best_mask:0{edge_total}b}"
    canonical = coloring_from_red_bits(coloring.vertex_count, best_bits)
    certificate = ColorCanonicalizationCertificate(
        source_payload_digest=coloring.payload_digest,
        canonical_payload_digest=canonical.payload_digest,
        old_to_new=best_permutation,
        canonical_red_bits=best_bits,
    )
    return canonical, certificate


def verify_canonicalization_certificate(
    source: CompleteTwoColoring,
    certificate: ColorCanonicalizationCertificate,
) -> bool:
    if type(source) is not CompleteTwoColoring:
        return False
    if type(certificate) is not ColorCanonicalizationCertificate:
        return False
    if certificate.source_payload_digest != source.payload_digest:
        return False
    if len(certificate.old_to_new) != source.vertex_count:
        return False
    if source.vertex_count > MAX_CANONICALIZATION_VERTICES:
        raise RamseySafetyLimitError(
            "colour canonicalization is capped at 8 vertices"
        )
    mapped = relabel_coloring(source, certificate.old_to_new)
    if red_bits(mapped) != certificate.canonical_red_bits:
        return False
    canonical = coloring_from_red_bits(
        source.vertex_count, certificate.canonical_red_bits
    )
    if canonical.payload_digest != certificate.canonical_payload_digest:
        return False
    expected, expected_certificate = canonicalize_coloring(source)
    return (
        expected.payload_digest == certificate.canonical_payload_digest
        and expected_certificate.old_to_new == certificate.old_to_new
        and expected_certificate.canonical_red_bits == certificate.canonical_red_bits
    )


def canonical_bits_under_permutation(
    coloring: CompleteTwoColoring, old_to_new: tuple[int, ...]
) -> str:
    """Small public helper used by adversarial certificate tests."""

    # Touching complete_edges keeps the bit-order contract explicit here.
    complete_edges(coloring.vertex_count)
    return red_bits(relabel_coloring(coloring, old_to_new))


__all__ = [
    "MAX_CANONICALIZATION_VERTICES",
    "canonical_bits_under_permutation",
    "canonicalize_coloring",
    "relabel_coloring",
    "verify_canonicalization_certificate",
]
