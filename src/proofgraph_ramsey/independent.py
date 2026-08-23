"""Independent replay for the Ramsey calibration evidence.

This module intentionally imports only the strict Ramsey models/errors and the
Python standard library.  It does not call the primary semantics, CNF adapter,
or canonicalizer.
"""

from __future__ import annotations

import hashlib
from itertools import combinations, permutations
import json

from .errors import RamseySafetyLimitError
from .models import (
    BLUE,
    ColorCanonicalizationCertificate,
    CompleteTwoColoring,
    K6CoverageCertificate,
    MonochromaticTriangleWitness,
    R33_ASSIGNMENT_COUNT,
    RED,
)


_INDEPENDENT_CANONICALIZATION_CAP = 8


def _edges(vertex_count: int) -> tuple[tuple[int, int], ...]:
    return tuple(combinations(range(vertex_count), 2))


def _triangles(vertex_count: int) -> tuple[tuple[int, int, int], ...]:
    return tuple(combinations(range(vertex_count), 3))


def _digest_dict(value: dict[str, object]) -> str:
    payload = json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _coloring_dict(coloring: CompleteTwoColoring) -> dict[str, object]:
    return {
        "red_edges": [[left, right] for left, right in coloring.red_edges],
        "schema_version": coloring.schema_version,
        "vertex_count": coloring.vertex_count,
    }


def _coloring_digest(coloring: CompleteTwoColoring) -> str:
    return _digest_dict(_coloring_dict(coloring))


def _edge_is_red(
    red_edges: set[tuple[int, int]], left: int, right: int
) -> bool:
    return (min(left, right), max(left, right)) in red_edges


def independent_triangle_is_monochromatic(
    coloring: CompleteTwoColoring,
    vertices: tuple[int, int, int],
    color: str,
) -> bool:
    if type(coloring) is not CompleteTwoColoring:
        return False
    if type(vertices) is not tuple or len(vertices) != 3:
        return False
    if any(type(vertex) is not int for vertex in vertices):
        return False
    if not (0 <= vertices[0] < vertices[1] < vertices[2] < coloring.vertex_count):
        return False
    if color not in (RED, BLUE):
        return False
    left, middle, right = vertices
    red_edges = set(coloring.red_edges)
    states = (
        _edge_is_red(red_edges, left, middle),
        _edge_is_red(red_edges, left, right),
        _edge_is_red(red_edges, middle, right),
    )
    return all(states) if color == RED else not any(states)


def independent_monochromatic_witness_codes(
    coloring: CompleteTwoColoring,
) -> tuple[int, ...]:
    result: list[int] = []
    for triangle_index, triangle in enumerate(_triangles(coloring.vertex_count)):
        if independent_triangle_is_monochromatic(coloring, triangle, RED):
            result.append(2 * triangle_index)
        if independent_triangle_is_monochromatic(coloring, triangle, BLUE):
            result.append(2 * triangle_index + 1)
    return tuple(result)


def independent_least_monochromatic_witness_code(
    coloring: CompleteTwoColoring,
) -> int | None:
    codes = independent_monochromatic_witness_codes(coloring)
    return codes[0] if codes else None


def independent_has_monochromatic_triangle(
    coloring: CompleteTwoColoring,
) -> bool:
    if type(coloring) is not CompleteTwoColoring:
        return False
    return independent_least_monochromatic_witness_code(coloring) is not None


def independent_verify_triangle_witness(
    coloring: CompleteTwoColoring,
    witness: MonochromaticTriangleWitness,
) -> bool:
    if type(coloring) is not CompleteTwoColoring:
        return False
    if type(witness) is not MonochromaticTriangleWitness:
        return False
    return (
        witness.coloring_payload_digest == _coloring_digest(coloring)
        and independent_triangle_is_monochromatic(
            coloring, witness.vertices, witness.color
        )
    )


def _independent_k6_triangle_masks() -> tuple[int, ...]:
    """Derive K6 masks without the primary edge or triangle generators."""

    edge_indexes: dict[tuple[int, int], int] = {}
    edge_index = 0
    for left in range(6):
        for right in range(left + 1, 6):
            edge_indexes[(left, right)] = edge_index
            edge_index += 1

    masks: list[int] = []
    for left in range(6):
        for middle in range(left + 1, 6):
            for right in range(middle + 1, 6):
                masks.append(
                    (1 << edge_indexes[(left, middle)])
                    | (1 << edge_indexes[(left, right)])
                    | (1 << edge_indexes[(middle, right)])
                )
    return tuple(masks)


_INDEPENDENT_K6_TRIANGLE_MASKS = _independent_k6_triangle_masks()


def _independent_least_k6_witness_code(assignment: int) -> int | None:
    for triangle_index, mask in enumerate(_INDEPENDENT_K6_TRIANGLE_MASKS):
        marked = assignment & mask
        if marked == mask:
            return 2 * triangle_index
        if marked == 0:
            return 2 * triangle_index + 1
    return None


def _independent_k6_witness_is_monochromatic(
    assignment: int, witness_code: int
) -> bool:
    mask = _INDEPENDENT_K6_TRIANGLE_MASKS[witness_code // 2]
    marked = assignment & mask
    return marked == 0 if witness_code % 2 else marked == mask


def independent_verify_k6_coverage(certificate: K6CoverageCertificate) -> bool:
    """Regenerate all 2^15 colourings and their least witnesses."""

    if type(certificate) is not K6CoverageCertificate:
        return False
    if len(certificate.entries) != R33_ASSIGNMENT_COUNT:
        return False
    for expected_assignment, entry in enumerate(certificate.entries):
        assignment, witness_code = entry
        if assignment != expected_assignment:
            return False
        if _independent_least_k6_witness_code(assignment) != witness_code:
            return False
        if not _independent_k6_witness_is_monochromatic(
            assignment, witness_code
        ):
            return False
    return True


def _relabel_mask(
    coloring: CompleteTwoColoring,
    old_to_new: tuple[int, ...],
    *,
    losing_mask: int | None = None,
) -> int:
    """Encode a relabeling via the closed-form upper-triangle slot index."""

    vertex_count = coloring.vertex_count
    edge_count = vertex_count * (vertex_count - 1) // 2
    result = 0
    for source_left, source_right in coloring.red_edges:
        left = old_to_new[source_left]
        right = old_to_new[source_right]
        if left > right:
            left, right = right, left
        preceding_slots = left * (2 * vertex_count - left - 1) // 2
        slot = preceding_slots + right - left - 1
        result |= 1 << (edge_count - slot - 1)
        # Every remaining operation only adds a nonnegative power of two.
        if losing_mask is not None and result > losing_mask:
            break
    return result


def _fixed_width_bits(mask: int, width: int) -> str:
    return "" if width == 0 else f"{mask:0{width}b}"


def _digest_coloring_bits(bits: str, vertex_count: int) -> str:
    red_edges = [
        [left, right]
        for (left, right), bit in zip(_edges(vertex_count), bits, strict=True)
        if bit == "1"
    ]
    return _digest_dict(
        {
            "red_edges": red_edges,
            "schema_version": 1,
            "vertex_count": vertex_count,
        }
    )


def independent_verify_canonicalization(
    source: CompleteTwoColoring,
    certificate: ColorCanonicalizationCertificate,
) -> bool:
    if type(source) is not CompleteTwoColoring:
        return False
    if type(certificate) is not ColorCanonicalizationCertificate:
        return False
    if source.vertex_count > _INDEPENDENT_CANONICALIZATION_CAP:
        raise RamseySafetyLimitError(
            "independent colour canonicalization is capped at 8 vertices"
        )
    if certificate.source_payload_digest != _coloring_digest(source):
        return False
    if len(certificate.old_to_new) != source.vertex_count:
        return False
    edge_count = source.vertex_count * (source.vertex_count - 1) // 2
    mapped_bits = _fixed_width_bits(
        _relabel_mask(source, certificate.old_to_new), edge_count
    )
    if mapped_bits != certificate.canonical_red_bits:
        return False
    best_mask: int | None = None
    best_permutation: tuple[int, ...] | None = None
    for permutation in permutations(range(source.vertex_count)):
        candidate_mask = _relabel_mask(
            source, permutation, losing_mask=best_mask
        )
        if best_mask is None or candidate_mask < best_mask:
            best_mask = candidate_mask
            best_permutation = permutation
    assert best_mask is not None and best_permutation is not None
    best_bits = _fixed_width_bits(best_mask, edge_count)
    return (
        certificate.canonical_red_bits == best_bits
        and certificate.old_to_new == best_permutation
        and certificate.canonical_payload_digest
        == _digest_coloring_bits(best_bits, source.vertex_count)
    )


__all__ = [
    "independent_has_monochromatic_triangle",
    "independent_least_monochromatic_witness_code",
    "independent_monochromatic_witness_codes",
    "independent_triangle_is_monochromatic",
    "independent_verify_canonicalization",
    "independent_verify_k6_coverage",
    "independent_verify_triangle_witness",
]
