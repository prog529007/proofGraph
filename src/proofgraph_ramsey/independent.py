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


def _coloring_from_assignment(assignment: int) -> CompleteTwoColoring:
    edges = _edges(6)
    return CompleteTwoColoring(
        vertex_count=6,
        red_edges=tuple(
            edge for index, edge in enumerate(edges) if assignment & (1 << index)
        ),
    )


def independent_verify_k6_coverage(certificate: K6CoverageCertificate) -> bool:
    """Regenerate all 2^15 colourings and their least witnesses."""

    if type(certificate) is not K6CoverageCertificate:
        return False
    if len(certificate.entries) != R33_ASSIGNMENT_COUNT:
        return False
    triangles = _triangles(6)
    for expected_assignment, entry in enumerate(certificate.entries):
        assignment, witness_code = entry
        if assignment != expected_assignment:
            return False
        coloring = _coloring_from_assignment(assignment)
        if independent_least_monochromatic_witness_code(coloring) != witness_code:
            return False
        triangle = triangles[witness_code // 2]
        color = BLUE if witness_code % 2 else RED
        if not independent_triangle_is_monochromatic(coloring, triangle, color):
            return False
    return True


def _relabel_bits(
    coloring: CompleteTwoColoring, old_to_new: tuple[int, ...]
) -> str:
    transformed_red = {
        (min(old_to_new[left], old_to_new[right]), max(old_to_new[left], old_to_new[right]))
        for left, right in coloring.red_edges
    }
    return "".join(
        "1" if edge in transformed_red else "0"
        for edge in _edges(coloring.vertex_count)
    )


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
    mapped_bits = _relabel_bits(source, certificate.old_to_new)
    if mapped_bits != certificate.canonical_red_bits:
        return False
    best_bits: str | None = None
    best_permutation: tuple[int, ...] | None = None
    for permutation in permutations(range(source.vertex_count)):
        bits = _relabel_bits(source, permutation)
        if best_bits is None or bits < best_bits:
            best_bits = bits
            best_permutation = permutation
    assert best_bits is not None and best_permutation is not None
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
