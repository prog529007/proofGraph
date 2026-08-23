"""Primary executable semantics for complete two-colour Ramsey instances."""

from __future__ import annotations

from itertools import combinations

from .errors import RamseySafetyLimitError, RamseySchemaError
from .models import (
    BLUE,
    K6CoverageCertificate,
    MonochromaticTriangleWitness,
    R33_ASSIGNMENT_COUNT,
    R33_VERTEX_COUNT,
    RED,
    CompleteTwoColoring,
)


MAX_ASSIGNMENT_ENUMERATION_VERTICES = 6


def complete_edges(vertex_count: int) -> tuple[tuple[int, int], ...]:
    if type(vertex_count) is not int or vertex_count < 0:
        raise RamseySchemaError("vertex_count must be a nonnegative integer")
    return tuple(combinations(range(vertex_count), 2))


def complete_triangles(vertex_count: int) -> tuple[tuple[int, int, int], ...]:
    if type(vertex_count) is not int or vertex_count < 0:
        raise RamseySchemaError("vertex_count must be a nonnegative integer")
    return tuple(combinations(range(vertex_count), 3))


def edge_count(vertex_count: int) -> int:
    if type(vertex_count) is not int or vertex_count < 0:
        raise RamseySchemaError("vertex_count must be a nonnegative integer")
    return vertex_count * (vertex_count - 1) // 2


def assignment_count(vertex_count: int) -> int:
    """Return the colouring count, guarded against accidental huge enumeration."""

    if type(vertex_count) is not int or vertex_count < 0:
        raise RamseySchemaError("vertex_count must be a nonnegative integer")
    if vertex_count > MAX_ASSIGNMENT_ENUMERATION_VERTICES:
        raise RamseySafetyLimitError(
            "assignment enumeration is capped at 6 vertices"
        )
    return 1 << edge_count(vertex_count)


def coloring_from_assignment_code(
    vertex_count: int, assignment_code: int
) -> CompleteTwoColoring:
    """Decode LSB-first red bits in lexicographic edge order."""

    total = assignment_count(vertex_count)
    if (
        type(assignment_code) is not int
        or assignment_code < 0
        or assignment_code >= total
    ):
        raise RamseySchemaError(
            f"assignment_code must be an integer in [0, {total})"
        )
    edges = complete_edges(vertex_count)
    red_edges = tuple(
        edge for index, edge in enumerate(edges) if assignment_code & (1 << index)
    )
    return CompleteTwoColoring(vertex_count=vertex_count, red_edges=red_edges)


def assignment_code_from_coloring(coloring: CompleteTwoColoring) -> int:
    if coloring.vertex_count > MAX_ASSIGNMENT_ENUMERATION_VERTICES:
        raise RamseySafetyLimitError(
            "assignment encoding is capped at 6 vertices"
        )
    red = set(coloring.red_edges)
    result = 0
    for index, edge in enumerate(complete_edges(coloring.vertex_count)):
        if edge in red:
            result |= 1 << index
    return result


def red_bits(coloring: CompleteTwoColoring) -> str:
    red = set(coloring.red_edges)
    return "".join(
        "1" if edge in red else "0" for edge in complete_edges(coloring.vertex_count)
    )


def coloring_from_red_bits(
    vertex_count: int, bits: str
) -> CompleteTwoColoring:
    """Decode upper-triangle bits with an explicit vertex-count binding."""

    if type(vertex_count) is not int or vertex_count < 0:
        raise RamseySchemaError("vertex_count must be a nonnegative integer")
    if type(bits) is not str or any(bit not in "01" for bit in bits):
        raise RamseySchemaError("red bits must be a bit string")
    if edge_count(vertex_count) != len(bits):
        raise RamseySchemaError(
            "red bit-string length does not match the explicit vertex count"
        )
    red_edges = tuple(
        edge
        for edge, bit in zip(complete_edges(vertex_count), bits, strict=True)
        if bit == "1"
    )
    return CompleteTwoColoring(vertex_count=vertex_count, red_edges=red_edges)


def triangle_is_monochromatic(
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
    triangle_edges = ((left, middle), (left, right), (middle, right))
    red = set(coloring.red_edges)
    if color == RED:
        return all(edge in red for edge in triangle_edges)
    return all(edge not in red for edge in triangle_edges)


def witness_code(
    vertex_count: int, vertices: tuple[int, int, int], color: str
) -> int:
    """Encode red as ``2*i`` and blue as ``2*i+1`` in lex triangle order."""

    if color not in (RED, BLUE):
        raise RamseySchemaError("color must be 'red' or 'blue'")
    try:
        triangle_index = complete_triangles(vertex_count).index(vertices)
    except ValueError as exc:
        raise RamseySchemaError("vertices are not a triangle of this complete graph") from exc
    return 2 * triangle_index + (1 if color == BLUE else 0)


def decode_witness_code(
    vertex_count: int, code: int
) -> tuple[tuple[int, int, int], str]:
    triangles = complete_triangles(vertex_count)
    if type(code) is not int or code < 0 or code >= 2 * len(triangles):
        raise RamseySchemaError("witness code is out of range")
    return triangles[code // 2], BLUE if code % 2 else RED


def _k6_triangle_assignment_masks() -> tuple[int, ...]:
    """Encode each lexicographic K6 triangle in the assignment bit order."""

    edge_indexes = {
        edge: index
        for index, edge in enumerate(complete_edges(R33_VERTEX_COUNT))
    }
    return tuple(
        (1 << edge_indexes[(left, middle)])
        | (1 << edge_indexes[(left, right)])
        | (1 << edge_indexes[(middle, right)])
        for left, middle, right in complete_triangles(R33_VERTEX_COUNT)
    )


_K6_TRIANGLE_ASSIGNMENT_MASKS = _k6_triangle_assignment_masks()


def _least_k6_witness_code(assignment: int) -> int | None:
    for triangle_index, mask in enumerate(_K6_TRIANGLE_ASSIGNMENT_MASKS):
        marked = assignment & mask
        if marked == mask:
            return 2 * triangle_index
        if marked == 0:
            return 2 * triangle_index + 1
    return None


def _k6_witness_is_monochromatic(assignment: int, code: int) -> bool:
    mask = _K6_TRIANGLE_ASSIGNMENT_MASKS[code // 2]
    marked = assignment & mask
    return marked == 0 if code % 2 else marked == mask


def monochromatic_witness_codes(coloring: CompleteTwoColoring) -> tuple[int, ...]:
    result: list[int] = []
    for triangle_index, triangle in enumerate(
        complete_triangles(coloring.vertex_count)
    ):
        if triangle_is_monochromatic(coloring, triangle, RED):
            result.append(2 * triangle_index)
        if triangle_is_monochromatic(coloring, triangle, BLUE):
            result.append(2 * triangle_index + 1)
    return tuple(result)


def least_monochromatic_witness_code(
    coloring: CompleteTwoColoring,
) -> int | None:
    codes = monochromatic_witness_codes(coloring)
    return codes[0] if codes else None


def has_monochromatic_triangle(coloring: CompleteTwoColoring) -> bool:
    return least_monochromatic_witness_code(coloring) is not None


def make_least_triangle_witness(
    coloring: CompleteTwoColoring,
) -> MonochromaticTriangleWitness | None:
    code = least_monochromatic_witness_code(coloring)
    if code is None:
        return None
    vertices, color = decode_witness_code(coloring.vertex_count, code)
    return MonochromaticTriangleWitness(
        coloring_payload_digest=coloring.payload_digest,
        vertices=vertices,
        color=color,
    )


def verify_triangle_witness(
    coloring: CompleteTwoColoring,
    witness: MonochromaticTriangleWitness,
) -> bool:
    if type(coloring) is not CompleteTwoColoring:
        return False
    if type(witness) is not MonochromaticTriangleWitness:
        return False
    return (
        witness.coloring_payload_digest == coloring.payload_digest
        and triangle_is_monochromatic(coloring, witness.vertices, witness.color)
    )


def build_k6_coverage_certificate() -> K6CoverageCertificate:
    """Build the full replay table; this is generation, not trusted evidence."""

    entries: list[tuple[int, int]] = []
    for assignment in range(R33_ASSIGNMENT_COUNT):
        code = _least_k6_witness_code(assignment)
        if code is None:  # This assertion is replayed by the verifier below.
            raise AssertionError(
                f"K6 colouring {assignment} unexpectedly has no witness"
            )
        entries.append((assignment, code))
    return K6CoverageCertificate(entries=tuple(entries))


def verify_k6_coverage(certificate: K6CoverageCertificate) -> bool:
    """Replay exact ordered coverage and each *least* witness independently of search."""

    if type(certificate) is not K6CoverageCertificate:
        return False
    if len(certificate.entries) != R33_ASSIGNMENT_COUNT:
        return False
    for expected_assignment, entry in enumerate(certificate.entries):
        assignment, claimed_witness = entry
        if assignment != expected_assignment:
            return False
        if _least_k6_witness_code(assignment) != claimed_witness:
            return False
        if not _k6_witness_is_monochromatic(assignment, claimed_witness):
            return False
    return True


__all__ = [
    "MAX_ASSIGNMENT_ENUMERATION_VERTICES",
    "assignment_code_from_coloring",
    "assignment_count",
    "build_k6_coverage_certificate",
    "coloring_from_assignment_code",
    "coloring_from_red_bits",
    "complete_edges",
    "complete_triangles",
    "decode_witness_code",
    "edge_count",
    "has_monochromatic_triangle",
    "least_monochromatic_witness_code",
    "make_least_triangle_witness",
    "monochromatic_witness_codes",
    "red_bits",
    "triangle_is_monochromatic",
    "verify_k6_coverage",
    "verify_triangle_witness",
    "witness_code",
]
