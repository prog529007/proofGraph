"""Deterministic lower- and upper-bound fixtures for :math:`R(3,3)=6`."""

from __future__ import annotations

from dataclasses import dataclass

from .cnf import (
    assignment_satisfies_cnf,
    coloring_satisfies_cnf,
    encode_triangle_avoidance_cnf,
    verify_k6_coverage_against_cnf,
)
from .independent import (
    independent_has_monochromatic_triangle,
    independent_verify_k6_coverage,
)
from .models import CompleteTwoColoring, K6CoverageCertificate
from .errors import RamseySchemaError
from .semantics import (
    assignment_count,
    build_k6_coverage_certificate,
    coloring_from_assignment_code,
    has_monochromatic_triangle,
    verify_k6_coverage,
)


def k5_cycle_coloring() -> CompleteTwoColoring:
    """Return the red C5 / blue complement C5 lower-bound colouring."""

    return CompleteTwoColoring(
        vertex_count=5,
        red_edges=((0, 1), (0, 4), (1, 2), (2, 3), (3, 4)),
    )


def count_triangle_avoiding_colorings(vertex_count: int) -> int:
    formula = encode_triangle_avoidance_cnf(vertex_count)
    return sum(
        assignment_satisfies_cnf(formula, assignment)
        for assignment in range(assignment_count(vertex_count))
    )


@dataclass(frozen=True, slots=True)
class R33CalibrationEvidence:
    """In-memory conjunction; acceptance still replays both components."""

    k5_lower_bound_coloring: CompleteTwoColoring
    k6_upper_bound_coverage: K6CoverageCertificate

    def __post_init__(self) -> None:
        if type(self.k5_lower_bound_coloring) is not CompleteTwoColoring:
            raise RamseySchemaError(
                "R33CalibrationEvidence.k5_lower_bound_coloring has the wrong type"
            )
        if type(self.k6_upper_bound_coverage) is not K6CoverageCertificate:
            raise RamseySchemaError(
                "R33CalibrationEvidence.k6_upper_bound_coverage has the wrong type"
            )


def build_r33_calibration_evidence() -> R33CalibrationEvidence:
    return R33CalibrationEvidence(
        k5_lower_bound_coloring=k5_cycle_coloring(),
        k6_upper_bound_coverage=build_k6_coverage_certificate(),
    )


def verify_r33_calibration(evidence: R33CalibrationEvidence) -> bool:
    """Accept the conjunction only after primary and independent replay."""

    if type(evidence) is not R33CalibrationEvidence:
        return False
    lower = evidence.k5_lower_bound_coloring
    if lower.vertex_count != 5:
        return False
    if has_monochromatic_triangle(lower):
        return False
    if independent_has_monochromatic_triangle(lower):
        return False
    if not coloring_satisfies_cnf(encode_triangle_avoidance_cnf(5), lower):
        return False
    upper = evidence.k6_upper_bound_coverage
    return (
        verify_k6_coverage(upper)
        and verify_k6_coverage_against_cnf(upper)
        and independent_verify_k6_coverage(upper)
    )


def enumerate_triangle_avoiding_colorings(
    vertex_count: int,
) -> tuple[CompleteTwoColoring, ...]:
    """Bounded calibration helper, never an UNSAT certificate by itself."""

    return tuple(
        coloring_from_assignment_code(vertex_count, assignment)
        for assignment in range(assignment_count(vertex_count))
        if not has_monochromatic_triangle(
            coloring_from_assignment_code(vertex_count, assignment)
        )
    )


__all__ = [
    "R33CalibrationEvidence",
    "build_r33_calibration_evidence",
    "count_triangle_avoiding_colorings",
    "enumerate_triangle_avoiding_colorings",
    "k5_cycle_coloring",
    "verify_r33_calibration",
]
