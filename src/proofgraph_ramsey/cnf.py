"""Exact CNF adapter for avoiding monochromatic triangles."""

from __future__ import annotations

from dataclasses import dataclass

from proofgraph.canonical import sha256_digest

from .errors import RamseySafetyLimitError, RamseySchemaError
from .models import (
    CompleteTwoColoring,
    K6CoverageCertificate,
    R33_ASSIGNMENT_COUNT,
    R33_VERTEX_COUNT,
)
from .semantics import (
    assignment_code_from_coloring,
    complete_edges,
    complete_triangles,
    edge_count,
)


MAX_CNF_VERTICES = 12


def _expected_clauses(vertex_count: int) -> tuple[tuple[int, int, int], ...]:
    edges = complete_edges(vertex_count)
    edge_variable = {edge: index + 1 for index, edge in enumerate(edges)}
    result: list[tuple[int, int, int]] = []
    for left, middle, right in complete_triangles(vertex_count):
        variables = (
            edge_variable[(left, middle)],
            edge_variable[(left, right)],
            edge_variable[(middle, right)],
        )
        result.append(tuple(-variable for variable in variables))
        result.append(variables)
    return tuple(result)


@dataclass(frozen=True, slots=True)
class RamseyAvoidanceCNF:
    """DIMACS-shaped clauses; positive variables mean red edges."""

    vertex_count: int
    variable_edges: tuple[tuple[int, int], ...]
    clauses: tuple[tuple[int, int, int], ...]

    def __post_init__(self) -> None:
        if type(self.vertex_count) is not int or self.vertex_count < 0:
            raise RamseySchemaError("RamseyAvoidanceCNF.vertex_count is invalid")
        if self.vertex_count > MAX_CNF_VERTICES:
            raise RamseySafetyLimitError("Ramsey CNF encoding is capped at 12 vertices")
        if self.variable_edges != complete_edges(self.vertex_count):
            raise RamseySchemaError(
                "RamseyAvoidanceCNF.variable_edges must use exact lexicographic order"
            )
        variable_count = len(self.variable_edges)
        for clause in self.clauses:
            if type(clause) is not tuple or len(clause) != 3:
                raise RamseySchemaError("RamseyAvoidanceCNF clauses must be triples")
            for literal in clause:
                if (
                    type(literal) is not int
                    or literal == 0
                    or abs(literal) > variable_count
                ):
                    raise RamseySchemaError("RamseyAvoidanceCNF literal is invalid")
        if self.clauses != _expected_clauses(self.vertex_count):
            raise RamseySchemaError(
                "RamseyAvoidanceCNF.clauses must equal the exact deterministic Ramsey encoding"
            )

    @property
    def variable_count(self) -> int:
        return len(self.variable_edges)

    def to_dimacs_bytes(self) -> bytes:
        """Return one canonical DIMACS representation with a final newline."""

        lines = [f"p cnf {self.variable_count} {len(self.clauses)}"]
        lines.extend(" ".join(map(str, clause)) + " 0" for clause in self.clauses)
        return ("\n".join(lines) + "\n").encode("ascii")

    @property
    def dimacs_digest(self) -> str:
        return sha256_digest(self.to_dimacs_bytes())


def encode_triangle_avoidance_cnf(vertex_count: int) -> RamseyAvoidanceCNF:
    if type(vertex_count) is not int or vertex_count < 0:
        raise RamseySchemaError("vertex_count must be a nonnegative integer")
    if vertex_count > MAX_CNF_VERTICES:
        raise RamseySafetyLimitError("Ramsey CNF encoding is capped at 12 vertices")
    edges = complete_edges(vertex_count)
    return RamseyAvoidanceCNF(
        vertex_count=vertex_count,
        variable_edges=edges,
        clauses=_expected_clauses(vertex_count),
    )


def verify_canonical_dimacs(vertex_count: int, payload: bytes) -> bool:
    """Bind a persisted CNF byte stream to the regenerated exact adapter output."""

    if type(payload) is not bytes:
        return False
    try:
        expected = encode_triangle_avoidance_cnf(vertex_count).to_dimacs_bytes()
    except (RamseySchemaError, RamseySafetyLimitError):
        return False
    return payload == expected


def assignment_satisfies_cnf(
    formula: RamseyAvoidanceCNF, assignment_code: int
) -> bool:
    if type(formula) is not RamseyAvoidanceCNF:
        return False
    total = 1 << formula.variable_count
    if (
        type(assignment_code) is not int
        or assignment_code < 0
        or assignment_code >= total
    ):
        raise RamseySchemaError(
            f"assignment_code must be an integer in [0, {total})"
        )
    return least_falsified_clause_index(formula, assignment_code) is None


def least_falsified_clause_index(
    formula: RamseyAvoidanceCNF, assignment_code: int
) -> int | None:
    """Return the first false clause in exact encoded order, if one exists."""

    if type(formula) is not RamseyAvoidanceCNF:
        return None
    total = 1 << formula.variable_count
    if (
        type(assignment_code) is not int
        or assignment_code < 0
        or assignment_code >= total
    ):
        raise RamseySchemaError(
            f"assignment_code must be an integer in [0, {total})"
        )
    for clause_index, clause in enumerate(formula.clauses):
        satisfied = False
        for literal in clause:
            value = bool(assignment_code & (1 << (abs(literal) - 1)))
            if (literal > 0 and value) or (literal < 0 and not value):
                satisfied = True
                break
        if not satisfied:
            return clause_index
    return None


def verify_k6_coverage_against_cnf(
    certificate: K6CoverageCertificate,
) -> bool:
    """Replay the table as a complete truth-table UNSAT certificate for the CNF."""

    if type(certificate) is not K6CoverageCertificate:
        return False
    if len(certificate.entries) != R33_ASSIGNMENT_COUNT:
        return False
    formula = encode_triangle_avoidance_cnf(R33_VERTEX_COUNT)
    for expected_assignment, (assignment, witness_code) in enumerate(
        certificate.entries
    ):
        if assignment != expected_assignment:
            return False
        # The witness-code convention deliberately equals the exact clause
        # index: red triangle -> negative clause (even); blue -> positive (odd).
        if least_falsified_clause_index(formula, assignment) != witness_code:
            return False
    return True


def coloring_satisfies_cnf(
    formula: RamseyAvoidanceCNF, coloring: CompleteTwoColoring
) -> bool:
    if type(formula) is not RamseyAvoidanceCNF:
        return False
    if type(coloring) is not CompleteTwoColoring:
        return False
    if formula.vertex_count != coloring.vertex_count:
        return False
    if edge_count(coloring.vertex_count) != formula.variable_count:
        return False
    return assignment_satisfies_cnf(
        formula, assignment_code_from_coloring(coloring)
    )


__all__ = [
    "MAX_CNF_VERTICES",
    "RamseyAvoidanceCNF",
    "assignment_satisfies_cnf",
    "coloring_satisfies_cnf",
    "encode_triangle_avoidance_cnf",
    "least_falsified_clause_index",
    "verify_k6_coverage_against_cnf",
    "verify_canonical_dimacs",
]
