"""Independent replay of R33 assignment and decision-tree certificates.

Only the strict proof models and Python standard library are imported.  CNF
generation, DIMACS hashing, clause evaluation, and tree traversal are repeated
here rather than delegated to the primary adapter.
"""

from __future__ import annotations

import hashlib
from itertools import combinations

from .refutation_models import (
    MAX_REFUTATION_NODES,
    R33_ASSIGNMENT_ALGORITHM,
    R33_CNF_ENCODING,
    R33_REFUTATION_ALGORITHM,
    R33_VARIABLE_ENCODING,
    FalsifiedClauseLeaf,
    R33RefutationCertificate,
    RamseyAssignmentCertificate,
    SplitNode,
)


def _assignment_shape_is_valid(
    certificate: RamseyAssignmentCertificate,
) -> bool:
    if type(certificate) is not RamseyAssignmentCertificate:
        return False
    if type(certificate.schema_version) is not int or certificate.schema_version != 1:
        return False
    if type(certificate.vertex_count) is not int:
        return False
    if certificate.vertex_count not in (5, 6):
        return False
    if type(certificate.formula_dimacs_digest) is not str:
        return False
    if type(certificate.assignment_code) is not int:
        return False
    variable_count = certificate.vertex_count * (certificate.vertex_count - 1) // 2
    if not 0 <= certificate.assignment_code < 1 << variable_count:
        return False
    return (
        type(certificate.cnf_encoding) is str
        and certificate.cnf_encoding == R33_CNF_ENCODING
        and type(certificate.variable_encoding) is str
        and certificate.variable_encoding == R33_VARIABLE_ENCODING
        and type(certificate.algorithm) is str
        and certificate.algorithm == R33_ASSIGNMENT_ALGORITHM
    )


def _refutation_shape_is_valid(
    certificate: R33RefutationCertificate,
) -> bool:
    if type(certificate) is not R33RefutationCertificate:
        return False
    if type(certificate.schema_version) is not int or certificate.schema_version != 1:
        return False
    if type(certificate.vertex_count) is not int or certificate.vertex_count != 6:
        return False
    if type(certificate.formula_dimacs_digest) is not str:
        return False
    if type(certificate.root_node) is not int or certificate.root_node != 0:
        return False
    if type(certificate.nodes) is not tuple:
        return False
    if not 0 < len(certificate.nodes) <= MAX_REFUTATION_NODES:
        return False
    if not (
        type(certificate.cnf_encoding) is str
        and certificate.cnf_encoding == R33_CNF_ENCODING
        and type(certificate.variable_encoding) is str
        and certificate.variable_encoding == R33_VARIABLE_ENCODING
        and type(certificate.algorithm) is str
        and certificate.algorithm == R33_REFUTATION_ALGORITHM
    ):
        return False
    for node in certificate.nodes:
        if type(node) is FalsifiedClauseLeaf:
            if type(node.clause_index) is not int or node.clause_index < 0:
                return False
        elif type(node) is SplitNode:
            if type(node.variable) is not int or node.variable < 1:
                return False
            if type(node.false_child) is not int or node.false_child < 0:
                return False
            if type(node.true_child) is not int or node.true_child < 0:
                return False
        else:
            return False
    return True


def _regenerate_formula(
    vertex_count: int,
) -> tuple[int, tuple[tuple[int, int, int], ...], str]:
    edges = tuple(combinations(range(vertex_count), 2))
    edge_variables = {edge: index + 1 for index, edge in enumerate(edges)}
    clauses: list[tuple[int, int, int]] = []
    for left, middle, right in combinations(range(vertex_count), 3):
        variables = (
            edge_variables[(left, middle)],
            edge_variables[(left, right)],
            edge_variables[(middle, right)],
        )
        clauses.append(tuple(-variable for variable in variables))
        clauses.append(variables)
    lines = [f"p cnf {len(edges)} {len(clauses)}"]
    lines.extend(" ".join(str(literal) for literal in clause) + " 0" for clause in clauses)
    dimacs = ("\n".join(lines) + "\n").encode("ascii")
    digest = "sha256:" + hashlib.sha256(dimacs).hexdigest()
    return len(edges), tuple(clauses), digest


def _least_false_prefix(
    clauses: tuple[tuple[int, int, int], ...], assignment: tuple[bool, ...]
) -> int | None:
    for index, clause in enumerate(clauses):
        all_false = True
        for literal in clause:
            variable = abs(literal)
            if variable > len(assignment):
                all_false = False
                break
            if (literal > 0) == assignment[variable - 1]:
                all_false = False
                break
        if all_false:
            return index
    return None


def independent_verify_assignment_certificate(
    certificate: RamseyAssignmentCertificate,
) -> bool:
    try:
        shape_is_valid = _assignment_shape_is_valid(certificate)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False
    if not shape_is_valid:
        return False
    variable_count, clauses, digest = _regenerate_formula(
        certificate.vertex_count
    )
    if certificate.formula_dimacs_digest != digest:
        return False
    if certificate.assignment_code < 0:
        return False
    if certificate.assignment_code >= 1 << variable_count:
        return False
    for clause in clauses:
        clause_true = False
        for literal in clause:
            value = bool(
                certificate.assignment_code & (1 << (abs(literal) - 1))
            )
            if (literal > 0) == value:
                clause_true = True
                break
        if not clause_true:
            return False
    return True


class _IndependentInvalidTree(Exception):
    pass


def independent_verify_refutation_certificate(
    certificate: R33RefutationCertificate,
) -> bool:
    try:
        shape_is_valid = _refutation_shape_is_valid(certificate)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False
    if not shape_is_valid:
        return False
    variable_count, clauses, digest = _regenerate_formula(6)
    if certificate.vertex_count != 6:
        return False
    if certificate.formula_dimacs_digest != digest:
        return False
    if certificate.root_node != 0:
        return False

    nodes = certificate.nodes
    parents = [0 for _ in nodes]
    visited: set[int] = set()
    expected_node_id = 0

    def replay(node_id: int, prefix: tuple[bool, ...]) -> None:
        nonlocal expected_node_id
        if node_id >= len(nodes) or node_id < 0:
            raise _IndependentInvalidTree
        if node_id in visited or node_id != expected_node_id:
            raise _IndependentInvalidTree
        visited.add(node_id)
        expected_node_id += 1
        node = nodes[node_id]
        first_false = _least_false_prefix(clauses, prefix)

        if first_false is not None:
            if type(node) is not FalsifiedClauseLeaf:
                raise _IndependentInvalidTree
            if node.clause_index != first_false:
                raise _IndependentInvalidTree
            # Recheck directly that every named literal is assigned and false.
            for literal in clauses[node.clause_index]:
                variable = abs(literal)
                if variable > len(prefix):
                    raise _IndependentInvalidTree
                if (literal > 0) == prefix[variable - 1]:
                    raise _IndependentInvalidTree
            return

        if type(node) is not SplitNode:
            raise _IndependentInvalidTree
        variable = len(prefix) + 1
        if variable > variable_count or node.variable != variable:
            raise _IndependentInvalidTree
        for child in (node.false_child, node.true_child):
            if child < 0 or child >= len(nodes):
                raise _IndependentInvalidTree
            parents[child] += 1
        if node.false_child != expected_node_id:
            raise _IndependentInvalidTree
        replay(node.false_child, prefix + (False,))
        if node.true_child != expected_node_id:
            raise _IndependentInvalidTree
        replay(node.true_child, prefix + (True,))

    try:
        replay(0, ())
    except (IndexError, RecursionError, _IndependentInvalidTree):
        return False
    return (
        expected_node_id == len(nodes)
        and len(visited) == len(nodes)
        and parents[0] == 0
        and all(parent_count == 1 for parent_count in parents[1:])
    )


__all__ = [
    "independent_verify_assignment_certificate",
    "independent_verify_refutation_certificate",
]
