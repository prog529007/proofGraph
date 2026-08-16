"""Proof-producing fixed-lex search for the isolated :math:`R(3,3)` boundary.

This is deliberately a small problem-specific adapter, not a claim to be a
general SAT proof format.  A K6 negative result is accepted only when its full
false/true decision tree passes both this verifier and the independent replay
implementation.
"""

from __future__ import annotations

from typing import cast

from .cnf import RamseyAvoidanceCNF, encode_triangle_avoidance_cnf
from .errors import RamseySafetyLimitError, RamseySchemaError
from .refutation_models import (
    FOUND_ASSIGNMENT,
    MAX_REFUTATION_NODES,
    MAX_SEARCH_NODES,
    MIN_R33_BOUNDARY_VERTEX_COUNT,
    NODE_LIMIT,
    R33_ASSIGNMENT_ALGORITHM,
    R33_CNF_ENCODING,
    R33_REFUTATION_ALGORITHM,
    R33_VARIABLE_ENCODING,
    REFUTED,
    FalsifiedClauseLeaf,
    R33RefutationCertificate,
    R33SolveResult,
    RamseyAssignmentCertificate,
    RefutationNode,
    SplitNode,
)
from .wire import SCHEMA_VERSION


DEFAULT_NODE_LIMIT = 100_000


def _assignment_model_shape_is_valid(
    certificate: RamseyAssignmentCertificate,
) -> bool:
    if type(certificate) is not RamseyAssignmentCertificate:
        return False
    if type(certificate.schema_version) is not int:
        return False
    if certificate.schema_version != SCHEMA_VERSION:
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


def _refutation_model_shape_is_valid(
    certificate: R33RefutationCertificate,
) -> bool:
    if type(certificate) is not R33RefutationCertificate:
        return False
    if type(certificate.schema_version) is not int:
        return False
    if certificate.schema_version != SCHEMA_VERSION:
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


def _least_falsified_partial_clause(
    formula: RamseyAvoidanceCNF, assignment: tuple[bool, ...]
) -> int | None:
    """Return the first clause made false by the current prefix assignment."""

    for clause_index, clause in enumerate(formula.clauses):
        clause_is_false = True
        for literal in clause:
            variable = abs(literal)
            if variable > len(assignment):
                clause_is_false = False
                break
            value = assignment[variable - 1]
            if (literal > 0) == value:
                clause_is_false = False
                break
        if clause_is_false:
            return clause_index
    return None


def verify_assignment_certificate(
    certificate: RamseyAssignmentCertificate,
) -> bool:
    """Replay a complete assignment against the exact regenerated DIMACS CNF."""

    try:
        shape_is_valid = _assignment_model_shape_is_valid(certificate)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False
    if not shape_is_valid:
        return False
    try:
        formula = encode_triangle_avoidance_cnf(certificate.vertex_count)
    except (RamseySchemaError, RamseySafetyLimitError):
        return False
    if certificate.formula_dimacs_digest != formula.dimacs_digest:
        return False
    for clause in formula.clauses:
        if not any(
            ((literal > 0)
             == bool(certificate.assignment_code & (1 << (abs(literal) - 1))))
            for literal in clause
        ):
            return False
    return True


class _InvalidRefutation(Exception):
    pass


def verify_refutation_certificate(
    certificate: R33RefutationCertificate,
) -> bool:
    """Replay exact K6 clauses and prove that the tree covers every assignment.

    Besides semantic soundness, the verifier enforces the producer's canonical
    form: node-table indices are dense preorder identifiers; false is visited
    before true; variable ``depth + 1`` is split; and the earliest already-false
    clause terminates a path immediately.
    """

    try:
        shape_is_valid = _refutation_model_shape_is_valid(certificate)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False
    if not shape_is_valid:
        return False
    try:
        formula = encode_triangle_avoidance_cnf(certificate.vertex_count)
    except (RamseySchemaError, RamseySafetyLimitError):
        return False
    if certificate.formula_dimacs_digest != formula.dimacs_digest:
        return False
    nodes = certificate.nodes
    node_count = len(nodes)
    parents = [0] * node_count
    seen: set[int] = set()
    next_preorder_id = 0

    def visit(node_id: int, assignment: tuple[bool, ...]) -> None:
        nonlocal next_preorder_id
        if node_id < 0 or node_id >= node_count:
            raise _InvalidRefutation
        if node_id != next_preorder_id or node_id in seen:
            raise _InvalidRefutation
        seen.add(node_id)
        next_preorder_id += 1
        node = nodes[node_id]
        least_false = _least_falsified_partial_clause(formula, assignment)

        if least_false is not None:
            if type(node) is not FalsifiedClauseLeaf:
                raise _InvalidRefutation
            if node.clause_index != least_false:
                raise _InvalidRefutation
            return

        if type(node) is not SplitNode:
            # No clause is false, so a leaf here omits satisfying extensions.
            raise _InvalidRefutation
        expected_variable = len(assignment) + 1
        if expected_variable > formula.variable_count:
            # A complete satisfying assignment contradicts refutation.
            raise _InvalidRefutation
        if node.variable != expected_variable:
            raise _InvalidRefutation
        if node.false_child < 0 or node.false_child >= node_count:
            raise _InvalidRefutation
        if node.true_child < 0 or node.true_child >= node_count:
            raise _InvalidRefutation
        parents[node.false_child] += 1
        parents[node.true_child] += 1
        if node.false_child != next_preorder_id:
            raise _InvalidRefutation
        visit(node.false_child, assignment + (False,))
        if node.true_child != next_preorder_id:
            raise _InvalidRefutation
        visit(node.true_child, assignment + (True,))

    try:
        visit(certificate.root_node, ())
    except (IndexError, RecursionError, _InvalidRefutation):
        return False
    return (
        next_preorder_id == node_count
        and len(seen) == node_count
        and parents[0] == 0
        and all(parent_count == 1 for parent_count in parents[1:])
    )


class _NodeLimitReached(Exception):
    pass


def solve_r33_boundary(
    vertex_count: int, *, node_limit: int = DEFAULT_NODE_LIMIT
) -> R33SolveResult:
    """Search exact K5/K6 triangle-avoidance CNF with checkable outcomes.

    Search branches on variables 1 through ``m`` in order and tries false
    before true.  A path is cut as soon as its least falsified clause is known.
    A node counts when search enters it.  Exactly ``node_limit`` entered nodes
    are permitted; if search then needs to enter another node, it returns an
    explicitly inconclusive result with no partial proof object.
    """

    if type(vertex_count) is not int or vertex_count not in (
        MIN_R33_BOUNDARY_VERTEX_COUNT,
        MIN_R33_BOUNDARY_VERTEX_COUNT + 1,
    ):
        raise RamseySchemaError("vertex_count must be integer 5 or 6")
    if type(node_limit) is not int or node_limit < 1:
        raise RamseySchemaError("node_limit must be a positive integer")
    if node_limit > MAX_SEARCH_NODES:
        raise RamseySafetyLimitError(
            f"node_limit exceeds the explicit cap of {MAX_SEARCH_NODES}"
        )

    formula = encode_triangle_avoidance_cnf(vertex_count)
    nodes: list[RefutationNode | None] = []
    assignment: list[bool] = []
    nodes_visited = 0

    def visit() -> tuple[bool, int | None, int | None]:
        nonlocal nodes_visited
        if nodes_visited >= node_limit:
            raise _NodeLimitReached
        nodes_visited += 1
        least_false = _least_falsified_partial_clause(formula, tuple(assignment))
        node_id = len(nodes)

        if least_false is not None:
            nodes.append(FalsifiedClauseLeaf(clause_index=least_false))
            return False, None, node_id

        if len(assignment) == formula.variable_count:
            assignment_code = sum(
                (1 << index) for index, value in enumerate(assignment) if value
            )
            return True, assignment_code, None

        variable = len(assignment) + 1
        nodes.append(None)
        assignment.append(False)
        found, assignment_code, false_child = visit()
        assignment.pop()
        if found:
            return True, assignment_code, None
        assert false_child is not None

        assignment.append(True)
        found, assignment_code, true_child = visit()
        assignment.pop()
        if found:
            return True, assignment_code, None
        assert true_child is not None
        nodes[node_id] = SplitNode(
            variable=variable,
            false_child=false_child,
            true_child=true_child,
        )
        return False, None, node_id

    try:
        found, assignment_code, root_node = visit()
    except _NodeLimitReached:
        return R33SolveResult(status=NODE_LIMIT, nodes_visited=nodes_visited)

    # Import the independent checker only after generation.  The independent
    # module itself never imports this producer or the primary CNF adapter.
    from .refutation_independent import (
        independent_verify_assignment_certificate,
        independent_verify_refutation_certificate,
    )

    if found:
        assert assignment_code is not None
        certificate = RamseyAssignmentCertificate(
            vertex_count=vertex_count,
            formula_dimacs_digest=formula.dimacs_digest,
            assignment_code=assignment_code,
        )
        if not verify_assignment_certificate(certificate):
            raise RuntimeError("producer emitted an invalid assignment certificate")
        if not independent_verify_assignment_certificate(certificate):
            raise RuntimeError(
                "producer assignment failed independent verification"
            )
        return R33SolveResult(
            status=FOUND_ASSIGNMENT,
            nodes_visited=nodes_visited,
            assignment=certificate,
        )

    if vertex_count != 6:
        raise RuntimeError("unexpected refutation outside exact K6 scope")
    assert root_node == 0
    if any(node is None for node in nodes):
        raise RuntimeError("producer left an incomplete refutation node")
    certificate = R33RefutationCertificate(
        formula_dimacs_digest=formula.dimacs_digest,
        nodes=tuple(cast(RefutationNode, node) for node in nodes),
        root_node=root_node,
    )
    if not verify_refutation_certificate(certificate):
        raise RuntimeError("producer emitted an invalid refutation certificate")
    if not independent_verify_refutation_certificate(certificate):
        raise RuntimeError("producer refutation failed independent verification")
    return R33SolveResult(
        status=REFUTED,
        nodes_visited=nodes_visited,
        refutation=certificate,
    )


__all__ = [
    "DEFAULT_NODE_LIMIT",
    "solve_r33_boundary",
    "verify_assignment_certificate",
    "verify_refutation_certificate",
]
