"""Untrusted runtime witness search for cubic graph 3-decompositions.

The MILP solver is only a candidate generator.  A candidate leaves this
module only after both semantic checkers accept the reconstructed color
tuple; solver status and floating-point output carry no proof authority.
"""

from __future__ import annotations

import math

import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp
from scipy.sparse import coo_array

from proofgraph_graphs.models import SimpleGraph

from .independent import verify_three_decomposition_independent
from .models import ThreeDecompositionCertificate
from .predicates import verify_three_decomposition


DEFAULT_SEARCH_TIME_LIMIT_SECONDS = 30.0

_COLOR_ORDER = ("G", "R", "B")
_GREEN = 0
_RED = 1
_BLUE = 2
_INTEGRAL_TOLERANCE = 1e-7


def _is_cubic(graph: SimpleGraph) -> bool:
    if graph.vertex_count == 0:
        return False
    degrees = [0] * graph.vertex_count
    for left, right in graph.edges:
        degrees[left] += 1
        degrees[right] += 1
    return all(degree == 3 for degree in degrees)


def _time_limit(value: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError("time_limit_seconds must be finite and positive")
    return float(value)


def find_three_decomposition(
    graph: SimpleGraph,
    *,
    time_limit_seconds: float = DEFAULT_SEARCH_TIME_LIMIT_SECONDS,
) -> ThreeDecompositionCertificate | None:
    """Find and doubly check one 3-decomposition, or return no candidate.

    Every edge has binary ``G``, ``R``, and ``B`` variables with exact
    one-color coverage.  At each cubic vertex a binary selector enforces one
    of ``GGG``, ``BGG``, or ``GRR``.  Green connectivity is encoded by one
    unit of rooted flow to every non-root vertex, and exactly ``|V|-1`` green
    edges then makes the green subgraph a spanning tree.
    """

    limit = _time_limit(time_limit_seconds)
    if type(graph) is not SimpleGraph or not _is_cubic(graph):
        return None

    order = graph.vertex_count
    edges = graph.edges
    edge_count = len(edges)
    color_variable_count = 3 * edge_count
    pattern_start = color_variable_count
    flow_start = pattern_start + order
    variable_count = flow_start + edge_count
    integer_variable_count = flow_start

    def color(edge_index: int, color_index: int) -> int:
        return 3 * edge_index + color_index

    def pattern(vertex: int) -> int:
        return pattern_start + vertex

    def flow(edge_index: int) -> int:
        return flow_start + edge_index

    incident: list[list[int]] = [[] for _ in range(order)]
    for edge_index, (left, right) in enumerate(edges):
        incident[left].append(edge_index)
        incident[right].append(edge_index)

    row_indices: list[int] = []
    column_indices: list[int] = []
    coefficients: list[float] = []
    lower_bounds: list[float] = []
    upper_bounds: list[float] = []

    def add_constraint(
        terms: tuple[tuple[int, float], ...],
        lower: float,
        upper: float,
    ) -> None:
        row = len(lower_bounds)
        for column, coefficient in terms:
            row_indices.append(row)
            column_indices.append(column)
            coefficients.append(coefficient)
        lower_bounds.append(lower)
        upper_bounds.append(upper)

    # Every edge receives exactly one color.
    for edge_index in range(edge_count):
        add_constraint(
            tuple((color(edge_index, index), 1.0) for index in range(3)),
            1.0,
            1.0,
        )

    # selector = 0 gives GGG/BGG; selector = 1 gives GRR.
    for vertex in range(order):
        add_constraint(
            (
                *tuple(
                    (color(edge_index, _RED), 1.0)
                    for edge_index in incident[vertex]
                ),
                (pattern(vertex), -2.0),
            ),
            0.0,
            0.0,
        )
        add_constraint(
            (
                *tuple(
                    (color(edge_index, _BLUE), 1.0)
                    for edge_index in incident[vertex]
                ),
                (pattern(vertex), 1.0),
            ),
            -np.inf,
            1.0,
        )

    # Connectivity plus n-1 green edges is exactly the spanning-tree condition.
    # One signed variable per canonically oriented edge represents the net flow.
    # The paired bounds below force that flow to zero unless the edge is green;
    # this is equivalent to two nonnegative directed flows, with half the
    # continuous variables.
    add_constraint(
        tuple((color(edge_index, _GREEN), 1.0) for edge_index in range(edge_count)),
        float(order - 1),
        float(order - 1),
    )
    flow_capacity = float(order - 1)
    for edge_index in range(edge_count):
        green = color(edge_index, _GREEN)
        add_constraint(
            ((flow(edge_index), 1.0), (green, -flow_capacity)),
            -np.inf,
            0.0,
        )
        add_constraint(
            ((flow(edge_index), -1.0), (green, -flow_capacity)),
            -np.inf,
            0.0,
        )

    for vertex in range(order):
        balance: list[tuple[int, float]] = []
        for edge_index in incident[vertex]:
            left, right = edges[edge_index]
            if vertex == left:
                balance.append((flow(edge_index), 1.0))
            else:
                assert vertex == right
                balance.append((flow(edge_index), -1.0))
        required = float(order - 1 if vertex == 0 else -1)
        add_constraint(tuple(balance), required, required)

    matrix = coo_array(
        (coefficients, (row_indices, column_indices)),
        shape=(len(lower_bounds), variable_count),
        dtype=float,
    ).tocsc()
    constraints = LinearConstraint(
        matrix,
        np.asarray(lower_bounds, dtype=float),
        np.asarray(upper_bounds, dtype=float),
    )

    variable_lower = np.zeros(variable_count, dtype=float)
    variable_upper = np.ones(variable_count, dtype=float)
    variable_lower[flow_start:] = -flow_capacity
    variable_upper[flow_start:] = flow_capacity
    integrality = np.zeros(variable_count, dtype=np.uint8)
    integrality[:integer_variable_count] = 1

    # HiGHS is deterministic for fixed inputs.  A zero objective makes the
    # first feasible decomposition optimal, so search time is spent finding a
    # witness rather than improving an irrelevant score.
    objective = np.zeros(variable_count, dtype=float)

    try:
        result = milp(
            c=objective,
            integrality=integrality,
            bounds=Bounds(variable_lower, variable_upper),
            constraints=constraints,
            options={
                "disp": False,
                "mip_rel_gap": 0.0,
                "presolve": True,
                "time_limit": limit,
            },
        )
    except Exception:
        return None

    # A timeout can carry an incumbent; it is intentionally still no result.
    if result.status != 0 or not result.success or result.x is None:
        return None
    solution = np.asarray(result.x, dtype=float)
    if solution.shape != (variable_count,) or not np.isfinite(solution).all():
        return None
    integer_values = solution[:integer_variable_count]
    rounded = np.rint(integer_values)
    if (
        np.max(np.abs(integer_values - rounded), initial=0.0)
        > _INTEGRAL_TOLERANCE
        or np.any(rounded < 0)
        or np.any(rounded > 1)
    ):
        return None
    bits = rounded.astype(np.uint8)

    edge_colors: list[str] = []
    for edge_index in range(edge_count):
        selected = tuple(
            index
            for index in range(3)
            if bits[color(edge_index, index)] == 1
        )
        if len(selected) != 1:
            return None
        edge_colors.append(_COLOR_ORDER[selected[0]])

    try:
        certificate = ThreeDecompositionCertificate(
            graph_payload_digest=graph.payload_digest,
            edge_colors=tuple(edge_colors),
        )
    except Exception:
        return None
    primary = verify_three_decomposition(graph, certificate)
    independent = verify_three_decomposition_independent(graph, certificate)
    if not primary or not independent:
        return None
    return certificate


__all__ = [
    "DEFAULT_SEARCH_TIME_LIMIT_SECONDS",
    "find_three_decomposition",
]
