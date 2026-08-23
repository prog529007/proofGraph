from __future__ import annotations

from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np

from proofgraph_graphs.models import SimpleGraph

from proofgraph_cubic3dc.independent import (
    verify_three_decomposition_independent,
)
from proofgraph_cubic3dc.instances import (
    FROZEN_INSTANCES,
    graph_for_house_of_graphs_id,
)
from proofgraph_cubic3dc.predicates import verify_three_decomposition
from proofgraph_cubic3dc.search import find_three_decomposition


def _k4() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=4,
        edges=((0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)),
    )


class CubicThreeDecompositionSearchTests(unittest.TestCase):
    def assert_checked_runtime_witness(self, graph: SimpleGraph) -> None:
        certificate = find_three_decomposition(graph, time_limit_seconds=10)
        self.assertIsNotNone(certificate)
        assert certificate is not None
        self.assertEqual(certificate.graph_payload_digest, graph.payload_digest)
        self.assertEqual(len(certificate.edge_colors), len(graph.edges))
        self.assertTrue(verify_three_decomposition(graph, certificate))
        self.assertTrue(
            verify_three_decomposition_independent(graph, certificate)
        )

    def test_runtime_search_discovers_all_three_frozen_instances(self) -> None:
        for instance in FROZEN_INSTANCES:
            with self.subTest(house_of_graphs_id=instance.house_of_graphs_id):
                self.assert_checked_runtime_witness(
                    graph_for_house_of_graphs_id(instance.house_of_graphs_id)
                )

    def test_k4_search_is_deterministic_and_doubly_checked(self) -> None:
        graph = _k4()
        first = find_three_decomposition(graph, time_limit_seconds=5)
        second = find_three_decomposition(graph, time_limit_seconds=5)
        self.assertIsNotNone(first)
        self.assertEqual(first, second)
        assert first is not None
        self.assertTrue(verify_three_decomposition(graph, first))
        self.assertTrue(verify_three_decomposition_independent(graph, first))

    def test_noncubic_input_honestly_returns_no_candidate(self) -> None:
        cycle = SimpleGraph(
            vertex_count=4,
            edges=((0, 1), (0, 3), (1, 2), (2, 3)),
        )
        self.assertIsNone(find_three_decomposition(cycle))

    def test_connectivity_uses_one_bounded_signed_flow_per_edge(self) -> None:
        graph = _k4()
        captured = {}

        def reject_candidate(**arguments):  # type: ignore[no-untyped-def]
            captured.update(arguments)
            return SimpleNamespace(status=1, success=False, x=None)

        with patch(
            "proofgraph_cubic3dc.search.milp",
            side_effect=reject_candidate,
        ):
            self.assertIsNone(find_three_decomposition(graph))

        edge_count = len(graph.edges)
        flow_start = 3 * edge_count + graph.vertex_count
        expected_variables = flow_start + edge_count
        bounds = captured["bounds"]
        self.assertEqual(bounds.lb.shape, (expected_variables,))
        self.assertEqual(bounds.ub.shape, (expected_variables,))
        np.testing.assert_array_equal(
            bounds.lb[flow_start:],
            np.full(edge_count, -(graph.vertex_count - 1), dtype=float),
        )
        np.testing.assert_array_equal(
            bounds.ub[flow_start:],
            np.full(edge_count, graph.vertex_count - 1, dtype=float),
        )

        matrix = captured["constraints"].A.toarray()
        first_capacity_row = edge_count + 2 * graph.vertex_count + 1
        green = 0
        flow = flow_start
        self.assertEqual(matrix[first_capacity_row, green], -3.0)
        self.assertEqual(matrix[first_capacity_row, flow], 1.0)
        self.assertEqual(matrix[first_capacity_row + 1, green], -3.0)
        self.assertEqual(matrix[first_capacity_row + 1, flow], -1.0)

    def test_solver_failure_timeout_and_nonintegral_output_are_not_candidates(
        self,
    ) -> None:
        graph = _k4()
        outcomes = (
            RuntimeError("injected solver failure"),
            # A timed-out solve may expose an incumbent; it is still rejected.
            SimpleNamespace(status=1, success=False, x=np.zeros(28)),
            SimpleNamespace(
                status=0,
                success=True,
                x=np.asarray([0.5, *([0.0] * 27)]),
            ),
        )
        for outcome in outcomes:
            with self.subTest(outcome=type(outcome).__name__):
                if isinstance(outcome, Exception):
                    configured = {"side_effect": outcome}
                else:
                    configured = {"return_value": outcome}
                with patch("proofgraph_cubic3dc.search.milp", **configured):
                    self.assertIsNone(find_three_decomposition(graph))

    def test_both_checkers_are_required_before_return(self) -> None:
        graph = _k4()
        with (
            patch(
                "proofgraph_cubic3dc.search.verify_three_decomposition",
                wraps=verify_three_decomposition,
            ) as primary,
            patch(
                "proofgraph_cubic3dc.search.verify_three_decomposition_independent",
                return_value=False,
            ) as independent,
        ):
            self.assertIsNone(
                find_three_decomposition(graph, time_limit_seconds=5)
            )
        primary.assert_called_once()
        independent.assert_called_once()


if __name__ == "__main__":
    unittest.main()
