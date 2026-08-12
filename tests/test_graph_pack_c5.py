from __future__ import annotations

from dataclasses import replace
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
import proofgraph_graphs.c5 as direct_module
import proofgraph_graphs.c5_independent as independent_module
from proofgraph_graphs.c5 import (
    C5_SMALLER_GRAPH_COUNT,
    c5_counterexample_evidence,
    c5_graph,
    c5_odd_cycle_witness,
    c5_vertex_minimality_certificate,
    verify_c5_counterexample,
    verify_c5_counterexample_evidence,
    verify_c5_vertex_minimality,
)
from proofgraph_graphs.c5_independent import (
    is_bipartite_independent,
    is_triangle_free_independent,
    verify_c5_counterexample_independent,
    verify_c5_counterexample_evidence_independent,
    verify_c5_vertex_minimality_independent,
)
from proofgraph_graphs.errors import GraphCertificateError, GraphSchemaError
from proofgraph_graphs.models import MaskRange, OddCycleWitness, SimpleGraph
from proofgraph_graphs.predicates import (
    graph_from_mask,
    is_bipartite,
    is_triangle_free,
    relabel_graph,
)


class GraphPackC5Tests(unittest.TestCase):
    def test_atomic_c5_evidence_replays_through_both_complete_paths(self) -> None:
        evidence = c5_counterexample_evidence()
        self.assertTrue(verify_c5_counterexample_evidence(evidence))
        self.assertTrue(
            verify_c5_counterexample_evidence_independent(evidence)
        )

    def test_c5_witness_passes_both_independent_predicate_paths(self) -> None:
        graph = c5_graph()
        witness = c5_odd_cycle_witness()
        self.assertTrue(verify_c5_counterexample(graph, witness))
        self.assertTrue(verify_c5_counterexample_independent(graph, witness))
        self.assertTrue(is_triangle_free(graph))
        self.assertTrue(is_triangle_free_independent(graph))
        self.assertFalse(is_bipartite(graph))
        self.assertFalse(is_bipartite_independent(graph))

    def test_c5_witness_is_derived_deterministically_after_relabeling(self) -> None:
        relabeled = relabel_graph(c5_graph(), (0, 1, 2, 4, 3))
        witness = c5_odd_cycle_witness(relabeled)
        self.assertEqual(witness.cycle_vertices[0], 0)
        self.assertLessEqual(
            witness.cycle_vertices,
            (witness.cycle_vertices[0], *reversed(witness.cycle_vertices[1:])),
        )
        self.assertTrue(verify_c5_counterexample(relabeled, witness))
        self.assertTrue(
            verify_c5_counterexample_independent(relabeled, witness)
        )
        self.assertEqual(c5_odd_cycle_witness(relabeled), witness)

    def test_c4_and_k3_are_negative_sanity_cases_for_different_reasons(self) -> None:
        c4 = SimpleGraph(
            vertex_count=4,
            edges=((0, 1), (0, 3), (1, 2), (2, 3)),
        )
        c4_bad_witness = OddCycleWitness(
            graph_payload_digest=c4.payload_digest,
            cycle_vertices=(0, 1, 2),
        )
        self.assertTrue(is_triangle_free(c4))
        self.assertTrue(is_bipartite(c4))
        self.assertFalse(verify_c5_counterexample(c4, c4_bad_witness))
        self.assertFalse(
            verify_c5_counterexample_independent(c4, c4_bad_witness)
        )

        k3 = SimpleGraph(vertex_count=3, edges=((0, 1), (0, 2), (1, 2)))
        k3_witness = OddCycleWitness(
            graph_payload_digest=k3.payload_digest,
            cycle_vertices=(0, 1, 2),
        )
        self.assertFalse(is_triangle_free(k3))
        self.assertFalse(is_triangle_free_independent(k3))
        self.assertFalse(verify_c5_counterexample(k3, k3_witness))
        self.assertFalse(verify_c5_counterexample_independent(k3, k3_witness))
        with self.assertRaises(GraphCertificateError):
            c5_odd_cycle_witness(k3)
        with self.assertRaises(GraphCertificateError):
            c5_vertex_minimality_certificate(k3)

    def test_odd_cycle_binding_and_canonical_form_are_fail_closed(self) -> None:
        graph = c5_graph()
        witness = c5_odd_cycle_witness()
        wrong_digest = replace(
            witness, graph_payload_digest=sha256_digest(b"another graph")
        )
        self.assertFalse(verify_c5_counterexample(graph, wrong_digest))
        self.assertFalse(verify_c5_counterexample_independent(graph, wrong_digest))
        with self.assertRaises(GraphSchemaError):
            replace(witness, cycle_vertices=(0, 4, 3, 2, 1))

    def test_global_vertex_minimality_replays_all_76_graphs_twice(self) -> None:
        graph = c5_graph()
        certificate = c5_vertex_minimality_certificate(graph)
        self.assertEqual(certificate.checked_count, C5_SMALLER_GRAPH_COUNT)
        self.assertEqual(
            tuple(item.stop_mask - item.start_mask for item in certificate.ranges),
            (1, 1, 2, 8, 64),
        )
        self.assertTrue(verify_c5_vertex_minimality(graph, certificate))
        self.assertTrue(
            verify_c5_vertex_minimality_independent(graph, certificate)
        )

    def test_minimality_rejects_incomplete_or_self_asserted_coverage(self) -> None:
        graph = c5_graph()
        certificate = c5_vertex_minimality_certificate(graph)
        mutations = (
            replace(certificate, checked_count=75),
            replace(certificate, ranges=certificate.ranges[:-1]),
            replace(
                certificate,
                ranges=(
                    *certificate.ranges[:-1],
                    MaskRange(vertex_count=4, start_mask=0, stop_mask=63),
                ),
                checked_count=75,
            ),
            replace(
                certificate,
                counterexample_masks=((4, 0),),
            ),
            replace(
                certificate,
                counterexample_graph_payload_digest=sha256_digest(b"wrong graph"),
            ),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.assertFalse(verify_c5_vertex_minimality(graph, mutation))
                self.assertFalse(
                    verify_c5_vertex_minimality_independent(graph, mutation)
                )

    def test_minimality_checkers_evaluate_predicates_for_every_mask(self) -> None:
        graph = c5_graph()
        certificate = c5_vertex_minimality_certificate(graph)

        direct_calls = 0

        def direct_probe(candidate: SimpleGraph) -> bool:
            nonlocal direct_calls
            direct_calls += 1
            return candidate.vertex_count in {0, 5}

        with mock.patch.object(
            direct_module, "_is_counterexample", side_effect=direct_probe
        ):
            self.assertFalse(verify_c5_vertex_minimality(graph, certificate))
        self.assertEqual(direct_calls, 1 + C5_SMALLER_GRAPH_COUNT)

        independent_calls = 0

        def independent_probe(candidate: SimpleGraph) -> bool:
            nonlocal independent_calls
            independent_calls += 1
            return candidate.vertex_count in {0, 5}

        with mock.patch.object(
            independent_module,
            "_is_counterexample",
            side_effect=independent_probe,
        ):
            self.assertFalse(
                verify_c5_vertex_minimality_independent(graph, certificate)
            )
        self.assertEqual(independent_calls, 1 + C5_SMALLER_GRAPH_COUNT)

    def test_direct_and_independent_predicates_agree_on_every_smaller_graph(self) -> None:
        checked = 0
        for order in range(5):
            for mask in range(1 << (order * (order - 1) // 2)):
                graph = graph_from_mask(order, mask)
                self.assertEqual(
                    is_triangle_free(graph), is_triangle_free_independent(graph)
                )
                self.assertEqual(is_bipartite(graph), is_bipartite_independent(graph))
                checked += 1
        self.assertEqual(checked, C5_SMALLER_GRAPH_COUNT)


if __name__ == "__main__":
    unittest.main()
    c5_counterexample_evidence,
    verify_c5_counterexample_evidence,
    verify_c5_counterexample_evidence_independent,
