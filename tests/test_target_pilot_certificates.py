from __future__ import annotations

import json
import unittest

from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph
from proofgraph_target_pilots import (
    TARGET_PILOT_AUTHORITY_ENABLED,
    TotalColoringCertificate,
    TuzaPackingCoverCertificate,
    TuzaReducibleVertexSetCertificate,
    verify_total_coloring,
    verify_tuza_packing_cover,
    verify_tuza_reducible_vertex_set,
)
from proofgraph_target_pilots.independent import (
    verify_total_coloring_independent,
    verify_tuza_packing_cover_independent,
    verify_tuza_reducible_vertex_set_independent,
)


def _star_six() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )


def _complete_graph(order: int) -> SimpleGraph:
    return SimpleGraph(
        vertex_count=order,
        edges=tuple(
            (left, right)
            for left in range(order)
            for right in range(left + 1, order)
        ),
    )


class TargetPilotCertificateTests(unittest.TestCase):
    def test_target_pilot_has_no_authority(self) -> None:
        self.assertIs(TARGET_PILOT_AUTHORITY_ENABLED, False)

    def test_total_coloring_round_trip_and_two_replays(self) -> None:
        graph = _star_six()
        certificate = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(0, 7, 7, 7, 7, 7, 7),
            edge_colors=(1, 2, 3, 4, 5, 6),
        )
        self.assertEqual(
            TotalColoringCertificate.from_bytes(certificate.to_bytes()), certificate
        )
        self.assertTrue(verify_total_coloring(graph, certificate))
        self.assertTrue(verify_total_coloring_independent(graph, certificate))

    def test_total_coloring_rejects_each_conflict_class_and_wrong_scope(self) -> None:
        graph = _star_six()
        base = dict(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(0, 7, 7, 7, 7, 7, 7),
            edge_colors=(1, 2, 3, 4, 5, 6),
        )
        candidates = (
            TotalColoringCertificate(**{**base, "vertex_colors": (0, 0, 7, 7, 7, 7, 7)}),
            TotalColoringCertificate(**{**base, "edge_colors": (0, 2, 3, 4, 5, 6)}),
            TotalColoringCertificate(**{**base, "edge_colors": (1, 1, 3, 4, 5, 6)}),
        )
        for candidate in candidates:
            with self.subTest(candidate=candidate):
                self.assertFalse(verify_total_coloring(graph, candidate))
                self.assertFalse(verify_total_coloring_independent(graph, candidate))

        out_of_scope = _complete_graph(8)
        scope_candidate = TotalColoringCertificate(
            graph_payload_digest=out_of_scope.payload_digest,
            vertex_colors=(0,) * 8,
            edge_colors=(0,) * 28,
        )
        self.assertFalse(verify_total_coloring(out_of_scope, scope_candidate))
        self.assertFalse(
            verify_total_coloring_independent(out_of_scope, scope_candidate)
        )

    def test_total_wire_rejects_extra_field_and_out_of_range_color(self) -> None:
        graph = _star_six()
        certificate = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(0, 7, 7, 7, 7, 7, 7),
            edge_colors=(1, 2, 3, 4, 5, 6),
        )
        raw = certificate.to_dict()
        raw["unexpected"] = 1
        with self.assertRaises(GraphSchemaError):
            TotalColoringCertificate.from_bytes(
                json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
            )
        raw.pop("unexpected")
        raw["vertex_colors"][0] = 8
        with self.assertRaises(GraphSchemaError):
            TotalColoringCertificate.from_bytes(
                json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
            )

    def test_tuza_global_k4_round_trip_and_two_replays(self) -> None:
        graph = _complete_graph(4)
        certificate = TuzaPackingCoverCertificate(
            graph_payload_digest=graph.payload_digest,
            packing=((0, 1, 2),),
            cover_edges=((0, 1), (2, 3)),
        )
        self.assertEqual(
            TuzaPackingCoverCertificate.from_bytes(certificate.to_bytes()), certificate
        )
        self.assertTrue(verify_tuza_packing_cover(graph, certificate))
        self.assertTrue(verify_tuza_packing_cover_independent(graph, certificate))

    def test_tuza_global_rejects_nonpacking_noncover_and_wrong_scope(self) -> None:
        graph = _complete_graph(4)
        candidates = (
            TuzaPackingCoverCertificate(
                graph_payload_digest=graph.payload_digest,
                packing=((0, 1, 2), (0, 1, 3)),
                cover_edges=((0, 1), (0, 2), (0, 3)),
            ),
            TuzaPackingCoverCertificate(
                graph_payload_digest=graph.payload_digest,
                packing=((0, 1, 2),),
                cover_edges=((0, 1),),
            ),
        )
        for candidate in candidates:
            with self.subTest(candidate=candidate):
                self.assertFalse(verify_tuza_packing_cover(graph, candidate))
                self.assertFalse(
                    verify_tuza_packing_cover_independent(graph, candidate)
                )

        out_of_scope = _complete_graph(10)
        candidate = TuzaPackingCoverCertificate(
            graph_payload_digest=out_of_scope.payload_digest,
            packing=(),
            cover_edges=(),
        )
        self.assertFalse(verify_tuza_packing_cover(out_of_scope, candidate))
        self.assertFalse(
            verify_tuza_packing_cover_independent(out_of_scope, candidate)
        )

    def test_tuza_reducible_vertex_set_checks_essential_spent_edge(self) -> None:
        graph = SimpleGraph(vertex_count=3, edges=((0, 1), (0, 2), (1, 2)))
        valid = TuzaReducibleVertexSetCertificate(
            graph_payload_digest=graph.payload_digest,
            reduced_vertices=(0,),
            packing=((0, 1, 2),),
            cover_edges=((1, 2),),
        )
        omitted_spent_edge = TuzaReducibleVertexSetCertificate(
            graph_payload_digest=graph.payload_digest,
            reduced_vertices=(0,),
            packing=((0, 1, 2),),
            cover_edges=((0, 1),),
        )
        self.assertEqual(
            TuzaReducibleVertexSetCertificate.from_bytes(valid.to_bytes()), valid
        )
        self.assertTrue(verify_tuza_reducible_vertex_set(graph, valid))
        self.assertTrue(
            verify_tuza_reducible_vertex_set_independent(graph, valid)
        )
        self.assertFalse(
            verify_tuza_reducible_vertex_set(graph, omitted_spent_edge)
        )
        self.assertFalse(
            verify_tuza_reducible_vertex_set_independent(
                graph, omitted_spent_edge
            )
        )

    def test_tuza_reducible_vertex_set_rejects_uncovered_local_triangle(self) -> None:
        graph = _complete_graph(4)
        certificate = TuzaReducibleVertexSetCertificate(
            graph_payload_digest=graph.payload_digest,
            reduced_vertices=(0,),
            packing=((0, 1, 2),),
            cover_edges=((1, 2),),
        )
        self.assertFalse(verify_tuza_reducible_vertex_set(graph, certificate))
        self.assertFalse(
            verify_tuza_reducible_vertex_set_independent(graph, certificate)
        )

    def test_tuza_wire_normalization_is_strict(self) -> None:
        graph = _complete_graph(4)
        with self.assertRaises(GraphSchemaError):
            TuzaPackingCoverCertificate(
                graph_payload_digest=graph.payload_digest,
                packing=((0, 2, 1),),
                cover_edges=((0, 1), (2, 3)),
            )
        with self.assertRaises(GraphSchemaError):
            TuzaReducibleVertexSetCertificate(
                graph_payload_digest=graph.payload_digest,
                reduced_vertices=(),
                packing=(),
                cover_edges=(),
            )


if __name__ == "__main__":
    unittest.main()
