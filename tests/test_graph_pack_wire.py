from __future__ import annotations

from dataclasses import replace
import json
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.c5 import c5_counterexample_evidence
from proofgraph_graphs.errors import GraphLimitError, GraphSchemaError
from proofgraph_graphs.models import (
    C5Counterexample,
    GraphCanonicalizationCertificate,
    GraphIsomorphismCertificate,
    MaskRange,
    OddCycleWitness,
    SimpleGraph,
    VertexMinimalityCertificate,
)
from proofgraph_graphs.predicates import (
    graph_from_mask,
    is_bipartite,
    is_triangle_free,
    upper_triangle_edges,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class GraphPackWireTests(unittest.TestCase):
    def test_simple_graph_has_one_canonical_wire_encoding(self) -> None:
        graph = SimpleGraph(
            vertex_count=5,
            edges=((0, 1), (0, 4), (1, 2), (2, 3), (3, 4)),
        )
        expected = (
            b'{"edges":[[0,1],[0,4],[1,2],[2,3],[3,4]],'
            b'"schema_version":1,"vertex_count":5}'
        )
        self.assertEqual(graph.to_bytes(), expected)
        self.assertEqual(SimpleGraph.from_bytes(expected), graph)
        self.assertEqual(graph.payload_digest, sha256_digest(expected))

        noncanonical = json.dumps(graph.to_dict()).encode("utf-8")
        self.assertNotEqual(noncanonical, expected)
        with self.assertRaises(GraphSchemaError):
            SimpleGraph.from_bytes(noncanonical)

    def test_json_boundary_rejects_duplicates_extras_and_bad_scalars(self) -> None:
        invalid_payloads = (
            b'{"edges":[],"schema_version":1,"vertex_count":0,"vertex_count":0}',
            canonical_json_bytes(
                {
                    "edges": [],
                    "extra": True,
                    "schema_version": 1,
                    "vertex_count": 0,
                }
            ),
            canonical_json_bytes(
                {"edges": [], "schema_version": True, "vertex_count": 0}
            ),
            canonical_json_bytes(
                {"edges": [], "schema_version": 1, "vertex_count": False}
            ),
            b'{"edges":[],"schema_version":1,"vertex_count":NaN}',
        )
        for payload in invalid_payloads:
            with self.subTest(payload=payload), self.assertRaises(GraphSchemaError):
                SimpleGraph.from_bytes(payload)

        with self.assertRaises(GraphSchemaError):
            SimpleGraph.from_dict(
                {"edges": [], "schema_version": 1, "vertex_count": 0, 7: None}
            )

    def test_simple_graph_rejects_every_ambiguous_edge_shape(self) -> None:
        invalid_edges = (
            [[0, 0]],
            [[1, 0]],
            [[0, 2]],
            [[0, 1], [0, 1]],
            [[1, 2], [0, 1]],
            [[False, 1]],
            [[0, 1, 2]],
            ["0-1"],
        )
        for edges in invalid_edges:
            value = {"edges": edges, "schema_version": 1, "vertex_count": 2}
            with self.subTest(edges=edges), self.assertRaises(GraphSchemaError):
                SimpleGraph.from_dict(value)

    def test_materializing_huge_implicit_edge_spaces_fails_before_allocation(self) -> None:
        with self.assertRaises(GraphLimitError):
            upper_triangle_edges(1_000_000)
        with self.assertRaises(GraphLimitError):
            graph_from_mask(1_000_000, 0)

        sparse = SimpleGraph(vertex_count=1_000_000, edges=())
        self.assertTrue(is_triangle_free(sparse))
        self.assertTrue(is_bipartite(sparse))

    def test_certificate_schemas_round_trip_and_reject_bad_permutations(self) -> None:
        isomorphism = GraphIsomorphismCertificate(
            source_payload_digest=digest("source"),
            target_payload_digest=digest("target"),
            old_to_new=(2, 0, 1),
        )
        self.assertEqual(
            GraphIsomorphismCertificate.from_bytes(isomorphism.to_bytes()),
            isomorphism,
        )
        with self.assertRaises(GraphSchemaError):
            replace(isomorphism, old_to_new=(0, 0, 2))
        with self.assertRaises(GraphSchemaError):
            GraphIsomorphismCertificate.from_dict(
                {**isomorphism.to_dict(), "old_to_new": [0, True, 2]}
            )

        canonical = GraphCanonicalizationCertificate(
            source_payload_digest=digest("source"),
            canonical_payload_digest=digest("canonical"),
            old_to_new=(),
            canonical_bits="",
        )
        self.assertEqual(
            GraphCanonicalizationCertificate.from_bytes(canonical.to_bytes()),
            canonical,
        )
        with self.assertRaises(GraphSchemaError):
            replace(canonical, algorithm="heuristic-v0")
        with self.assertRaises(GraphSchemaError):
            replace(canonical, canonical_bits="012")

    def test_odd_cycle_and_minimality_schemas_are_exact(self) -> None:
        witness = OddCycleWitness(
            graph_payload_digest=digest("graph"),
            cycle_vertices=(0, 1, 2, 3, 4),
        )
        self.assertEqual(OddCycleWitness.from_bytes(witness.to_bytes()), witness)
        for cycle in ((2, 1, 3), (0, 2, 1), (0, 1, 2, 3), (0, 1, 0)):
            with self.subTest(cycle=cycle), self.assertRaises(GraphSchemaError):
                replace(witness, cycle_vertices=cycle)

        certificate = VertexMinimalityCertificate(
            counterexample_graph_payload_digest=digest("graph"),
            ranges=(MaskRange(vertex_count=0, start_mask=0, stop_mask=1),),
            checked_count=1,
            counterexample_masks=(),
        )
        self.assertEqual(
            VertexMinimalityCertificate.from_bytes(certificate.to_bytes()),
            certificate,
        )
        with self.assertRaises(GraphSchemaError):
            replace(certificate, checked_count=True)
        with self.assertRaises(GraphSchemaError):
            replace(certificate, ranges=(None,))  # type: ignore[arg-type]
        with self.assertRaises(GraphSchemaError):
            replace(
                certificate,
                ranges=(
                    MaskRange(vertex_count=1, start_mask=0, stop_mask=1),
                    MaskRange(vertex_count=0, start_mask=0, stop_mask=1),
                ),
            )
        with self.assertRaises(GraphSchemaError):
            VertexMinimalityCertificate.from_dict(
                {**certificate.to_dict(), "counterexample_masks": [[0, False]]}
            )

    def test_c5_composite_is_canonical_and_cross_links_every_component(self) -> None:
        evidence = c5_counterexample_evidence()
        self.assertEqual(C5Counterexample.from_bytes(evidence.to_bytes()), evidence)
        self.assertEqual(len(evidence.to_bytes()), 1203)
        self.assertEqual(
            evidence.payload_digest,
            "sha256:ab76fc50a24105a3faf3e797dd291756eab1491077f206d302c0db8298b96f97",
        )
        value = evidence.to_dict()
        graph_digest = evidence.graph.payload_digest
        self.assertEqual(
            value["odd_cycle_witness"]["graph_payload_digest"], graph_digest
        )
        self.assertEqual(
            value["canonicalization_certificate"]["source_payload_digest"],
            graph_digest,
        )
        self.assertEqual(
            value["canonicalization_certificate"]["canonical_payload_digest"],
            graph_digest,
        )
        self.assertEqual(
            value["vertex_minimality_certificate"]
            ["counterexample_graph_payload_digest"],
            graph_digest,
        )

        mutations = (
            {**value, "extra": False},
            {**value, "graph": {**value["graph"], "vertex_count": 4}},
            {
                **value,
                "odd_cycle_witness": {
                    **value["odd_cycle_witness"],
                    "graph_payload_digest": digest("other graph"),
                },
            },
            {
                **value,
                "canonicalization_certificate": {
                    **value["canonicalization_certificate"],
                    "old_to_new": [1, 0, 2, 3, 4],
                },
            },
            {
                **value,
                "vertex_minimality_certificate": {
                    **value["vertex_minimality_certificate"],
                    "counterexample_graph_payload_digest": digest("other graph"),
                },
            },
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(GraphSchemaError):
                C5Counterexample.from_dict(mutation)


if __name__ == "__main__":
    unittest.main()
