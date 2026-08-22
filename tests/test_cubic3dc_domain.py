from __future__ import annotations

import ast
from dataclasses import replace
import inspect
from itertools import product
import json
from pathlib import Path
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph

from proofgraph_cubic3dc.graph6 import decode_graph6
import proofgraph_cubic3dc.independent as independent_module
from proofgraph_cubic3dc.independent import (
    verify_three_decomposition_independent,
)
from proofgraph_cubic3dc.instances import (
    FROZEN_INSTANCES,
    FROZEN_MANIFEST,
    graph_for_house_of_graphs_id,
    load_frozen_manifest,
)
from proofgraph_cubic3dc.models import (
    EXACT_HOG_IDS,
    ExactInstanceManifest,
    ThreeDecompositionCertificate,
)
from proofgraph_cubic3dc.predicates import verify_three_decomposition


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = (
    ROOT / "problems" / "hoffmann_ostenhof_3dc_exact30" / "instances.json"
)


def _k4() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=4,
        edges=((0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)),
    )


def _certificate(
    graph: SimpleGraph, colors: tuple[str, ...]
) -> ThreeDecompositionCertificate:
    return ThreeDecompositionCertificate(
        graph_payload_digest=graph.payload_digest,
        edge_colors=colors,
    )


class CubicThreeDecompositionDomainTests(unittest.TestCase):
    def test_frozen_manifest_bytes_and_exact_graph_identities(self) -> None:
        payload = MANIFEST_PATH.read_bytes()
        self.assertEqual(payload, FROZEN_MANIFEST.to_bytes() + b"\n")
        self.assertEqual(load_frozen_manifest(payload), FROZEN_MANIFEST)
        self.assertEqual(
            FROZEN_MANIFEST.payload_digest,
            "sha256:826e18d1794708266223d8811a86b1f81256cd50311dd6e4141ca90fd376cb1f",
        )

        expected = {
            30869: "sha256:c207d1a9d1d969e75155e3a61de5a30c3e2236f852a6cf9a3fde7033c64fed70",
            30871: "sha256:400a035b0b1230734900b5c4d97d0ced3f9a3c445fc0706b1cdd4e2af5d94b43",
            30873: "sha256:fe096d1006e1f7999c48bd3a62845e4ff2281839811ab34b4f3cdd35fdd1e5a1",
        }
        self.assertEqual(
            tuple(item.house_of_graphs_id for item in FROZEN_INSTANCES),
            EXACT_HOG_IDS,
        )
        for item in FROZEN_INSTANCES:
            with self.subTest(house_of_graphs_id=item.house_of_graphs_id):
                graph = graph_for_house_of_graphs_id(item.house_of_graphs_id)
                self.assertEqual(graph.vertex_count, 30)
                self.assertEqual(len(graph.edges), 45)
                self.assertEqual(graph.payload_digest, expected[item.house_of_graphs_id])
                self.assertEqual(graph, decode_graph6(item.graph6))

                degrees = [0] * graph.vertex_count
                for left, right in graph.edges:
                    degrees[left] += 1
                    degrees[right] += 1
                self.assertEqual(set(degrees), {3})

    def test_graph6_decode_has_the_bound_labeling_and_is_fail_closed(self) -> None:
        expected_neighbors = {
            30869: ((0, (1, 2, 3)), (29, (3, 6, 9))),
            30871: ((0, (1, 2, 3)), (29, (3, 20, 28))),
            30873: ((0, (1, 2, 3)), (29, (1, 25, 28))),
        }
        for item in FROZEN_INSTANCES:
            graph = decode_graph6(item.graph6)
            for vertex, expected in expected_neighbors[item.house_of_graphs_id]:
                observed = tuple(
                    sorted(
                        right if left == vertex else left
                        for left, right in graph.edges
                        if left == vertex or right == vertex
                    )
                )
                self.assertEqual(observed, expected)

        exact = FROZEN_INSTANCES[0].graph6
        malformed = (
            "",
            exact + "\n",
            exact[:-1],
            ":" + exact[1:],
            "~???",
            exact[:-1] + "@",  # one of the three padding bits becomes nonzero
        )
        for value in malformed:
            with self.subTest(value=repr(value)):
                with self.assertRaises(GraphSchemaError):
                    decode_graph6(value)
        with self.assertRaises(GraphSchemaError):
            decode_graph6(b"]")  # type: ignore[arg-type]

    def test_manifest_rejects_corruption_and_alternate_valid_graph(self) -> None:
        raw = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        raw["instances"][0]["graph6"] = raw["instances"][0]["graph6"][:-1] + "@"
        with self.assertRaises(GraphSchemaError):
            ExactInstanceManifest.from_bytes(canonical_json_bytes(raw))
        with self.assertRaises(GraphSchemaError):
            ExactInstanceManifest.from_bytes(MANIFEST_PATH.read_bytes() + b"\n")

        alternate_first = replace(
            FROZEN_INSTANCES[1],
            house_of_graphs_id=30869,
            source_url="https://houseofgraphs.org/api/graphs/30869",
        )
        internally_valid_but_not_frozen = ExactInstanceManifest(
            instances=(alternate_first, *FROZEN_INSTANCES[1:])
        )
        with self.assertRaises(GraphSchemaError):
            load_frozen_manifest(internally_valid_but_not_frozen.to_bytes())

    def test_k4_positive_certificate_round_trips_and_passes_both_paths(self) -> None:
        graph = _k4()
        certificate = _certificate(graph, ("G", "G", "G", "R", "R", "R"))
        self.assertEqual(
            ThreeDecompositionCertificate.from_bytes(certificate.to_bytes()),
            certificate,
        )
        self.assertTrue(verify_three_decomposition(graph, certificate))
        self.assertTrue(
            verify_three_decomposition_independent(graph, certificate)
        )

    def test_both_checkers_reject_binding_and_semantic_corruptions(self) -> None:
        graph = _k4()
        candidates = (
            replace(
                _certificate(graph, ("G", "G", "G", "R", "R", "R")),
                graph_payload_digest=sha256_digest(b"another graph"),
            ),
            _certificate(graph, ("G", "G", "G", "R", "R")),
            _certificate(graph, ("G", "G", "G", "R", "R", "R", "B")),
            _certificate(graph, ("G",) * 6),
            _certificate(graph, ("R",) * 6),
            _certificate(graph, ("G", "G", "G", "B", "B", "R")),
        )
        for certificate in candidates:
            with self.subTest(colors=certificate.edge_colors):
                self.assertFalse(verify_three_decomposition(graph, certificate))
                self.assertFalse(
                    verify_three_decomposition_independent(graph, certificate)
                )

        with self.assertRaises(GraphSchemaError):
            _certificate(graph, ("G", "G", "G", "R", "R", "X"))

        cycle = SimpleGraph(
            vertex_count=4,
            edges=((0, 1), (0, 3), (1, 2), (2, 3)),
        )
        noncubic = _certificate(cycle, ("G", "B", "G", "G"))
        self.assertFalse(verify_three_decomposition(cycle, noncubic))
        self.assertFalse(verify_three_decomposition_independent(cycle, noncubic))

    def test_primary_and_independent_polarity_agree_on_every_k4_coloring(self) -> None:
        graph = _k4()
        accepted = 0
        for colors in product(("B", "G", "R"), repeat=len(graph.edges)):
            certificate = _certificate(graph, colors)
            primary = verify_three_decomposition(graph, certificate)
            independent = verify_three_decomposition_independent(graph, certificate)
            self.assertEqual(primary, independent, colors)
            accepted += int(primary)
        self.assertEqual(accepted, 4)

    def test_independent_checker_does_not_import_primary_implementation(self) -> None:
        tree = ast.parse(inspect.getsource(independent_module))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 1 and node.module:
                    imported.add(f"proofgraph_cubic3dc.{node.module}")
                elif node.module:
                    imported.add(node.module)
        forbidden = {
            "proofgraph_cubic3dc.graph6",
            "proofgraph_cubic3dc.instances",
            "proofgraph_cubic3dc.predicates",
        }
        self.assertTrue(forbidden.isdisjoint(imported), imported)


if __name__ == "__main__":
    unittest.main()
