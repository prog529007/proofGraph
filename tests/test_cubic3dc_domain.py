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
    FROZEN_SELECTION_POOL,
    FROZEN_SELECTION_QUERY_BYTES,
    graph_for_house_of_graphs_id,
    load_frozen_manifest,
    load_frozen_selection_pool,
    load_frozen_selection_query,
)
from proofgraph_cubic3dc.models import (
    EXACT_CANDIDATE_HOG_IDS,
    EXACT_GIRTH,
    EXACT_HOG_IDS,
    EXACT_SELECTION_COUNT,
    EXACT_SELECTION_POOL_DIGEST,
    EXACT_SELECTION_QUERY_DIGEST,
    ExactInstanceManifest,
    ExactSelectionPool,
    ThreeDecompositionCertificate,
)
from proofgraph_cubic3dc.predicates import verify_three_decomposition


ROOT = Path(__file__).resolve().parents[1]
PROBLEM_PATH = (
    ROOT / "problems" / "hoffmann_ostenhof_3dc_exact44_batch2"
)
MANIFEST_PATH = PROBLEM_PATH / "instances.json"
SELECTION_QUERY_PATH = PROBLEM_PATH / "selection_query.json"
SELECTION_POOL_PATH = PROBLEM_PATH / "selection_pool.json"


def _neighbors(graph: SimpleGraph) -> tuple[frozenset[int], ...]:
    rows = [set() for _ in range(graph.vertex_count)]
    for left, right in graph.edges:
        rows[left].add(right)
        rows[right].add(left)
    return tuple(frozenset(row) for row in rows)


def _is_connected(neighbors: tuple[frozenset[int], ...]) -> bool:
    reached = {0}
    frontier = [0]
    while frontier:
        vertex = frontier.pop()
        for adjacent in neighbors[vertex]:
            if adjacent not in reached:
                reached.add(adjacent)
                frontier.append(adjacent)
    return len(reached) == len(neighbors)


def _girth(neighbors: tuple[frozenset[int], ...]) -> int | None:
    best: int | None = None
    for root in range(len(neighbors)):
        distances = [-1] * len(neighbors)
        parents = [-1] * len(neighbors)
        distances[root] = 0
        frontier = [root]
        cursor = 0
        while cursor < len(frontier):
            vertex = frontier[cursor]
            cursor += 1
            for adjacent in neighbors[vertex]:
                if distances[adjacent] == -1:
                    distances[adjacent] = distances[vertex] + 1
                    parents[adjacent] = vertex
                    frontier.append(adjacent)
                elif parents[vertex] != adjacent:
                    length = distances[vertex] + distances[adjacent] + 1
                    best = length if best is None else min(best, length)
    return best


def _triangle_count(neighbors: tuple[frozenset[int], ...]) -> int:
    return sum(
        1
        for left in range(len(neighbors))
        for right in neighbors[left]
        if left < right
        for third in neighbors[left] & neighbors[right]
        if right < third
    )


def _petersen_minus_vertex_neighbors() -> tuple[frozenset[int], ...]:
    edges = {
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 4),
        (0, 4),
        (5, 7),
        (7, 9),
        (6, 9),
        (6, 8),
        (5, 8),
        (0, 5),
        (1, 6),
        (2, 7),
        (3, 8),
        (4, 9),
    }
    surviving = tuple(range(1, 10))
    relabel = {vertex: index for index, vertex in enumerate(surviving)}
    rows = [set() for _ in surviving]
    for left, right in edges:
        if left == 0 or right == 0:
            continue
        mapped_left = relabel[left]
        mapped_right = relabel[right]
        rows[mapped_left].add(mapped_right)
        rows[mapped_right].add(mapped_left)
    return tuple(frozenset(row) for row in rows)


def _has_ordinary_subgraph(
    host: tuple[frozenset[int], ...], pattern: tuple[frozenset[int], ...]
) -> bool:
    order: list[int] = []
    remaining = set(range(len(pattern)))
    while remaining:
        vertex = max(
            remaining,
            key=lambda item: (
                len(pattern[item] & set(order)),
                len(pattern[item]),
                -item,
            ),
        )
        order.append(vertex)
        remaining.remove(vertex)

    mapping: dict[int, int] = {}
    used: set[int] = set()

    def visit(index: int) -> bool:
        if index == len(order):
            return True
        pattern_vertex = order[index]
        mapped_neighbors = [
            mapping[item] for item in pattern[pattern_vertex] if item in mapping
        ]
        if mapped_neighbors:
            candidates = set(host[mapped_neighbors[0]])
            for mapped_neighbor in mapped_neighbors[1:]:
                candidates.intersection_update(host[mapped_neighbor])
        else:
            candidates = set(range(len(host)))
        for host_vertex in sorted(candidates - used):
            if len(host[host_vertex]) < len(pattern[pattern_vertex]):
                continue
            mapping[pattern_vertex] = host_vertex
            used.add(host_vertex)
            if visit(index + 1):
                return True
            used.remove(host_vertex)
            del mapping[pattern_vertex]
        return False

    return visit(0)


def _edge_centers_induced_p6(
    neighbors: tuple[frozenset[int], ...], center_left: int, center_right: int
) -> bool:
    for inner_left in neighbors[center_left] - {center_right}:
        for outer_left in neighbors[inner_left] - {center_left}:
            for inner_right in neighbors[center_right] - {center_left}:
                for outer_right in neighbors[inner_right] - {center_right}:
                    path = (
                        outer_left,
                        inner_left,
                        center_left,
                        center_right,
                        inner_right,
                        outer_right,
                    )
                    if len(set(path)) != len(path):
                        continue
                    induced_edges = {
                        (left, right)
                        for left in range(len(path))
                        for right in range(left + 1, len(path))
                        if path[right] in neighbors[path[left]]
                    }
                    if induced_edges == {
                        (0, 1),
                        (1, 2),
                        (2, 3),
                        (3, 4),
                        (4, 5),
                    }:
                        return True
    return False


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
            "sha256:978e9031076568b9132c1c442be6e43c5149134b4577e45fbe67b63ccb93e4eb",
        )

        expected = {
            25159: "sha256:05bab7aad1c67be89129f5dd5b8349c3976676b3eb4ba99ef120090dd3639562",
            31145: "sha256:fbc5ca3b2aeb93d40b4630212abf1fa14214c6ee730951fc4bbc91eb75855735",
            31147: "sha256:2f73ec4f71ba2538a45963bfd73722d67cc436be9a88fc5e4f0b5fb2f464a543",
        }
        self.assertEqual(
            tuple(item.house_of_graphs_id for item in FROZEN_INSTANCES),
            EXACT_HOG_IDS,
        )
        for item in FROZEN_INSTANCES:
            with self.subTest(house_of_graphs_id=item.house_of_graphs_id):
                graph = graph_for_house_of_graphs_id(item.house_of_graphs_id)
                self.assertEqual(graph.vertex_count, 44)
                self.assertEqual(len(graph.edges), 66)
                self.assertEqual(graph.payload_digest, expected[item.house_of_graphs_id])
                self.assertEqual(graph, decode_graph6(item.graph6))

                neighbors = _neighbors(graph)
                self.assertEqual({len(row) for row in neighbors}, {3})
                self.assertTrue(_is_connected(neighbors))
                self.assertEqual(_girth(neighbors), EXACT_GIRTH)
                self.assertEqual(_triangle_count(neighbors), 0)
                self.assertFalse(
                    _has_ordinary_subgraph(
                        neighbors, _petersen_minus_vertex_neighbors()
                    )
                )
                self.assertTrue(
                    all(
                        _edge_centers_induced_p6(neighbors, left, right)
                        for left, right in graph.edges
                    )
                )

    def test_result_free_query_pool_and_objective_selection_are_frozen(self) -> None:
        query_payload = SELECTION_QUERY_PATH.read_bytes()
        pool_payload = SELECTION_POOL_PATH.read_bytes()

        self.assertEqual(query_payload, FROZEN_SELECTION_QUERY_BYTES + b"\n")
        query = load_frozen_selection_query(query_payload)
        self.assertEqual(
            sha256_digest(query_payload[:-1]), EXACT_SELECTION_QUERY_DIGEST
        )
        self.assertEqual(
            {item["invariantId"] for item in query["invariantEnquiries"]},
            {8, 9, 10, 12, 15, 20, 30, 39},
        )
        self.assertEqual(query["subgraphEnquiries"], [])
        self.assertEqual(query["textEnquiries"], [])

        self.assertEqual(pool_payload, FROZEN_SELECTION_POOL.to_bytes() + b"\n")
        self.assertEqual(
            load_frozen_selection_pool(pool_payload), FROZEN_SELECTION_POOL
        )
        self.assertEqual(
            sha256_digest(pool_payload[:-1]), EXACT_SELECTION_POOL_DIGEST
        )
        self.assertEqual(len(EXACT_CANDIDATE_HOG_IDS), 31)
        self.assertEqual(
            EXACT_CANDIDATE_HOG_IDS,
            tuple(sorted(set(EXACT_CANDIDATE_HOG_IDS))),
        )
        self.assertEqual(
            EXACT_HOG_IDS,
            EXACT_CANDIDATE_HOG_IDS[:EXACT_SELECTION_COUNT],
        )
        self.assertEqual(
            tuple(item.house_of_graphs_id for item in FROZEN_INSTANCES),
            EXACT_CANDIDATE_HOG_IDS[:EXACT_SELECTION_COUNT],
        )

        result_free_projection = (query_payload + pool_payload).decode("utf-8").lower()
        for forbidden in (
            "certificate",
            "decomposition",
            "proof_status",
            "proof_outcome",
            "solver_result",
            "witness",
        ):
            self.assertNotIn(forbidden, result_free_projection)

        checked_in_names = {path.name for path in PROBLEM_PATH.iterdir()}
        self.assertTrue(
            {
                "README.md",
                "instances.json",
                "literature.md",
                "selection_pool.json",
                "selection_query.json",
                "statement.md",
            }.issubset(checked_in_names)
        )
        self.assertTrue(
            checked_in_names.isdisjoint(
                {"certificate.json", "finder-output.json", "result.json"}
            )
        )

    def test_selection_provenance_rejects_reordering_and_substitution(self) -> None:
        raw_pool = json.loads(SELECTION_POOL_PATH.read_text(encoding="utf-8"))
        raw_pool["candidate_ids"][0:2] = reversed(raw_pool["candidate_ids"][0:2])
        with self.assertRaises(GraphSchemaError):
            ExactSelectionPool.from_bytes(canonical_json_bytes(raw_pool))

        raw_pool = json.loads(SELECTION_POOL_PATH.read_text(encoding="utf-8"))
        raw_pool["candidate_ids"][-1] = 31206
        internally_valid_but_not_frozen = ExactSelectionPool.from_bytes(
            canonical_json_bytes(raw_pool)
        )
        with self.assertRaises(GraphSchemaError):
            load_frozen_selection_pool(internally_valid_but_not_frozen.to_bytes())

        raw_query = json.loads(SELECTION_QUERY_PATH.read_text(encoding="utf-8"))
        raw_query["invariantEnquiries"][0]["value"] = 46
        with self.assertRaises(GraphSchemaError):
            load_frozen_selection_query(canonical_json_bytes(raw_query))

    def test_graph6_decode_has_the_bound_labeling_and_is_fail_closed(self) -> None:
        expected_neighbors = {
            25159: ((0, (1, 2, 3)), (43, (1, 38, 40))),
            31145: ((0, (1, 2, 3)), (43, (1, 40, 42))),
            31147: ((0, (1, 2, 3)), (43, (1, 31, 40))),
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
            exact[:-1] + "@",  # one of the two padding bits becomes nonzero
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
            house_of_graphs_id=25159,
            source_url="https://houseofgraphs.org/api/graphs/25159",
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
