from __future__ import annotations

import ast
from dataclasses import replace
import inspect
from itertools import permutations
import os
from pathlib import Path
import subprocess
import sys
import unittest

import proofgraph_graphs.c5_independent as independent_module
import proofgraph_graphs.verify as verifier_module
from proofgraph.canonical import sha256_digest
from proofgraph_graphs.c5 import c5_graph
from proofgraph_graphs.canonicalize import (
    canonicalize_graph,
    make_isomorphism_certificate,
)
from proofgraph_graphs.errors import GraphCertificateError, GraphLimitError
from proofgraph_graphs.models import SimpleGraph
from proofgraph_graphs.predicates import (
    complement,
    graph_from_mask,
    relabel_graph,
)
from proofgraph_graphs.verify import (
    verify_canonicalization_certificate,
    verify_isomorphism_certificate,
)


class GraphPackCanonicalizationTests(unittest.TestCase):
    def test_all_c5_relabelings_have_one_verified_canonical_form(self) -> None:
        graph = c5_graph()
        expected, expected_certificate = canonicalize_graph(graph)
        self.assertTrue(
            verify_canonicalization_certificate(
                graph, expected, expected_certificate
            )
        )
        for mapping in permutations(range(graph.vertex_count)):
            relabeled = relabel_graph(graph, mapping)
            canonical, certificate = canonicalize_graph(relabeled)
            self.assertEqual(canonical, expected)
            self.assertTrue(
                verify_canonicalization_certificate(
                    relabeled, canonical, certificate
                )
            )
            repeated, repeated_certificate = canonicalize_graph(canonical)
            self.assertEqual(repeated, canonical)
            self.assertTrue(
                verify_canonicalization_certificate(
                    canonical, repeated, repeated_certificate
                )
            )

    def test_c5_complement_is_isomorphic_but_nonisomorphic_graph_is_rejected(self) -> None:
        graph = c5_graph()
        other = complement(graph)
        certificate = make_isomorphism_certificate(graph, other)
        self.assertTrue(verify_isomorphism_certificate(graph, other, certificate))

        path = SimpleGraph(
            vertex_count=5,
            edges=((0, 1), (1, 2), (2, 3), (3, 4)),
        )
        with self.assertRaises(GraphCertificateError):
            make_isomorphism_certificate(graph, path)
        self.assertFalse(verify_isomorphism_certificate(graph, path, certificate))

    def test_canonical_certificate_mutations_are_rejected(self) -> None:
        source = c5_graph()
        canonical, certificate = canonicalize_graph(source)
        self.assertTrue(
            verify_canonicalization_certificate(source, canonical, certificate)
        )
        mutations = (
            replace(certificate, source_payload_digest=sha256_digest(b"wrong")),
            replace(certificate, canonical_payload_digest=sha256_digest(b"wrong")),
            replace(certificate, old_to_new=tuple(reversed(certificate.old_to_new))),
            replace(
                certificate,
                canonical_bits=(
                    ("1" if certificate.canonical_bits[0] == "0" else "0")
                    + certificate.canonical_bits[1:]
                ),
            ),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.assertFalse(
                    verify_canonicalization_certificate(source, canonical, mutation)
                )

    def test_bounded_algorithms_fail_instead_of_claiming_a_heuristic_result(self) -> None:
        large = SimpleGraph(vertex_count=9, edges=())
        with self.assertRaises(GraphLimitError):
            canonicalize_graph(large)
        with self.assertRaises(GraphLimitError):
            make_isomorphism_certificate(large, large)

        small = SimpleGraph(vertex_count=0, edges=())
        _, small_certificate = canonicalize_graph(small)
        with self.assertRaises(GraphLimitError):
            verify_canonicalization_certificate(large, large, small_certificate)

    def test_producer_and_independent_verifier_agree_through_order_four(self) -> None:
        for order in range(5):
            graph_count = 1 << (order * (order - 1) // 2)
            for mask in range(graph_count):
                graph = graph_from_mask(order, mask)
                canonical, certificate = canonicalize_graph(graph)
                self.assertTrue(
                    verify_canonicalization_certificate(
                        graph, canonical, certificate
                    )
                )
                isomorphism = make_isomorphism_certificate(graph, canonical)
                self.assertTrue(
                    verify_isomorphism_certificate(
                        graph, canonical, isomorphism
                    )
                )

    def test_checker_modules_do_not_import_producer_paths(self) -> None:
        forbidden = {
            "proofgraph_graphs.c5",
            "proofgraph_graphs.canonicalize",
            "proofgraph_graphs.predicates",
        }
        for module in (verifier_module, independent_module):
            source = inspect.getsource(module)
            tree = ast.parse(source)
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        package = module.__package__ or ""
                        base = package.split(".")[: -node.level + 1 or None]
                        imported.add(".".join((*base, node.module or "")))
                    elif node.module:
                        imported.add(node.module)
            self.assertTrue(
                forbidden.isdisjoint(imported),
                f"{Path(module.__file__).name} imports a producer path: {imported}",
            )

        script = """
import importlib.abc
import sys

blocked = {
    "proofgraph_graphs.c5",
    "proofgraph_graphs.canonicalize",
    "proofgraph_graphs.predicates",
}

class BlockProducerImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in blocked:
            raise RuntimeError(f"checker imported producer module {fullname}")
        return None

sys.meta_path.insert(0, BlockProducerImports())
import proofgraph_graphs.verify
import proofgraph_graphs.c5_independent
"""
        environment = os.environ.copy()
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
