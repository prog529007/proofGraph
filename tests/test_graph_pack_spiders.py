from __future__ import annotations

import ast
from dataclasses import replace
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.artifacts import get_artifact_kind_registration
from proofgraph_graphs.errors import (
    GraphLimitError,
    GraphSchemaError,
)
from proofgraph_spiders.graceful import (
    graceful_edge_differences,
    is_graceful_labeling,
    make_graceful_labeling_certificate,
    verify_graceful_labeling,
)
import proofgraph_spiders.independent as independent_module
from proofgraph_spiders.calibration import (
    SIX_ARM_LENGTH_TWO_LABELS,
    six_arm_length_two_certificate,
    six_arm_length_two_instance,
    verify_six_arm_length_two_calibration,
)
from proofgraph_spiders.independent import (
    independent_spider_edges,
    independent_spider_graph_payload_digest,
    verify_graceful_labeling_independent,
)
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SIX_ARM_SPIDER_VERTEX_ENCODING,
    SixArmSpiderInstance,
)
from proofgraph_spiders.graphs import spider_edges, spider_graph


ROOT = Path(__file__).resolve().parents[1]


class GraphPackSpiderTests(unittest.TestCase):
    def test_instance_has_one_canonical_wire_form_and_explicit_vertices(self) -> None:
        instance = six_arm_length_two_instance()
        expected = (
            b'{"arm_lengths":[2,2,2,2,2,2],"schema_version":1,'
            b'"vertex_encoding":"hub-zero-arms-contiguous-outward-v1"}'
        )
        self.assertEqual(instance.to_bytes(), expected)
        self.assertEqual(SixArmSpiderInstance.from_bytes(expected), instance)
        self.assertEqual(
            instance.payload_digest,
            "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423",
        )
        self.assertEqual(instance.edge_count, 12)
        self.assertEqual(instance.vertex_count, 13)
        self.assertEqual(instance.arm_vertices(0), (1, 2))
        self.assertEqual(instance.arm_vertices(5), (11, 12))

    def test_instance_rejects_noncanonical_or_ambiguous_profiles(self) -> None:
        malformed_profiles = (
            (2, 2, 2, 2, 2),
            (2, 2, 2, 2, 2, 2, 2),
            (1, 2, 2, 2, 2, 2),
            (2, 2, 2, 2, 3, 2),
            (2, 2, 2, 2, 2, True),
        )
        for arm_lengths in malformed_profiles:
            with self.subTest(arm_lengths=arm_lengths), self.assertRaises(
                GraphSchemaError
            ):
                SixArmSpiderInstance(arm_lengths=arm_lengths)

        with self.assertRaises(GraphSchemaError):
            SixArmSpiderInstance(arm_lengths=[2] * 6)  # type: ignore[arg-type]
        with self.assertRaises(GraphSchemaError):
            SixArmSpiderInstance(
                arm_lengths=(2,) * 6,
                vertex_encoding="implicit-unspecified-v0",
            )
        with self.assertRaises(GraphSchemaError):
            six_arm_length_two_instance().arm_vertices(6)
        with self.assertRaises(GraphSchemaError):
            six_arm_length_two_instance().arm_vertices(True)

    def test_instance_json_boundary_is_exact_and_canonical(self) -> None:
        instance = six_arm_length_two_instance()
        value = instance.to_dict()
        invalid_payloads = (
            json.dumps(value).encode("utf-8"),
            canonical_json_bytes({**value, "extra": False}),
            canonical_json_bytes({**value, "schema_version": True}),
            canonical_json_bytes({**value, "arm_lengths": [2] * 5 + [True]}),
            (
                b'{"arm_lengths":[2,2,2,2,2,2],"schema_version":1,'
                b'"schema_version":1,"vertex_encoding":'
                b'"hub-zero-arms-contiguous-outward-v1"}'
            ),
        )
        for payload in invalid_payloads:
            with self.subTest(payload=payload), self.assertRaises(GraphSchemaError):
                SixArmSpiderInstance.from_bytes(payload)

        with self.assertRaises(GraphSchemaError):
            SixArmSpiderInstance.from_dict(
                {
                    "arm_lengths": (2,) * 6,
                    "schema_version": 1,
                    "vertex_encoding": SIX_ARM_SPIDER_VERTEX_ENCODING,
                }
            )

    def test_graph_conversion_uses_the_frozen_vertex_convention(self) -> None:
        instance = six_arm_length_two_instance()
        expected_edges = (
            (0, 1),
            (0, 3),
            (0, 5),
            (0, 7),
            (0, 9),
            (0, 11),
            (1, 2),
            (3, 4),
            (5, 6),
            (7, 8),
            (9, 10),
            (11, 12),
        )
        graph = spider_graph(instance)
        self.assertEqual(spider_edges(instance), expected_edges)
        self.assertEqual(independent_spider_edges(instance), expected_edges)
        self.assertEqual(graph.vertex_count, 13)
        self.assertEqual(graph.edges, expected_edges)
        self.assertEqual(
            graph.payload_digest,
            "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c",
        )
        self.assertEqual(
            independent_spider_graph_payload_digest(instance), graph.payload_digest
        )

    def test_known_positive_calibration_passes_both_complete_paths(self) -> None:
        instance = six_arm_length_two_instance()
        certificate = six_arm_length_two_certificate()
        self.assertEqual(
            certificate.vertex_labels,
            SIX_ARM_LENGTH_TWO_LABELS,
        )
        self.assertEqual(
            graceful_edge_differences(instance, certificate.vertex_labels),
            (12, 10, 9, 4, 6, 3, 11, 8, 2, 7, 1, 5),
        )
        self.assertEqual(
            set(graceful_edge_differences(instance, certificate.vertex_labels)),
            set(range(1, 13)),
        )
        self.assertTrue(is_graceful_labeling(instance, certificate.vertex_labels))
        self.assertTrue(verify_graceful_labeling(instance, certificate))
        self.assertTrue(
            verify_graceful_labeling_independent(instance, certificate)
        )
        self.assertTrue(verify_six_arm_length_two_calibration())

    def test_certificate_wire_is_strict_but_semantic_failures_can_be_parsed(self) -> None:
        instance = six_arm_length_two_instance()
        certificate = six_arm_length_two_certificate()
        self.assertEqual(
            GracefulLabelingCertificate.from_bytes(certificate.to_bytes()),
            certificate,
        )

        mathematically_invalid = (
            certificate.vertex_labels[:-1],
            (0,) * instance.vertex_count,
            (-1, *certificate.vertex_labels[1:]),
            (13, *certificate.vertex_labels[1:]),
        )
        for labels in mathematically_invalid:
            with self.subTest(labels=labels):
                candidate = replace(certificate, vertex_labels=labels)
                replayed = GracefulLabelingCertificate.from_bytes(
                    candidate.to_bytes()
                )
                self.assertFalse(verify_graceful_labeling(instance, replayed))
                self.assertFalse(
                    verify_graceful_labeling_independent(instance, replayed)
                )

        with self.assertRaises(GraphSchemaError):
            replace(certificate, vertex_labels=[0] * 13)  # type: ignore[arg-type]
        with self.assertRaises(GraphSchemaError):
            GracefulLabelingCertificate.from_dict(
                {**certificate.to_dict(), "vertex_labels": [0] * 12 + [True]}
            )
        with self.assertRaises(GraphSchemaError):
            GracefulLabelingCertificate.from_bytes(
                canonical_json_bytes({**certificate.to_dict(), "extra": 0})
            )

    def test_digest_and_label_mutations_fail_both_verifiers(self) -> None:
        instance = six_arm_length_two_instance()
        certificate = six_arm_length_two_certificate()
        swapped = list(certificate.vertex_labels)
        swapped[1], swapped[2] = swapped[2], swapped[1]
        mutations = (
            replace(
                certificate,
                instance_payload_digest=sha256_digest(b"another instance"),
            ),
            replace(
                certificate,
                graph_payload_digest=sha256_digest(b"another graph"),
            ),
            replace(certificate, vertex_labels=tuple(swapped)),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.assertFalse(verify_graceful_labeling(instance, mutation))
                self.assertFalse(
                    verify_graceful_labeling_independent(instance, mutation)
                )

        other = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 3))
        self.assertFalse(verify_graceful_labeling(other, certificate))
        self.assertFalse(
            verify_graceful_labeling_independent(other, certificate)
        )

    def test_candidate_constructor_binds_but_does_not_self_validate(self) -> None:
        instance = six_arm_length_two_instance()
        invalid = make_graceful_labeling_certificate(instance, (0,) * 13)
        graph = spider_graph(instance)
        self.assertEqual(invalid.instance_payload_digest, instance.payload_digest)
        self.assertEqual(invalid.graph_payload_digest, graph.payload_digest)
        self.assertFalse(verify_graceful_labeling(instance, invalid))
        self.assertFalse(verify_graceful_labeling_independent(instance, invalid))

    def test_independent_checker_imports_no_primary_or_graph_model_path(self) -> None:
        tree = ast.parse(inspect.getsource(independent_module))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 1 and node.module:
                    imported.add(f"proofgraph_spiders.{node.module}")
                elif node.module:
                    imported.add(node.module)
        forbidden = {
            "proofgraph_graphs.canonicalize",
            "proofgraph_spiders.graceful",
            "proofgraph_graphs.models",
            "proofgraph_graphs.predicates",
            "proofgraph_spiders.graphs",
        }
        self.assertTrue(forbidden.isdisjoint(imported), imported)

        script = """
import importlib.abc
import sys

blocked = {
    "proofgraph_graphs.canonicalize",
    "proofgraph_spiders.graceful",
    "proofgraph_graphs.models",
    "proofgraph_graphs.predicates",
    "proofgraph_spiders.graphs",
}

class BlockPrimaryImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in blocked:
            raise RuntimeError(f"independent checker imported {fullname}")
        return None

sys.meta_path.insert(0, BlockPrimaryImports())
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)
from proofgraph_spiders.independent import (
    independent_spider_graph_payload_digest,
    verify_graceful_labeling_independent,
)

instance = SixArmSpiderInstance(arm_lengths=(2,2,2,2,2,2))
certificate = GracefulLabelingCertificate(
    instance_payload_digest=instance.payload_digest,
    graph_payload_digest=independent_spider_graph_payload_digest(instance),
    vertex_labels=(0,12,1,10,2,9,7,4,11,6,5,3,8),
)
raise SystemExit(0 if verify_graceful_labeling_independent(instance, certificate) else 1)
"""
        environment = os.environ.copy()
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = str(ROOT / "src") + (
            os.pathsep + existing if existing else ""
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_extension_is_incubating_and_materialization_is_bounded(self) -> None:
        for kind in (
            "proofgraph.graphs/SixArmSpiderInstance@1",
            "proofgraph.graphs/GracefulLabelingCertificate@1",
        ):
            with self.subTest(kind=kind), self.assertRaises(GraphSchemaError):
                get_artifact_kind_registration(kind)

        oversized = SixArmSpiderInstance(
            arm_lengths=(2, 2, 2, 2, 2, 65_527)
        )
        self.assertEqual(oversized.edge_count, 65_537)
        with self.assertRaises(GraphLimitError):
            spider_graph(oversized)
        with self.assertRaises(GraphLimitError):
            independent_spider_graph_payload_digest(oversized)


if __name__ == "__main__":
    unittest.main()
