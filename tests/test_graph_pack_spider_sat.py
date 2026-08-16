from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import random
import unittest

from proofgraph_graphs.errors import GraphCertificateError, GraphLimitError, GraphSchemaError
from proofgraph_sat.errors import SATSchemaError
from proofgraph_sat.models import SATModelCertificate
from proofgraph_sat.independent import independent_evaluate_assignment
from proofgraph_sat.sat import evaluate_assignment
from proofgraph_spiders.calibration import (
    six_arm_length_two_certificate,
    six_arm_length_two_instance,
)
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.graceful import is_graceful_labeling
from proofgraph_spiders.graphs import spider_edges
from proofgraph_spiders.sat_encoding import (
    MAX_ENCODED_SPIDER_EDGE_COUNT,
    build_graceful_spider_cnf,
    edge_difference_variable,
    graceful_labeling_from_sat_model,
    sat_model_for_graceful_labeling,
    verify_graceful_spider_cnf,
    vertex_label_variable,
)
from proofgraph_spiders.sat_encoding_independent import (
    verify_graceful_spider_cnf_independent,
)
from proofgraph_spiders.sat_models import GracefulSpiderCNFEncoding


ROOT = Path(__file__).resolve().parents[1]


class SpiderSATEncodingTests(unittest.TestCase):
    def test_exact_formula_identity_and_two_regenerators(self) -> None:
        instance = six_arm_length_two_instance()
        encoding, formula = build_graceful_spider_cnf(instance)
        self.assertEqual(encoding.vertex_count, 13)
        self.assertEqual(encoding.edge_count, 12)
        self.assertEqual(encoding.variable_count, 313)
        self.assertEqual(encoding.clause_count, 5690)
        self.assertEqual(encoding.total_literal_count, 13778)
        self.assertEqual(
            encoding.formula_payload_digest,
            "sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c",
        )
        self.assertEqual(
            encoding.payload_digest,
            "sha256:10e1561cdca0e1a2ebf1612a6d24927cd705446b98cba2d211bc17979cd9b542",
        )
        self.assertTrue(verify_graceful_spider_cnf(instance, encoding, formula))
        self.assertTrue(
            verify_graceful_spider_cnf_independent(instance, encoding, formula)
        )
        self.assertEqual(
            GracefulSpiderCNFEncoding.from_bytes(encoding.to_bytes()), encoding
        )
        self.assertNotIn(b"\r", formula)
        self.assertTrue(formula.endswith(b"\n"))

    def test_variable_map_is_dense_disjoint_and_exact(self) -> None:
        instance = six_arm_length_two_instance()
        labels = {
            vertex_label_variable(instance, vertex, label)
            for vertex in range(instance.vertex_count)
            for label in range(instance.vertex_count)
        }
        differences = {
            edge_difference_variable(instance, edge, difference)
            for edge in range(instance.edge_count)
            for difference in range(1, instance.edge_count + 1)
        }
        self.assertFalse(labels & differences)
        self.assertEqual(labels | differences, set(range(1, 314)))
        for bad in (True, -1, 13):
            with self.subTest(bad=bad):
                with self.assertRaises(GraphSchemaError):
                    vertex_label_variable(instance, bad, 0)

    def test_known_labeling_round_trips_through_exact_sat_model(self) -> None:
        instance = six_arm_length_two_instance()
        certificate = six_arm_length_two_certificate()
        encoding, formula, model = sat_model_for_graceful_labeling(
            instance, certificate
        )
        decoded = graceful_labeling_from_sat_model(
            instance, encoding, formula, model.to_bytes()
        )
        self.assertEqual(decoded, certificate)

    def test_direct_graceful_predicate_matches_cnf_on_permutation_sample(self) -> None:
        instance = six_arm_length_two_instance()
        encoding, formula = build_graceful_spider_cnf(instance)
        generator = random.Random(0x50524F4F464752415048)
        samples = [list(six_arm_length_two_certificate().vertex_labels)]
        for _ in range(31):
            labels = list(range(instance.vertex_count))
            generator.shuffle(labels)
            samples.append(labels)
        for ordinal, labels in enumerate(samples):
            bits = ["0"] * encoding.variable_count
            for vertex, label in enumerate(labels):
                bits[vertex_label_variable(instance, vertex, label) - 1] = "1"
            for edge_index, (left, right) in enumerate(spider_edges(instance)):
                difference = abs(labels[left] - labels[right])
                bits[
                    edge_difference_variable(instance, edge_index, difference) - 1
                ] = "1"
            values = "".join(bits)
            expected = is_graceful_labeling(instance, labels)
            with self.subTest(ordinal=ordinal, expected=expected):
                self.assertEqual(evaluate_assignment(formula, values), expected)
                self.assertEqual(
                    independent_evaluate_assignment(formula, values), expected
                )

    def test_formula_manifest_and_model_mutations_fail_closed(self) -> None:
        instance = six_arm_length_two_instance()
        certificate = six_arm_length_two_certificate()
        encoding, formula, model = sat_model_for_graceful_labeling(
            instance, certificate
        )
        mutations = (
            replace(encoding, clause_count=encoding.clause_count + 1),
            replace(encoding, formula_payload_digest="sha256:" + "0" * 64),
            replace(encoding, variable_count=encoding.variable_count + 1),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.assertFalse(
                    verify_graceful_spider_cnf(instance, mutation, formula)
                )
                self.assertFalse(
                    verify_graceful_spider_cnf_independent(
                        instance, mutation, formula
                    )
                )
        self.assertFalse(verify_graceful_spider_cnf(instance, encoding, formula[:-1]))
        wrong_bits = list(model.values)
        wrong_bits[0] = "1" if wrong_bits[0] == "0" else "0"
        wrong_model = SATModelCertificate(
            formula_payload_digest=model.formula_payload_digest,
            values="".join(wrong_bits),
            variable_count=model.variable_count,
        )
        with self.assertRaises(GraphCertificateError):
            graceful_labeling_from_sat_model(
                instance, encoding, formula, wrong_model.to_bytes()
            )

    def test_manifest_wire_and_public_types_are_strict(self) -> None:
        instance = six_arm_length_two_instance()
        encoding, formula = build_graceful_spider_cnf(instance)
        value = json.loads(encoding.to_bytes())
        value["schema_version"] = True
        with self.assertRaises(SATSchemaError):
            GracefulSpiderCNFEncoding.from_bytes(
                json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
            )
        with self.assertRaises(GraphSchemaError):
            verify_graceful_spider_cnf(instance, object(), formula)  # type: ignore[arg-type]
        with self.assertRaises(GraphSchemaError):
            verify_graceful_spider_cnf(instance, encoding, bytearray(formula))  # type: ignore[arg-type]

    def test_post_init_mutations_fail_closed_at_every_sat_boundary(self) -> None:
        instance = six_arm_length_two_instance()
        certificate = six_arm_length_two_certificate()
        encoding, formula = build_graceful_spider_cnf(instance)

        object.__setattr__(encoding, "schema_version", True)
        with self.assertRaises(SATSchemaError):
            verify_graceful_spider_cnf(instance, encoding, formula)
        with self.assertRaises(SATSchemaError):
            verify_graceful_spider_cnf_independent(instance, encoding, formula)

        corrupt_instance = six_arm_length_two_instance()
        object.__setattr__(corrupt_instance, "arm_lengths", (2,))
        with self.assertRaises(GraphSchemaError):
            build_graceful_spider_cnf(corrupt_instance)
        with self.assertRaises(GraphSchemaError):
            verify_graceful_spider_cnf_independent(
                corrupt_instance,
                GracefulSpiderCNFEncoding.from_bytes(
                    build_graceful_spider_cnf(instance)[0].to_bytes()
                ),
                formula,
            )

        class StringSubclass(str):
            pass

        corrupt_encoding_instance = six_arm_length_two_instance()
        object.__setattr__(
            corrupt_encoding_instance,
            "vertex_encoding",
            StringSubclass(corrupt_encoding_instance.vertex_encoding),
        )
        with self.assertRaises(GraphSchemaError):
            build_graceful_spider_cnf(corrupt_encoding_instance)

        object.__setattr__(certificate, "schema_version", True)
        with self.assertRaises(GraphSchemaError):
            sat_model_for_graceful_labeling(instance, certificate)

        corrupt_certificate = six_arm_length_two_certificate()
        object.__setattr__(corrupt_certificate, "vertex_labels", [0] * 13)
        with self.assertRaises(GraphSchemaError):
            sat_model_for_graceful_labeling(instance, corrupt_certificate)

        class BytesSubclass(bytes):
            pass

        with self.assertRaises(GraphSchemaError):
            SixArmSpiderInstance.from_bytes(BytesSubclass(instance.to_bytes()))
        with self.assertRaises(GraphSchemaError):
            type(certificate).from_bytes(BytesSubclass(certificate.to_bytes()))

    def test_encoding_cap_fails_before_large_formula_materialization(self) -> None:
        self.assertEqual(MAX_ENCODED_SPIDER_EDGE_COUNT, 32)
        boundary = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 22))
        encoding, formula = build_graceful_spider_cnf(boundary)
        self.assertTrue(verify_graceful_spider_cnf(boundary, encoding, formula))
        self.assertTrue(
            verify_graceful_spider_cnf_independent(boundary, encoding, formula)
        )
        over = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 23))
        with self.assertRaises(GraphLimitError):
            build_graceful_spider_cnf(over)

    def test_independent_module_import_boundary(self) -> None:
        source = ROOT / "src" / "proofgraph_spiders" / "sat_encoding_independent.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imported.update(
            "." * node.level + (node.module or "")
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        )
        forbidden = {
            "proofgraph_spiders.sat_encoding",
            "proofgraph_spiders.graphs",
            "proofgraph_spiders.graceful",
            "proofgraph_sat.dimacs",
            ".sat_encoding",
            ".graphs",
            ".graceful",
        }
        self.assertTrue(forbidden.isdisjoint(imported))


if __name__ == "__main__":
    unittest.main()
