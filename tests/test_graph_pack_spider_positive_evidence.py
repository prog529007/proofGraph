from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import unittest

from proofgraph_graphs.errors import GraphPackError
from proofgraph_sat.errors import SATError, SATSafetyLimitError, SATSchemaError
from proofgraph_spiders.calibration import (
    SIX_ARM_LENGTH_TWO_LABELS,
    six_arm_length_two_certificate,
    six_arm_length_two_instance,
)
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.positive_evidence import (
    assemble_s2x6_cadical_positive_candidate,
    verify_s2x6_cadical_positive_candidate,
)
from proofgraph_spiders.positive_evidence_independent import (
    verify_s2x6_cadical_positive_candidate_independent,
)
from proofgraph_spiders.positive_models import (
    CADICAL_S2X6_BINARY_DIGEST,
    MAX_SPIDER_POSITIVE_MANIFEST_BYTES,
    ROLE_ORDER,
    S2X6_SOLVER_VERTEX_LABELS,
    SpiderPositiveEvidenceManifest,
)
from proofgraph_spiders.sat_encoding import (
    build_graceful_spider_cnf,
    sat_model_for_graceful_labeling,
)


ROOT = Path(__file__).resolve().parents[1]
RESULT = ROOT / "sat_cadical" / "fixtures" / "spider_s2x6.result"
REJECTION = (SATError, GraphPackError)


def _canonical(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


class SpiderPositiveEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result_payload = RESULT.read_bytes()
        cls.manifest_payload, cls.payloads = (
            assemble_s2x6_cadical_positive_candidate(cls.result_payload)
        )
        cls.manifest = SpiderPositiveEvidenceManifest.from_bytes(
            cls.manifest_payload
        )

    def assert_rejected_both(
        self,
        manifest_payload: bytes,
        payloads: tuple[tuple[str, bytes], ...],
    ) -> None:
        with self.assertRaises(REJECTION):
            verify_s2x6_cadical_positive_candidate(manifest_payload, payloads)
        with self.assertRaises(REJECTION):
            verify_s2x6_cadical_positive_candidate_independent(
                manifest_payload, payloads
            )

    def rebound(
        self,
        role: str,
        payload: bytes,
        *,
        manifest_payload: bytes | None = None,
        payloads: tuple[tuple[str, bytes], ...] | None = None,
    ) -> tuple[bytes, tuple[tuple[str, bytes], ...]]:
        value = json.loads(manifest_payload or self.manifest_payload)
        bindings = list(payloads or self.payloads)
        index = ROLE_ORDER.index(role)
        value["components"][index]["byte_count"] = len(payload)
        value["components"][index]["payload_digest"] = _digest(payload)
        bindings[index] = (role, payload)
        if role == "instance":
            value["singleton_scope"]["instance_payload_digest"] = _digest(payload)
        return _canonical(value), tuple(bindings)

    def test_exact_seven_link_manifest_is_singleton_positive_and_authority_inert(
        self,
    ) -> None:
        self.assertEqual(
            tuple(component.role for component in self.manifest.components),
            ROLE_ORDER,
        )
        self.assertEqual(self.manifest.evidence_polarity, "positive")
        self.assertEqual(self.manifest.authorization_ceiling, "exact-s2x6-only")
        self.assertEqual(self.manifest.singleton_scope.cardinality, 1)
        self.assertEqual(
            self.manifest.singleton_scope.arm_lengths, (2, 2, 2, 2, 2, 2)
        )
        self.assertFalse(self.manifest.negative_evidence_authorized)
        self.assertFalse(self.manifest.universal_spider_claim_established)
        self.assertFalse(self.manifest.proofgraph_authorized)
        self.assertEqual(
            self.manifest.solver_identity.solver_binary_payload_digest,
            CADICAL_S2X6_BINARY_DIGEST,
        )
        self.assertEqual(self.manifest.solver_identity.exit_code, 10)
        self.assertEqual(self.manifest.to_bytes(), self.manifest_payload)
        value = self.manifest.to_dict()
        self.assertNotIn("root_scope", value)
        self.assertNotIn("root_claim", value)
        self.assertNotIn("refutation", value)
        for component, (role, payload) in zip(
            self.manifest.components, self.payloads
        ):
            self.assertEqual(component.role, role)
            self.assertEqual(component.byte_count, len(payload))
            self.assertEqual(component.payload_digest, _digest(payload))

    def test_real_locked_chain_passes_both_semantic_routes(self) -> None:
        primary = verify_s2x6_cadical_positive_candidate(
            self.manifest_payload, self.payloads
        )
        independent = verify_s2x6_cadical_positive_candidate_independent(
            self.manifest_payload, self.payloads
        )
        for result in (primary, independent):
            self.assertEqual(result.vertex_labels, S2X6_SOLVER_VERTEX_LABELS)
            self.assertEqual(result.authorization_ceiling, "exact-s2x6-only")
            self.assertFalse(result.negative_evidence_authorized)
            self.assertFalse(result.universal_spider_claim_established)
            self.assertFalse(result.proofgraph_authorized)
            self.assertEqual(
                result.formula_payload_digest,
                "sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c",
            )
            self.assertEqual(
                result.sat_model_payload_digest,
                "sha256:ae3e4b88a92b3910dd5dc9dba52660d6cd0c1f576704f7394c0ed7d613106913",
            )
            self.assertEqual(
                result.graceful_labeling_payload_digest,
                "sha256:16f0525e582c273c7c05813b0e5db1eef6a26e2eb856f696b105dde874f99df2",
            )

    def test_existing_uniform_two_labeling_cannot_replace_solver_witness(self) -> None:
        uniform = six_arm_length_two_certificate()
        self.assertEqual(uniform.vertex_labels, SIX_ARM_LENGTH_TWO_LABELS)
        self.assertNotEqual(uniform.vertex_labels, S2X6_SOLVER_VERTEX_LABELS)
        manifest, payloads = self.rebound(
            "graceful_labeling", uniform.to_bytes()
        )
        self.assert_rejected_both(manifest, payloads)

        _encoding, _formula, uniform_model = sat_model_for_graceful_labeling(
            six_arm_length_two_instance(), uniform
        )
        manifest, payloads = self.rebound("sat_model", uniform_model.to_bytes())
        self.assert_rejected_both(manifest, payloads)

    def test_authority_scope_and_forbidden_root_fields_fail_closed(self) -> None:
        mutations: list[bytes] = []
        for path, replacement in (
            (("evidence_polarity",), "negative"),
            (("authorization_ceiling",), "all-six-arm-spiders"),
            (("negative_evidence_authorized",), True),
            (("universal_spider_claim_established",), True),
            (("proofgraph_authorized",), True),
            (("singleton_scope", "cardinality"), 2),
            (("singleton_scope", "arm_lengths"), [2, 2, 2, 2, 2, 3]),
            (("singleton_scope", "scope_profile"), "universal"),
        ):
            value = json.loads(self.manifest_payload)
            target = value
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = replacement
            mutations.append(_canonical(value))
        for forbidden in (
            "root_scope",
            "root_claim",
            "refutation",
            "negative_evidence",
        ):
            value = json.loads(self.manifest_payload)
            value[forbidden] = {}
            mutations.append(_canonical(value))
        for mutation in mutations:
            with self.subTest(mutation=mutation[:100]):
                self.assert_rejected_both(mutation, self.payloads)

    def test_solver_identity_exit_profile_binary_and_source_mutations_fail(self) -> None:
        for key, replacement in (
            ("exit_code", 20),
            ("semantic_status", "UNSATISFIABLE"),
            ("producer_profile", "cadical-unpinned"),
            ("solver_version", "2.1.2"),
            ("solver_source_commit", "0" * 40),
            ("solver_binary_payload_digest", "sha256:" + "0" * 64),
        ):
            value = json.loads(self.manifest_payload)
            value["solver_identity"][key] = replacement
            self.assert_rejected_both(_canonical(value), self.payloads)

    def test_role_type_profile_cardinality_order_and_binding_mutations_fail(self) -> None:
        mutations: list[bytes] = []
        for key in ("role", "payload_type", "media_type", "profile"):
            value = json.loads(self.manifest_payload)
            value["components"][1][key] = value["components"][0][key]
            mutations.append(_canonical(value))
        for transform in ("duplicate", "omit", "extra", "swap"):
            value = json.loads(self.manifest_payload)
            components = value["components"]
            if transform == "duplicate":
                components[1] = dict(components[0])
            elif transform == "omit":
                components.pop()
            elif transform == "extra":
                components.append(dict(components[-1]))
            else:
                components[0], components[1] = components[1], components[0]
            mutations.append(_canonical(value))
        for mutation in mutations:
            self.assert_rejected_both(mutation, self.payloads)

        bindings = (
            self.payloads[:-1],
            self.payloads + (self.payloads[-1],),
            (self.payloads[0], self.payloads[0], *self.payloads[2:]),
            (self.payloads[1], self.payloads[0], *self.payloads[2:]),
            tuple((role, bytearray(payload)) for role, payload in self.payloads),
        )
        for candidate in bindings:
            with self.subTest(candidate=candidate[:2]):
                self.assert_rejected_both(
                    self.manifest_payload,
                    candidate,  # type: ignore[arg-type]
                )

    def test_digest_rebinding_cannot_substitute_other_instance_or_chain_link(self) -> None:
        other = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 3))
        other_encoding, other_formula = build_graceful_spider_cnf(other)
        replacements = {
            "instance": other.to_bytes(),
            "graph": spider_graph(other).to_bytes(),
            "encoding_manifest": other_encoding.to_bytes(),
            "formula": other_formula,
            "solver_result": self.result_payload.replace(b"-313 0\n", b"313 0\n"),
            "sat_model": self.payloads[6][1],
            "graceful_labeling": self.payloads[5][1],
        }
        for role, payload in replacements.items():
            with self.subTest(role=role):
                manifest, payloads = self.rebound(role, payload)
                self.assert_rejected_both(manifest, payloads)

        # Rebind the first four links together.  The explicit singleton scope
        # still rejects the otherwise internally coherent different instance.
        manifest = self.manifest_payload
        payloads = self.payloads
        for role, payload in (
            ("instance", other.to_bytes()),
            ("graph", spider_graph(other).to_bytes()),
            ("encoding_manifest", other_encoding.to_bytes()),
            ("formula", other_formula),
        ):
            manifest, payloads = self.rebound(
                role, payload, manifest_payload=manifest, payloads=payloads
            )
        value = json.loads(manifest)
        value["singleton_scope"]["arm_lengths"] = [2, 2, 2, 2, 2, 3]
        self.assert_rejected_both(_canonical(value), payloads)

    def test_post_init_corruption_and_exact_public_types_fail_closed(self) -> None:
        corrupt_manifest = SpiderPositiveEvidenceManifest.from_bytes(
            self.manifest_payload
        )
        object.__setattr__(
            corrupt_manifest, "components", list(corrupt_manifest.components)
        )
        with self.assertRaises(SATSchemaError):
            corrupt_manifest.to_bytes()

        corrupt_identity = replace(self.manifest.components[0])
        object.__setattr__(corrupt_identity, "byte_count", True)
        with self.assertRaises(SATSchemaError):
            corrupt_identity.to_dict()

        class BytesSubclass(bytes):
            pass

        self.assert_rejected_both(
            BytesSubclass(self.manifest_payload), self.payloads
        )
        payloads = list(self.payloads)
        payloads[0] = ("instance", BytesSubclass(payloads[0][1]))
        self.assert_rejected_both(self.manifest_payload, tuple(payloads))

        with self.assertRaises(SATSchemaError):
            replace(
                self.manifest.singleton_scope,
                arm_lengths=(2.0,) * 6,  # type: ignore[arg-type]
            )

        primary = verify_s2x6_cadical_positive_candidate(
            self.manifest_payload, self.payloads
        )
        independent = verify_s2x6_cadical_positive_candidate_independent(
            self.manifest_payload, self.payloads
        )
        malformed_labels = (
            False,
            True,
            *S2X6_SOLVER_VERTEX_LABELS[2:],
        )
        with self.assertRaises(SATSchemaError):
            replace(primary, vertex_labels=malformed_labels)
        with self.assertRaises(SATSchemaError):
            replace(independent, vertex_labels=malformed_labels)
        for result in (primary, independent):
            for field_name in (
                "manifest_payload_digest",
                "instance_payload_digest",
                "graph_payload_digest",
                "encoding_manifest_payload_digest",
                "formula_payload_digest",
                "solver_result_payload_digest",
                "sat_model_payload_digest",
                "graceful_labeling_payload_digest",
                "solver_binary_payload_digest",
            ):
                with self.subTest(
                    result_type=type(result).__name__, field_name=field_name
                ), self.assertRaises(SATSchemaError):
                    replace(result, **{field_name: "sha256:" + "0" * 64})

    def test_canonical_depth_size_numeric_and_boolean_type_mutations_fail(self) -> None:
        oversized = b"{" + b" " * MAX_SPIDER_POSITIVE_MANIFEST_BYTES
        with self.assertRaises(SATSafetyLimitError):
            verify_s2x6_cadical_positive_candidate(oversized, self.payloads)
        with self.assertRaises(SATSafetyLimitError):
            verify_s2x6_cadical_positive_candidate_independent(
                oversized, self.payloads
            )

        deep: object = 0
        for _ in range(10):
            deep = [deep]
        value = json.loads(self.manifest_payload)
        value["unexpected"] = deep
        self.assert_rejected_both(_canonical(value), self.payloads)

        value = json.loads(self.manifest_payload)
        value["components"][0]["byte_count"] = True
        self.assert_rejected_both(_canonical(value), self.payloads)

        value = json.loads(self.manifest_payload)
        value["singleton_scope"]["cardinality"] = True
        self.assert_rejected_both(_canonical(value), self.payloads)

        self.assert_rejected_both(b" " + self.manifest_payload, self.payloads)

    def test_independent_import_boundary_and_no_core_registration(self) -> None:
        independent_source = (
            ROOT
            / "src"
            / "proofgraph_spiders"
            / "positive_evidence_independent.py"
        )
        tree = ast.parse(independent_source.read_text(encoding="utf-8"))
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
            ".positive_evidence",
            ".positive_models",
            ".graphs",
            ".sat_encoding",
            ".graceful",
            "proofgraph_sat.cadical",
            "proofgraph_sat.dimacs",
            "proofgraph_sat.sat",
        }
        self.assertTrue(forbidden.isdisjoint(imported), imported & forbidden)

        package_init = (
            ROOT / "src" / "proofgraph_spiders" / "__init__.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("positive_evidence", package_init)
        for filename in (
            "positive_models.py",
            "positive_evidence.py",
            "positive_evidence_independent.py",
        ):
            source = (
                ROOT / "src" / "proofgraph_spiders" / filename
            ).read_text(encoding="utf-8")
            self.assertNotIn("ArtifactSpec", source)
            self.assertNotIn("register_artifact", source)
            self.assertNotIn("ProofGraphEngine", source)


if __name__ == "__main__":
    unittest.main()
