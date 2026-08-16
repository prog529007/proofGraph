from __future__ import annotations

import ast
from contextlib import nullcontext
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph_graphs.errors import GraphPackError, GraphSchemaError
from proofgraph_sat.errors import SATError, SATSafetyLimitError, SATSchemaError
from proofgraph_sat.independent import independent_verify_sat_model_certificate
from proofgraph_sat.lrat import LRATReplayResult, replay_lrat
from proofgraph_sat.lrat_independent import (
    IndependentLRATReplayResult,
    independent_replay_lrat,
)
from proofgraph_sat.sat import verify_sat_model_certificate
from proofgraph_spiders.calibration import (
    six_arm_length_two_certificate,
    six_arm_length_two_instance,
)
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.sat_encoding import (
    build_graceful_spider_cnf,
    sat_model_for_graceful_labeling,
)
from proofgraph_spiders.unsat_evidence import (
    assemble_untrusted_spider_unsat_candidate,
    verify_spider_unsat_candidate,
)
from proofgraph_spiders.unsat_evidence_independent import (
    verify_spider_unsat_candidate_independent,
)
from proofgraph_spiders.unsat_models import (
    ClaimedLRATUnsatFacts,
    MAX_SPIDER_UNSAT_FORMULA_BYTES,
    MAX_SPIDER_UNSAT_MANIFEST_BYTES,
    ROLE_ORDER,
    SpiderUnsatEvidenceManifest,
)


ROOT = Path(__file__).resolve().parents[1]
REJECTION = (SATError, GraphPackError)

INITIAL_EMPTY_CNF = b"p cnf 1 1\n0\n"
INITIAL_EMPTY_LRAT = b"2 0 1 0\n"
PHP_2_1_CNF = b"p cnf 2 3\n1 0\n2 0\n-1 -2 0\n"
PHP_2_1_LRAT = b"4 -2 0 1 3 0\n5 0 2 4 0\n"


def _canonical(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


class SpiderCompoundUnsatEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.instance = six_arm_length_two_instance()
        cls.fake_proof = b"5691 0 1 0\n"
        cls.claimed = ClaimedLRATUnsatFacts(
            formula_variable_count=313,
            formula_clause_count=5690,
            proof_step_count=1,
            addition_count=1,
            deletion_count=0,
            final_empty_clause_id=5691,
        )
        cls.manifest_payload, cls.payloads = assemble_untrusted_spider_unsat_candidate(
            cls.instance,
            cls.fake_proof,
            cls.claimed,
        )
        cls.manifest = SpiderUnsatEvidenceManifest.from_bytes(cls.manifest_payload)
        cls.primary_replay = LRATReplayResult(
            formula_payload_digest=_digest(cls.payloads[3][1]),
            proof_payload_digest=_digest(cls.fake_proof),
            formula_variable_count=313,
            formula_clause_count=5690,
            proof_byte_count=len(cls.fake_proof),
            proof_step_count=1,
            addition_count=1,
            deletion_count=0,
            final_empty_clause_id=5691,
        )
        cls.independent_replay = IndependentLRATReplayResult(
            formula_payload_digest=_digest(cls.payloads[3][1]),
            proof_payload_digest=_digest(cls.fake_proof),
            formula_variable_count=313,
            formula_clause_count=5690,
            proof_byte_count=len(cls.fake_proof),
            proof_step_count=1,
            addition_count=1,
            deletion_count=0,
            final_empty_clause_id=5691,
        )

    def assert_rejected_both(
        self,
        manifest: bytes,
        payloads: tuple[tuple[str, bytes], ...],
        *,
        mock_replay: bool = False,
    ) -> None:
        if mock_replay:
            contexts = (
                patch(
                    "proofgraph_spiders.unsat_evidence.replay_lrat",
                    return_value=self.primary_replay,
                ),
                patch(
                    "proofgraph_spiders.unsat_evidence_independent.independent_replay_lrat",
                    return_value=self.independent_replay,
                ),
            )
        else:
            contexts = (nullcontext(), nullcontext())
        with contexts[0]:
            with self.assertRaises(REJECTION):
                verify_spider_unsat_candidate(manifest, payloads)
        with contexts[1]:
            with self.assertRaises(REJECTION):
                verify_spider_unsat_candidate_independent(manifest, payloads)

    def rebound(
        self, role: str, payload: bytes
    ) -> tuple[bytes, tuple[tuple[str, bytes], ...]]:
        value = json.loads(self.manifest_payload)
        index = ROLE_ORDER.index(role)
        value["components"][index]["byte_count"] = len(payload)
        value["components"][index]["payload_digest"] = _digest(payload)
        if role == "instance":
            value["singleton_scope"]["instance_payload_digest"] = _digest(payload)
        payloads = list(self.payloads)
        payloads[index] = (role, payload)
        return _canonical(value), tuple(payloads)

    def test_manifest_binds_exact_five_roles_scopes_types_and_authority_boundary(self) -> None:
        self.assertEqual(
            tuple(component.role for component in self.manifest.components), ROLE_ORDER
        )
        self.assertEqual(self.manifest.root_scope.quantifier, "forall")
        self.assertEqual(self.manifest.root_scope.arm_count, 6)
        self.assertEqual(self.manifest.root_scope.minimum_arm_length, 2)
        self.assertEqual(self.manifest.singleton_scope.quantifier, "exists")
        self.assertEqual(self.manifest.singleton_scope.cardinality, 1)
        self.assertEqual(
            self.manifest.singleton_scope.instance_payload_digest,
            self.manifest.components[0].payload_digest,
        )
        self.assertFalse(self.manifest.proofgraph_authorized)
        self.assertFalse(self.manifest.root_claim_established)
        self.assertEqual(self.manifest.to_bytes(), self.manifest_payload)
        for identity, (role, payload) in zip(self.manifest.components, self.payloads):
            self.assertEqual(identity.role, role)
            self.assertEqual(identity.byte_count, len(payload))
            self.assertEqual(identity.payload_digest, _digest(payload))
            self.assertTrue(identity.media_type)
            self.assertTrue(identity.profile)
            self.assertTrue(identity.payload_type.endswith("-incubator"))

    def test_synthetic_generic_unsat_controls_pass_both_actual_lrat_routes(self) -> None:
        for formula, proof in (
            (INITIAL_EMPTY_CNF, INITIAL_EMPTY_LRAT),
            (PHP_2_1_CNF, PHP_2_1_LRAT),
        ):
            with self.subTest(formula=formula):
                primary = replay_lrat(formula, proof)
                independent = independent_replay_lrat(formula, proof)
                self.assertEqual(
                    primary.formula_payload_digest,
                    independent.formula_payload_digest,
                )
                self.assertEqual(
                    primary.proof_payload_digest,
                    independent.proof_payload_digest,
                )
                self.assertEqual(
                    primary.final_empty_clause_id,
                    independent.final_empty_clause_id,
                )

    def test_structural_success_is_explicitly_local_and_authority_inert(self) -> None:
        # The replay results are mocked only to exercise the post-replay
        # compound boundary without manufacturing a false proof for the real
        # known-SAT spider.  Actual replay rejection is tested separately.
        with patch(
            "proofgraph_spiders.unsat_evidence.replay_lrat",
            return_value=self.primary_replay,
        ), patch(
            "proofgraph_spiders.unsat_evidence_independent.independent_replay_lrat",
            return_value=self.independent_replay,
        ):
            primary = verify_spider_unsat_candidate(
                self.manifest_payload, self.payloads
            )
            independent = verify_spider_unsat_candidate_independent(
                self.manifest_payload, self.payloads
            )
        for result in (primary, independent):
            self.assertEqual(
                result.local_conclusion,
                "locally-verified-exact-instance-cnf-unsat-v1",
            )
            self.assertFalse(result.proofgraph_authorized)
            self.assertFalse(result.root_claim_established)
            self.assertEqual(result.instance_payload_digest, self.instance.payload_digest)
            self.assertEqual(
                result.formula_payload_digest,
                "sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c",
            )

    def test_real_six_arm_length_two_sat_sentinel_rejects_rebound_fake_unsat(self) -> None:
        encoding, formula, model = sat_model_for_graceful_labeling(
            self.instance, six_arm_length_two_certificate()
        )
        self.assertEqual(formula, self.payloads[3][1])
        self.assertTrue(verify_sat_model_certificate(formula, model.to_bytes()))
        self.assertTrue(
            independent_verify_sat_model_certificate(formula, model.to_bytes())
        )
        # The fake proof is already fully rebound by digest and byte size in a
        # canonical manifest.  Semantic replay, not an identity mismatch,
        # rejects the contradictory UNSAT candidate.
        self.assertEqual(
            self.manifest.components[-1].payload_digest, _digest(self.fake_proof)
        )
        self.assert_rejected_both(self.manifest_payload, self.payloads)

    def test_root_and_singleton_scope_confusion_fails_before_replay(self) -> None:
        mutations: list[bytes] = []
        for path, value in (
            (("root_scope", "quantifier"), "exists"),
            (("singleton_scope", "quantifier"), "forall"),
            (("singleton_scope", "cardinality"), 2),
            (
                ("singleton_scope", "instance_payload_digest"),
                self.manifest.components[1].payload_digest,
            ),
            (("evidence_polarity",), "positive"),
            (("root_relation",), "instance-satisfies-root"),
            (("proofgraph_authorized",), True),
            (("root_claim_established",), True),
        ):
            candidate = json.loads(self.manifest_payload)
            target = candidate
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            mutations.append(_canonical(candidate))
        candidate = json.loads(self.manifest_payload)
        candidate["root_scope"], candidate["singleton_scope"] = (
            candidate["singleton_scope"],
            candidate["root_scope"],
        )
        mutations.append(_canonical(candidate))
        for mutation in mutations:
            with self.subTest(mutation=mutation[:100]):
                self.assert_rejected_both(
                    mutation, self.payloads, mock_replay=True
                )

    def test_component_role_cardinality_media_profile_and_input_substitution_fail(self) -> None:
        manifest_mutations: list[bytes] = []
        for change in ("role", "payload_type", "media_type", "profile"):
            value = json.loads(self.manifest_payload)
            value["components"][1][change] = value["components"][0][change]
            manifest_mutations.append(_canonical(value))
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
            manifest_mutations.append(_canonical(value))
        for mutation in manifest_mutations:
            self.assert_rejected_both(mutation, self.payloads, mock_replay=True)

        binding_mutations = (
            self.payloads[:-1],
            self.payloads + (self.payloads[-1],),
            (self.payloads[0], self.payloads[0], *self.payloads[2:]),
            (self.payloads[1], self.payloads[0], *self.payloads[2:]),
            tuple((role, bytearray(payload)) for role, payload in self.payloads),
        )
        for mutation in binding_mutations:
            with self.subTest(bindings=mutation[:2]):
                self.assert_rejected_both(
                    self.manifest_payload, mutation, mock_replay=True  # type: ignore[arg-type]
                )

    def test_rebound_instance_graph_encoding_and_formula_from_other_instance_fail(self) -> None:
        other = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 3))
        other_encoding, other_formula = build_graceful_spider_cnf(other)
        replacements = {
            "instance": other.to_bytes(),
            "graph": spider_graph(other).to_bytes(),
            "encoding_manifest": other_encoding.to_bytes(),
            "formula": other_formula,
        }
        for role, payload in replacements.items():
            with self.subTest(role=role):
                manifest, payloads = self.rebound(role, payload)
                self.assert_rejected_both(manifest, payloads, mock_replay=True)

    def test_generic_proof_rebound_to_real_sat_formula_still_fails_actual_replay(self) -> None:
        for proof in (INITIAL_EMPTY_LRAT, PHP_2_1_LRAT):
            manifest, payloads = self.rebound("normalized_lrat", proof)
            self.assert_rejected_both(manifest, payloads)

    def test_claimed_replay_fact_mutations_fail_closed(self) -> None:
        mutations = []
        for key, changed in (
            ("formula_variable_count", 314),
            ("formula_clause_count", 5689),
            ("deletion_count", 1),
        ):
            value = json.loads(self.manifest_payload)
            facts = value["claimed_lrat_facts"]
            facts[key] = changed
            if key == "formula_clause_count":
                facts["final_empty_clause_id"] = changed + facts["addition_count"]
            if key == "deletion_count":
                facts["proof_step_count"] = facts["addition_count"] + changed
            mutations.append(_canonical(value))
        value = json.loads(self.manifest_payload)
        facts = value["claimed_lrat_facts"]
        facts["addition_count"] = 2
        facts["proof_step_count"] = 2
        facts["final_empty_clause_id"] = 5692
        mutations.append(_canonical(value))
        for mutation in mutations:
            self.assert_rejected_both(mutation, self.payloads, mock_replay=True)

    def test_post_init_corruption_and_exact_public_types_fail_closed(self) -> None:
        corrupt_instance = six_arm_length_two_instance()
        object.__setattr__(corrupt_instance, "arm_lengths", [2] * 6)
        with self.assertRaises(GraphSchemaError):
            assemble_untrusted_spider_unsat_candidate(
                corrupt_instance, self.fake_proof, self.claimed
            )

        corrupt_facts = replace(self.claimed)
        object.__setattr__(corrupt_facts, "addition_count", True)
        with self.assertRaises(SATSchemaError):
            assemble_untrusted_spider_unsat_candidate(
                self.instance, self.fake_proof, corrupt_facts
            )

        corrupt_manifest = SpiderUnsatEvidenceManifest.from_bytes(
            self.manifest_payload
        )
        object.__setattr__(corrupt_manifest, "components", list(corrupt_manifest.components))
        with self.assertRaises(SATSchemaError):
            corrupt_manifest.to_bytes()

        class BytesSubclass(bytes):
            pass

        self.assert_rejected_both(
            BytesSubclass(self.manifest_payload), self.payloads, mock_replay=True
        )
        payloads = list(self.payloads)
        payloads[0] = ("instance", BytesSubclass(payloads[0][1]))
        self.assert_rejected_both(
            self.manifest_payload, tuple(payloads), mock_replay=True
        )

    def test_canonical_json_depth_size_and_numeric_caps_fail_closed(self) -> None:
        oversized = b"{" + b" " * MAX_SPIDER_UNSAT_MANIFEST_BYTES
        with self.assertRaises(SATSafetyLimitError):
            verify_spider_unsat_candidate(oversized, self.payloads)
        with self.assertRaises(SATSafetyLimitError):
            verify_spider_unsat_candidate_independent(oversized, self.payloads)

        deep: object = 0
        for _ in range(10):
            deep = [deep]
        value = json.loads(self.manifest_payload)
        value["unexpected"] = deep
        self.assert_rejected_both(_canonical(value), self.payloads, mock_replay=True)

        deep_graph = _canonical({"edges": deep, "schema_version": 1, "vertex_count": 13})
        manifest, payloads = self.rebound("graph", deep_graph)
        self.assert_rejected_both(manifest, payloads, mock_replay=True)

        value = json.loads(self.manifest_payload)
        value["components"][3]["byte_count"] = MAX_SPIDER_UNSAT_FORMULA_BYTES + 1
        self.assert_rejected_both(_canonical(value), self.payloads, mock_replay=True)

        value = json.loads(self.manifest_payload)
        value["components"][0]["byte_count"] = True
        self.assert_rejected_both(_canonical(value), self.payloads, mock_replay=True)

        noncanonical = b" " + self.manifest_payload
        self.assert_rejected_both(noncanonical, self.payloads, mock_replay=True)

    def test_independent_validator_import_boundary(self) -> None:
        source = (
            ROOT
            / "src"
            / "proofgraph_spiders"
            / "unsat_evidence_independent.py"
        )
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
            ".graphs",
            ".sat_encoding",
            ".unsat_evidence",
            ".unsat_models",
            "proofgraph_sat.dimacs",
            "proofgraph_sat.lrat",
        }
        self.assertTrue(forbidden.isdisjoint(imported), imported & forbidden)


if __name__ == "__main__":
    unittest.main()
