from __future__ import annotations

import ast
from dataclasses import replace
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import MappingProxyType
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.interfaces import DomainPack
from proofgraph.manifest import ProblemPackageError, load_problem_package
from proofgraph_sat.errors import SATError
from proofgraph_spider_positive_calibration.artifacts import (
    S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY,
    S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
    S2X6PositiveArtifactKindRegistration,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from proofgraph_spider_positive_calibration.domain_pack import (
    DOMAIN_PACK_AND_VERSION,
    S2X6_POSITIVE_CALIBRATION_DOMAIN_PACK,
)
from proofgraph_spider_positive_calibration.errors import (
    SpiderPositiveCalibrationSchemaError,
)
from proofgraph_spider_positive_calibration.scope import (
    S2X6_POSITIVE_SCOPE_SCHEMA,
    S2X6_POSITIVE_SCOPE_TYPE,
    S2X6PositiveSingletonScope,
)
from proofgraph_spiders.calibration import SIX_ARM_LENGTH_TWO_LABELS
from proofgraph_spiders.positive_evidence import (
    assemble_s2x6_cadical_positive_candidate,
    verify_s2x6_cadical_positive_candidate,
)
from proofgraph_spiders.positive_evidence_independent import (
    verify_s2x6_cadical_positive_candidate_independent,
)
from proofgraph_spiders.positive_models import (
    CADICAL_S2X6_BINARY_DIGEST,
    CADICAL_S2X6_EXIT_CODE,
    CADICAL_S2X6_SOURCE_COMMIT,
    ROLE_ORDER,
    S2X6_ENCODING_DIGEST,
    S2X6_FORMULA_DIGEST,
    S2X6_GRAPH_DIGEST,
    S2X6_INSTANCE_DIGEST,
    S2X6_LABELING_DIGEST,
    S2X6_MANIFEST_DIGEST,
    S2X6_MODEL_DIGEST,
    S2X6_RESULT_DIGEST,
    S2X6_SOLVER_VERTEX_LABELS,
    SpiderPositiveEvidenceManifest,
)


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "spider_s2x6_positive_calibration"
SOURCE_ADAPTER = ROOT / "src" / "proofgraph_spider_positive_calibration"
RESULT_FIXTURE = ROOT / "sat_cadical" / "fixtures" / "spider_s2x6.result"
LEAN_PACKAGE = ROOT / "spider_positive_lean_pack"
REJECTION = (SATError, SpiderPositiveCalibrationSchemaError)


def _canonical_line(value: object) -> bytes:
    return canonical_json_bytes(value) + b"\n"


def _load_executable_model() -> object:
    path = PACKAGE / "executable_model.py"
    spec = importlib.util.spec_from_file_location(
        "proofgraph_spider_s2x6_positive_source_model", path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class S2X6PositiveSourcePackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result_payload = RESULT_FIXTURE.read_bytes()
        cls.manifest_payload, cls.payloads = (
            assemble_s2x6_cadical_positive_candidate(cls.result_payload)
        )
        cls.manifest = SpiderPositiveEvidenceManifest.from_bytes(
            cls.manifest_payload
        )
        cls.source_payload = (PACKAGE / "problem.source.json").read_bytes()
        cls.source = json.loads(cls.source_payload)

    def test_package_is_source_only_preapproval_and_loader_ineligible(self) -> None:
        readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
        self.assertIn("SOURCE-ONLY PREAPPROVAL; INELIGIBLE", readme)
        self.assertIn("execution_receipt_issued=false", readme)
        self.assertIn("proofgraph_authorized=false", readme)
        self.assertIn("not register either with ProofGraph core", readme)
        for absent in (
            "problem.yaml",
            "acceptance_policy.yaml",
            "validator_registry.yaml",
            "validator_implementations.lock.json",
            "reproduction_commands.lock.json",
            "toolchain.lock.json",
        ):
            self.assertFalse((PACKAGE / absent).exists(), absent)
        for pattern in (
            "*approval*.json",
            "*activation*.json",
            "*claim*.json",
            "*edge*.json",
            "*closure*.json",
            "*receipt*.json",
        ):
            self.assertFalse(any(PACKAGE.rglob(pattern)), pattern)
        with self.assertRaises(ProblemPackageError):
            load_problem_package(PACKAGE)

    def test_all_json_sources_are_one_sorted_canonical_line(self) -> None:
        for relative in (
            "counterexample.schema.json",
            "problem.source.json",
            "sanity/examples.json",
        ):
            with self.subTest(relative=relative):
                payload = (PACKAGE / relative).read_bytes()
                value = json.loads(payload)
                self.assertEqual(payload, _canonical_line(value))
                self.assertEqual(payload.count(b"\n"), 1)

    def test_problem_source_binds_exact_singleton_and_all_seven_roles(self) -> None:
        self.assertEqual(self.source_payload, _canonical_line(self.source))
        self.assertEqual(self.source["version"], "0.1.0-preapproval")
        self.assertEqual(
            self.source["id"],
            "proofgraph.spiders.positive.s2x6.calibration",
        )
        self.assertEqual(self.source["symmetries"], [])
        self.assertEqual(
            self.source["evidence_artifact_kind"],
            S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
        )
        parameters = self.source["parameters"]
        scope = S2X6PositiveSingletonScope()
        self.assertEqual(parameters["logical_scope"], scope.to_dict())
        self.assertEqual(parameters["scope_payload_digest"], scope.payload_digest)
        self.assertEqual(
            parameters["compound_manifest_payload_digest"],
            sha256_digest(self.manifest_payload),
        )
        self.assertEqual(
            parameters["compound_manifest_payload_digest"],
            S2X6_MANIFEST_DIGEST,
        )
        expected_component_digests = {
            role: identity.payload_digest
            for role, identity in zip(ROLE_ORDER, self.manifest.components)
        }
        self.assertEqual(
            parameters["component_payload_digests"],
            expected_component_digests,
        )
        self.assertEqual(
            expected_component_digests,
            {
                "encoding_manifest": S2X6_ENCODING_DIGEST,
                "formula": S2X6_FORMULA_DIGEST,
                "graceful_labeling": S2X6_LABELING_DIGEST,
                "graph": S2X6_GRAPH_DIGEST,
                "instance": S2X6_INSTANCE_DIGEST,
                "sat_model": S2X6_MODEL_DIGEST,
                "solver_result": S2X6_RESULT_DIGEST,
            },
        )

    def test_producer_is_exact_but_explicitly_untrusted(self) -> None:
        producer = self.source["parameters"]["producer"]
        self.assertEqual(producer["authority"], "untrusted-producer-provenance-only")
        self.assertEqual(producer["exit_code"], CADICAL_S2X6_EXIT_CODE)
        self.assertEqual(
            producer["solver_binary_payload_digest"],
            CADICAL_S2X6_BINARY_DIGEST,
        )
        self.assertEqual(
            producer["solver_source_commit"], CADICAL_S2X6_SOURCE_COMMIT
        )
        self.assertEqual(
            self.source["parameters"]["required_future_validation_routes"],
            [
                "primary-exact-seven-role-semantic-replay-v1",
                "independent-exact-seven-role-semantic-replay-v1",
                "lean-kernel-exact-positive-theorem-v1",
            ],
        )
        self.assertFalse(self.manifest.proofgraph_authorized)
        self.assertFalse(self.manifest.negative_evidence_authorized)
        self.assertFalse(self.manifest.universal_spider_claim_established)

    def test_statement_schema_and_negation_are_exact_not_universal(self) -> None:
        statement = (PACKAGE / "statement.md").read_text(encoding="utf-8")
        negation = (PACKAGE / "exact_negation.md").read_text(encoding="utf-8")
        schema = json.loads((PACKAGE / "counterexample.schema.json").read_bytes())
        exact_labels = "(0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)"
        self.assertIn(exact_labels, statement)
        self.assertIn("neither", statement)
        self.assertIn("universal", statement)
        self.assertIn("fixed vertex-index-ordered sequence", negation)
        self.assertIn("UniformTwo", negation)
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(
            [item["const"] for item in schema["properties"]["arm_lengths"]["prefixItems"]],
            [2, 2, 2, 2, 2, 2],
        )
        self.assertEqual(
            [item["const"] for item in schema["properties"]["vertex_labels"]["prefixItems"]],
            list(S2X6_SOLVER_VERTEX_LABELS),
        )
        self.assertIn("fixed sequence", schema["exact_negation"])

    def test_standalone_executable_reproduces_exact_payloads_and_sanity(self) -> None:
        model = _load_executable_model()
        self.assertTrue(model.target_holds())
        self.assertEqual(model.ARM_LENGTHS, (2, 2, 2, 2, 2, 2))
        self.assertEqual(model.VERTEX_LABELS, S2X6_SOLVER_VERTEX_LABELS)
        self.assertEqual(model.digest(model.instance_payload()), S2X6_INSTANCE_DIGEST)
        self.assertEqual(model.digest(model.graph_payload()), S2X6_GRAPH_DIGEST)
        self.assertEqual(model.digest(model.labeling_payload()), S2X6_LABELING_DIGEST)
        self.assertEqual(
            tuple(sorted(model.graceful_differences(model.ARM_LENGTHS, model.VERTEX_LABELS))),
            tuple(range(1, 13)),
        )

        environment = dict(os.environ)
        environment["PYTHONPATH"] = ""
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        completed = subprocess.run(
            [
                sys.executable,
                str(PACKAGE / "executable_model.py"),
                "--sanity",
                str(PACKAGE / "sanity" / "examples.json"),
            ],
            cwd=PACKAGE,
            env=environment,
            check=False,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, b"")
        report = json.loads(completed.stdout)
        self.assertTrue(report["all_passed"])
        self.assertTrue(report["target_holds"])
        self.assertEqual(report["vertex_labels"], list(S2X6_SOLVER_VERTEX_LABELS))
        self.assertEqual(sorted(report["edge_differences"]), list(range(1, 13)))

    def test_uniform_two_is_graceful_but_cannot_replace_exact_witness(self) -> None:
        model = _load_executable_model()
        self.assertNotEqual(SIX_ARM_LENGTH_TWO_LABELS, S2X6_SOLVER_VERTEX_LABELS)
        self.assertEqual(model.UNIFORM_TWO_LABELS, SIX_ARM_LENGTH_TWO_LABELS)
        self.assertTrue(model.is_graceful(model.ARM_LENGTHS, model.UNIFORM_TWO_LABELS))
        self.assertFalse(model.claim_holds(model.ARM_LENGTHS, model.UNIFORM_TWO_LABELS))
        self.assertTrue(model.claim_holds(model.ARM_LENGTHS, model.VERTEX_LABELS))

    def test_executable_rejects_oversize_and_deep_json_before_decode(self) -> None:
        model = _load_executable_model()
        path = PACKAGE / "executable_model.py"
        environment = dict(os.environ)
        environment["PYTHONPATH"] = ""
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-positive-sanity-"
        ) as raw:
            directory = Path(raw)
            oversized = directory / "oversized.json"
            oversized.write_bytes(b"{" + b" " * model.MAX_SANITY_BYTES + b"}")
            deep = directory / "deep.json"
            deep.write_bytes(b'{"x":' + b"[" * 7 + b"0" + b"]" * 7 + b"}\n")
            oversized_integer = directory / "integer.json"
            oversized_integer.write_bytes(b'{"x":123456789012345678901}\n')
            for candidate, expected in (
                (oversized, "byte boundary"),
                (deep, "JSON depth boundary"),
                (oversized_integer, "oversized integer"),
            ):
                with self.subTest(candidate=candidate.name):
                    completed = subprocess.run(
                        [
                            sys.executable,
                            str(path),
                            "--sanity",
                            str(candidate),
                        ],
                        cwd=PACKAGE,
                        env=environment,
                        check=False,
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(completed.returncode, 2)
                    self.assertEqual(completed.stdout, b"")
                    self.assertIn(expected.encode(), completed.stderr)

    def test_source_points_to_exact_positive_lean_identity_surface(self) -> None:
        certificate_path = ROOT / self.source["formal_model_path"]
        audit_path = ROOT / self.source["formal_audit_path"]
        self.assertEqual(
            certificate_path,
            LEAN_PACKAGE / "lean" / "ProofGraphSpiderPositive" / "Certificate.lean",
        )
        certificate = certificate_path.read_text(encoding="utf-8")
        audit = audit_path.read_text(encoding="utf-8")
        theorem = self.source["formal_theorem"].split(".")[-1]
        self.assertEqual(
            self.source["formal_theorem"],
            "ProofGraphSpiderPositive.cadicalDecodedS222222_exactPositive",
        )
        self.assertIn(f"theorem {theorem}", certificate)
        self.assertIn(
            "[0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6]",
            certificate,
        )
        self.assertIn("cadicalDecodedS222222_ne_uniformTwo", certificate)
        self.assertIn(f"#check ProofGraphSpiderPositive.{theorem}", audit)
        self.assertIn(f"#print axioms ProofGraphSpiderPositive.{theorem}", audit)


class S2X6PositiveAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest_payload, cls.payloads = (
            assemble_s2x6_cadical_positive_candidate(
                RESULT_FIXTURE.read_bytes()
            )
        )

    def test_domain_pack_is_exact_structural_and_authority_inert(self) -> None:
        pack = S2X6_POSITIVE_CALIBRATION_DOMAIN_PACK
        self.assertIsInstance(pack, DomainPack)
        self.assertEqual(
            DOMAIN_PACK_AND_VERSION, "proofgraph.spiders.positive.s2x6@1"
        )
        metadata = pack.conformance_metadata()
        self.assertEqual(json.loads(canonical_json_bytes(metadata)), metadata)
        self.assertEqual(metadata["scope_schema"], S2X6_POSITIVE_SCOPE_SCHEMA)
        self.assertEqual(
            [item["kind"] for item in metadata["artifact_kinds"]],
            [S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND],
        )
        self.assertNotIn("validators", metadata)
        self.assertNotIn("capabilities", metadata)
        self.assertNotIn("authority", metadata)

        core_offenders: list[Path] = []
        needle = "proofgraph_spider_positive_calibration"
        for path in sorted((ROOT / "src" / "proofgraph").glob("*.py")):
            if needle in path.read_text(encoding="utf-8"):
                core_offenders.append(path.relative_to(ROOT))
        self.assertEqual(core_offenders, [])

    def test_scope_is_one_exact_ground_proposition_and_fails_closed(self) -> None:
        scope = S2X6PositiveSingletonScope()
        self.assertEqual(scope.cardinality, 1)
        self.assertEqual(scope.scope_type, S2X6_POSITIVE_SCOPE_TYPE)
        self.assertEqual(scope.arm_lengths, (2, 2, 2, 2, 2, 2))
        self.assertEqual(scope.vertex_labels, S2X6_SOLVER_VERTEX_LABELS)
        self.assertEqual(scope.instance_payload_digest, S2X6_INSTANCE_DIGEST)
        self.assertEqual(scope.graph_payload_digest, S2X6_GRAPH_DIGEST)
        self.assertEqual(
            scope.graceful_labeling_payload_digest, S2X6_LABELING_DIGEST
        )
        self.assertEqual(S2X6PositiveSingletonScope.from_bytes(scope.to_bytes()), scope)
        self.assertEqual(
            S2X6_POSITIVE_CALIBRATION_DOMAIN_PACK.normalize_scope(scope.to_dict()),
            scope.to_bytes(),
        )

        mutations = (
            {**scope.to_dict(), "cardinality": 2},
            {**scope.to_dict(), "arm_lengths": [2, 2, 2, 2, 2, 3]},
            {**scope.to_dict(), "vertex_labels": list(SIX_ARM_LENGTH_TWO_LABELS)},
            {**scope.to_dict(), "scope_type": "all-six-arm-spiders-v1"},
            {**scope.to_dict(), "instance_payload_digest": "sha256:" + "0" * 64},
            {**scope.to_dict(), "extra": False},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), self.assertRaises(REJECTION):
                S2X6PositiveSingletonScope.from_dict(mutation)
        with self.assertRaises(REJECTION):
            S2X6PositiveSingletonScope.from_dict(
                MappingProxyType(scope.to_dict())
            )
        with self.assertRaises(REJECTION):
            S2X6PositiveSingletonScope.from_bytes(scope.to_bytes() + b"\n")

    def test_registry_contains_only_compound_manifest_not_raw_roles(self) -> None:
        self.assertEqual(
            tuple(S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY),
            (S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,),
        )
        with self.assertRaises(TypeError):
            S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY[
                S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND
            ] = None  # type: ignore[index]
        for raw_kind in (
            "proofgraph.spiders.positive.s2x6/SixArmSpiderInstance@1",
            "proofgraph.spiders.positive.s2x6/DeterministicSpiderGraph@1",
            "proofgraph.spiders.positive.s2x6/CanonicalDimacsCNF@1",
            "proofgraph.spiders.positive.s2x6/SATModelCertificate@1",
            "proofgraph.spiders.positive.s2x6/GracefulLabelingCertificate@1",
        ):
            with self.subTest(raw_kind=raw_kind), self.assertRaises(
                SpiderPositiveCalibrationSchemaError
            ):
                get_artifact_kind_registration(raw_kind)

    def test_compound_decoder_binds_frozen_manifest_without_authorizing_it(self) -> None:
        decoded = decode_registered_artifact(
            S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
            self.manifest_payload,
        )
        self.assertIs(type(decoded), SpiderPositiveEvidenceManifest)
        self.assertEqual(decoded.to_bytes(), self.manifest_payload)
        self.assertEqual(decoded.payload_digest, S2X6_MANIFEST_DIGEST)
        self.assertEqual(tuple(item.role for item in decoded.components), ROLE_ORDER)
        self.assertFalse(decoded.proofgraph_authorized)
        self.assertFalse(decoded.negative_evidence_authorized)
        self.assertFalse(decoded.universal_spider_claim_established)

        with self.assertRaises(SpiderPositiveCalibrationSchemaError):
            decode_registered_artifact(
                S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
                self.manifest_payload + b"\n",
            )
        with self.assertRaises(SpiderPositiveCalibrationSchemaError):
            decode_registered_artifact(
                S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
                bytearray(self.manifest_payload),  # type: ignore[arg-type]
            )

    def test_compound_decoder_rejects_every_nonfrozen_component_identity(self) -> None:
        manifest = json.loads(self.manifest_payload)
        for index, role in enumerate(ROLE_ORDER):
            with self.subTest(role=role):
                mutation = json.loads(self.manifest_payload)
                mutation["components"][index]["payload_digest"] = (
                    "sha256:" + "0" * 64
                )
                if role == "instance":
                    mutation["singleton_scope"]["instance_payload_digest"] = (
                        "sha256:" + "0" * 64
                    )
                with self.assertRaises(SpiderPositiveCalibrationSchemaError):
                    decode_registered_artifact(
                        S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
                        canonical_json_bytes(mutation),
                    )

        for index, role in enumerate(ROLE_ORDER):
            with self.subTest(role=role, mutation="byte_count"):
                mutation = json.loads(self.manifest_payload)
                current = manifest["components"][index]["byte_count"]
                mutation["components"][index]["byte_count"] = current + 1
                with self.assertRaises(SpiderPositiveCalibrationSchemaError):
                    decode_registered_artifact(
                        S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
                        canonical_json_bytes(mutation),
                    )

    def test_registration_rejects_kind_schema_type_and_scope_weakening(self) -> None:
        registration = get_artifact_kind_registration(
            S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND
        )
        for mutation in (
            {"kind": "proofgraph.spiders/GracefulLabelingCertificate@1"},
            {"schema_name": "GracefulLabelingCertificate"},
            {"payload_type": bytes},
            {"logical_scope_required": False},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(
                SpiderPositiveCalibrationSchemaError
            ):
                replace(registration, **mutation)
        with self.assertRaises(SpiderPositiveCalibrationSchemaError):
            S2X6PositiveArtifactKindRegistration(
                kind=S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
                schema_name="bytes",
                payload_type=bytes,
            )

    def test_both_semantic_routes_pass_but_remain_local_only(self) -> None:
        primary = verify_s2x6_cadical_positive_candidate(
            self.manifest_payload, self.payloads
        )
        independent = verify_s2x6_cadical_positive_candidate_independent(
            self.manifest_payload, self.payloads
        )
        for facts in (primary, independent):
            self.assertEqual(facts.vertex_labels, S2X6_SOLVER_VERTEX_LABELS)
            self.assertEqual(facts.authorization_ceiling, "exact-s2x6-only")
            self.assertFalse(facts.negative_evidence_authorized)
            self.assertFalse(facts.universal_spider_claim_established)
            self.assertFalse(facts.proofgraph_authorized)

    def test_adapter_sources_cannot_import_authority_or_runtime_modules(self) -> None:
        forbidden = {
            "proofgraph.audit",
            "proofgraph.closure",
            "proofgraph.graph",
            "proofgraph.ledger",
            "proofgraph.manifest",
            "proofgraph.policy",
            "proofgraph.runtime",
            "proofgraph.storage",
        }
        offenders: list[tuple[str, str]] = []
        for path in sorted(SOURCE_ADAPTER.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    names = [node.module]
                else:
                    continue
                for name in names:
                    if name in forbidden:
                        offenders.append((path.name, name))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
