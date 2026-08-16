from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import MappingProxyType
import unittest

from proofgraph.interfaces import DomainPack
from proofgraph.manifest import ProblemPackageError, load_problem_package
from proofgraph_sat.errors import SATError
from proofgraph_sat_receipt.artifacts import (
    SAT_RECEIPT_ARTIFACT_KIND_REGISTRY,
    SATReceiptArtifactKindRegistration,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from proofgraph_sat_receipt.domain_pack import (
    DOMAIN_PACK_AND_VERSION,
    SAT_RECEIPT_CALIBRATION_DOMAIN_PACK,
)
from proofgraph_sat_receipt.errors import SATReceiptSchemaError
from proofgraph_sat_receipt.models import (
    PHP54_COMPOUND_ARTIFACT_KIND,
    PHP54_FORMULA_DIGEST,
    PHP54_NORMALIZED_LRAT_DIGEST,
    PHP54_RESULT_DIGEST,
    PHP54_RAW_LRAT_DIGEST,
    REQUIRED_VALIDATION_ROUTES,
    ROLE_ORDER,
    PHP54Scope,
    PHP54UnsatCompoundEvidence,
)
from proofgraph_sat_receipt.validation import (
    C_CHECKER_BINARY_BYTE_COUNT,
    C_CHECKER_BINARY_DIGEST,
    C_CHECKER_SOURCE_DIGEST,
    EXPECTED_C_OUTPUT,
    EXPECTED_LEAN_AUDIT_OUTPUT,
    EXPECTED_LEAN_AUDIT_OUTPUT_DIGEST,
    LEAN_EXPECTED_AXIOMS,
    LEAN_GENERATED_SOURCE_PAYLOAD_DIGEST,
    LEAN_THEOREM_NAME,
    LEAN_THEOREM_TYPE,
    LEAN_TOOLCHAIN,
    PHP54_MANIFEST_PAYLOAD_DIGEST,
    assemble_php54_compound_candidate,
    bind_c_validation_output,
    bind_dynamic_lean_audit_output,
    render_dynamic_lean_validation_source,
    verify_php54_producer_chain,
)


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "sat_lrat_receipt_calibration"
FIXTURES = ROOT / "sat_cadical" / "fixtures"
SOURCE_PACKAGE = ROOT / "src" / "proofgraph_sat_receipt"
REJECTION = (SATError, SATReceiptSchemaError)


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


class PHP54ReceiptCalibrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.c_build = tempfile.TemporaryDirectory(prefix="proofgraph-php54-c-")
        cls.c_binary = Path(cls.c_build.name) / "proofgraph-lrat-conformance-c"
        source = ROOT / "sat_lrat_c" / "checker.c"
        compile_argv = (
            "/usr/bin/gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Wconversion",
            "-Wshadow",
            "-Wstrict-prototypes",
            "-Werror",
            "-fno-common",
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=3",
            "-fPIE",
            str(source),
            "-Wl,-z,relro,-z,now",
            "-pie",
            "-o",
            str(cls.c_binary),
        )
        compiled = subprocess.run(
            compile_argv,
            cwd=ROOT,
            check=False,
            capture_output=True,
            timeout=30,
        )
        if compiled.returncode != 0:
            raise AssertionError(compiled.stdout + compiled.stderr)
        cls.fixture_payloads = tuple(
            (FIXTURES / name).read_bytes()
            for name in (
                "php_5_4.cnf",
                "php_5_4.result",
                "php_5_4.raw.lrat",
                "php_5_4.normalized.lrat",
            )
        )
        cls.manifest_payload, cls.payloads = assemble_php54_compound_candidate(
            *cls.fixture_payloads
        )
        cls.manifest = PHP54UnsatCompoundEvidence.from_bytes(cls.manifest_payload)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.c_build.cleanup()

    def test_package_is_source_only_preapproval_and_structurally_ineligible(self) -> None:
        readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
        self.assertIn("SOURCE-ONLY PREAPPROVAL; INELIGIBLE", readme)
        self.assertIn("execution_receipt_issued=false", readme)
        self.assertIn("producer provenance only", readme)
        self.assertIn("unexecuted source", readme)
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
        self.assertFalse(any(PACKAGE.rglob("*.lean")))
        with self.assertRaises(ProblemPackageError):
            load_problem_package(PACKAGE)

    def test_problem_source_scope_schema_and_sanity_are_exact(self) -> None:
        source_payload = (PACKAGE / "problem.source.json").read_bytes()
        source = json.loads(source_payload)
        self.assertEqual(source_payload, _canonical(source))
        self.assertEqual(source["version"], "0.1.0-preapproval")
        self.assertEqual(source["symmetries"], [])
        self.assertEqual(source["evidence_artifact_kind"], PHP54_COMPOUND_ARTIFACT_KIND)
        self.assertEqual(source["parameters"]["logical_scope"], PHP54Scope().to_dict())
        self.assertEqual(source["parameters"]["formula_payload_digest"], PHP54_FORMULA_DIGEST)

        schema_payload = (PACKAGE / "counterexample.schema.json").read_bytes()
        schema = json.loads(schema_payload)
        self.assertEqual(schema_payload, _canonical(schema))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["values"]["pattern"], "^[01]{20}$")
        self.assertIn("complete assignment", schema["exact_negation"])

        sanity_payload = (PACKAGE / "sanity" / "examples.json").read_bytes()
        sanity = json.loads(sanity_payload)
        self.assertEqual(sanity_payload, _canonical(sanity))
        self.assertTrue(sanity["positive"])
        self.assertTrue(sanity["negative"])

    def test_executable_semantics_regenerates_exact_fixture_and_sanity_passes(self) -> None:
        path = PACKAGE / "executable_model.py"
        spec = importlib.util.spec_from_file_location("proofgraph_php54_model", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.render_dimacs(), self.fixture_payloads[0])
        self.assertTrue(module.target_holds())
        self.assertFalse(module.assignment_satisfies("0" * 20))
        self.assertFalse(module.assignment_satisfies("1" * 20))
        completed = subprocess.run(
            [sys.executable, str(path), "--sanity", str(PACKAGE / "sanity" / "examples.json")],
            cwd=ROOT,
            check=False,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, b"")
        report = json.loads(completed.stdout)
        self.assertTrue(report["all_passed"])
        self.assertTrue(report["target_holds"])
        self.assertEqual(report["formula_payload_digest"], PHP54_FORMULA_DIGEST)

    def test_executable_sanity_input_is_bounded_before_json_decode(self) -> None:
        path = PACKAGE / "executable_model.py"
        spec = importlib.util.spec_from_file_location("proofgraph_php54_limits", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="proofgraph-php54-sanity-") as raw:
            directory = Path(raw)
            oversized = directory / "oversized.json"
            oversized.write_bytes(b"{" + b" " * module.MAX_SANITY_BYTES + b"}")
            deep = directory / "deep.json"
            deep.write_bytes(b'{"x":' + b"[" * 7 + b"0" + b"]" * 7 + b"}")
            oversized_integer = directory / "integer.json"
            oversized_integer.write_bytes(b'{"x":123456789012345678901}')
            for candidate, expected in (
                (oversized, "byte boundary"),
                (deep, "JSON depth boundary"),
                (oversized_integer, "oversized integer"),
            ):
                with self.subTest(candidate=candidate.name):
                    completed = subprocess.run(
                        [sys.executable, str(path), "--sanity", str(candidate)],
                        cwd=ROOT,
                        check=False,
                        capture_output=True,
                        timeout=5,
                    )
                    self.assertEqual(completed.returncode, 2)
                    self.assertEqual(completed.stdout, b"")
                    self.assertIn(expected.encode(), completed.stderr)

    def test_domain_registry_has_exactly_one_compound_kind_and_no_raw_leaves(self) -> None:
        self.assertIsInstance(SAT_RECEIPT_CALIBRATION_DOMAIN_PACK, DomainPack)
        self.assertEqual(DOMAIN_PACK_AND_VERSION, "proofgraph.satcalibration@1")
        self.assertEqual(tuple(SAT_RECEIPT_ARTIFACT_KIND_REGISTRY), (PHP54_COMPOUND_ARTIFACT_KIND,))
        metadata = SAT_RECEIPT_CALIBRATION_DOMAIN_PACK.conformance_metadata()
        self.assertEqual([item["kind"] for item in metadata["artifact_kinds"]], [PHP54_COMPOUND_ARTIFACT_KIND])
        self.assertNotIn("CNF", PHP54_COMPOUND_ARTIFACT_KIND)
        self.assertNotIn("LRAT", PHP54_COMPOUND_ARTIFACT_KIND)
        for forbidden in (
            "proofgraph.satcalibration/CanonicalDimacsCNF@1",
            "proofgraph.satcalibration/LRATProofTrace@1",
            "proofgraph.sat/SATModelCertificate@1",
        ):
            with self.assertRaises(SATReceiptSchemaError):
                get_artifact_kind_registration(forbidden)
        with self.assertRaises(TypeError):
            SAT_RECEIPT_ARTIFACT_KIND_REGISTRY[PHP54_COMPOUND_ARTIFACT_KIND] = None  # type: ignore[index]

    def test_scope_and_registration_are_strict(self) -> None:
        scope = PHP54Scope()
        self.assertEqual(PHP54Scope.from_bytes(scope.to_bytes()), scope)
        self.assertEqual(
            SAT_RECEIPT_CALIBRATION_DOMAIN_PACK.normalize_scope(scope.to_dict()),
            scope.to_bytes(),
        )
        for mutation in (
            {**scope.to_dict(), "cardinality": 2},
            {**scope.to_dict(), "pigeon_count": 4},
            {**scope.to_dict(), "hole_count": 5},
            {**scope.to_dict(), "formula_payload_digest": "sha256:" + "0" * 64},
            {**scope.to_dict(), "extra": False},
        ):
            with self.assertRaises(REJECTION):
                PHP54Scope.from_dict(mutation)
        with self.assertRaises(REJECTION):
            PHP54Scope.from_dict(MappingProxyType(scope.to_dict()))
        registration = get_artifact_kind_registration(PHP54_COMPOUND_ARTIFACT_KIND)
        for mutation in (
            {"kind": "proofgraph.satcalibration/LRATProofTrace@1"},
            {"schema_name": "bytes"},
            {"payload_type": bytes},
            {"logical_scope_required": False},
        ):
            with self.assertRaises(SATReceiptSchemaError):
                replace(registration, **mutation)
        with self.assertRaises(SATReceiptSchemaError):
            SATReceiptArtifactKindRegistration(
                kind=PHP54_COMPOUND_ARTIFACT_KIND,
                schema_name="bytes",
                payload_type=bytes,
            )

    def test_compound_binds_all_internal_roles_and_has_zero_authority(self) -> None:
        self.assertEqual(tuple(item.role for item in self.manifest.components), ROLE_ORDER)
        self.assertEqual(self.manifest.required_validation_routes, REQUIRED_VALIDATION_ROUTES)
        self.assertEqual(self.manifest.receipt_status, "not-issued-preapproval")
        self.assertFalse(self.manifest.raw_components_independently_authoritative)
        self.assertFalse(self.manifest.proofgraph_authorized)
        self.assertFalse(self.manifest.claim_established)
        producer = self.manifest.producer_provenance
        self.assertEqual(producer.producer_authority, "producer-provenance-only")
        self.assertEqual(producer.normalizer_trust, "untrusted-producer-transform")
        self.assertFalse(producer.build_receipt_issued)
        self.assertFalse(producer.run_receipt_issued)
        self.assertEqual(
            tuple(item.payload_digest for item in self.manifest.components),
            (
                PHP54_FORMULA_DIGEST,
                PHP54_RESULT_DIGEST,
                PHP54_RAW_LRAT_DIGEST,
                PHP54_NORMALIZED_LRAT_DIGEST,
            ),
        )
        decoded = decode_registered_artifact(PHP54_COMPOUND_ARTIFACT_KIND, self.manifest_payload)
        self.assertEqual(decoded, self.manifest)

    def test_compound_rejects_authority_role_and_digest_mutations(self) -> None:
        mutations: list[bytes] = []
        for field in (
            "proofgraph_authorized",
            "claim_established",
            "raw_components_independently_authoritative",
        ):
            value = json.loads(self.manifest_payload)
            value[field] = True
            mutations.append(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())
        for field in ("build_receipt_issued", "run_receipt_issued"):
            value = json.loads(self.manifest_payload)
            value["producer_provenance"][field] = True
            mutations.append(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())
        value = json.loads(self.manifest_payload)
        value["components"][0], value["components"][3] = value["components"][3], value["components"][0]
        mutations.append(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())
        value = json.loads(self.manifest_payload)
        value["components"][0]["payload_digest"] = "sha256:" + "0" * 64
        mutations.append(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())
        for mutation in mutations:
            with self.subTest(mutation=mutation[:100]), self.assertRaises(REJECTION):
                PHP54UnsatCompoundEvidence.from_bytes(mutation)

        bindings = list(self.payloads)
        bindings[3] = ("normalized_lrat", bindings[3][1] + b"\n")
        with self.assertRaises(REJECTION):
            verify_php54_producer_chain(self.manifest_payload, tuple(bindings))

    def test_producer_chain_replays_but_remains_provenance_only(self) -> None:
        facts = verify_php54_producer_chain(self.manifest_payload, self.payloads)
        self.assertEqual(facts.manifest_payload_digest, PHP54_MANIFEST_PAYLOAD_DIGEST)
        self.assertEqual(facts.formula_variable_count, 20)
        self.assertEqual(facts.formula_clause_count, 45)
        self.assertEqual(facts.proof_step_count, 55)
        self.assertEqual(facts.addition_count, 48)
        self.assertEqual(facts.deletion_count, 7)
        self.assertEqual(facts.final_empty_clause_id, 93)
        self.assertTrue(facts.producer_provenance_only)
        self.assertFalse(facts.proofgraph_receipt_issued)
        self.assertFalse(facts.proofgraph_authorized)

    def test_exact_c_output_binder_is_strict_and_receipt_ineligible(self) -> None:
        binary = self.c_binary
        completed = subprocess.run(
            [str(binary), str(FIXTURES / "php_5_4.cnf"), str(FIXTURES / "php_5_4.normalized.lrat")],
            cwd=ROOT,
            check=False,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, b"")
        self.assertEqual(completed.stdout, EXPECTED_C_OUTPUT)
        facts = bind_c_validation_output(
            self.manifest_payload,
            self.payloads,
            completed.stdout,
            exit_code=completed.returncode,
            checker_source_payload_digest=_digest((ROOT / "sat_lrat_c" / "checker.c").read_bytes()),
            checker_binary_payload_digest=_digest(binary.read_bytes()),
            checker_binary_byte_count=binary.stat().st_size,
        )
        self.assertEqual(facts.checker_source_payload_digest, C_CHECKER_SOURCE_DIGEST)
        self.assertEqual(facts.checker_binary_payload_digest, C_CHECKER_BINARY_DIGEST)
        self.assertEqual(facts.checker_binary_byte_count, C_CHECKER_BINARY_BYTE_COUNT)
        self.assertEqual(facts.replay_literal_visits, 1223)
        self.assertFalse(facts.execution_receipt_issued)
        self.assertFalse(facts.proofgraph_authorized)
        for changed in (
            completed.stdout[:-1],
            completed.stdout.replace(b'"conformant"', b'"rejected"'),
            completed.stdout + b"{}\n",
        ):
            with self.assertRaises(SATReceiptSchemaError):
                bind_c_validation_output(
                    self.manifest_payload,
                    self.payloads,
                    changed,
                    exit_code=0,
                    checker_source_payload_digest=C_CHECKER_SOURCE_DIGEST,
                    checker_binary_payload_digest=C_CHECKER_BINARY_DIGEST,
                    checker_binary_byte_count=C_CHECKER_BINARY_BYTE_COUNT,
                )

    def test_dynamic_lean_source_embeds_exact_bytes_and_audit_binder_is_strict(self) -> None:
        source = render_dynamic_lean_validation_source(self.manifest_payload, self.payloads)
        text = source.decode("utf-8")
        self.assertIn("def formulaBytes : ByteArray :=", text)
        self.assertIn("def proofBytes : ByteArray :=", text)
        self.assertIn("theorem php54ExactBytesUnsat", text)
        self.assertIn("ProofGraphSatLRAT.acceptedCnf", text)
        self.assertIn("decide +kernel", text)
        self.assertNotIn("include_str", text)
        self.assertNotIn("readBinFile", text)
        self.assertNotRegex(text, r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        self.assertEqual(_digest(source), LEAN_GENERATED_SOURCE_PAYLOAD_DIGEST)

        # This exact protocol fixture tests the future binder only.  It is not
        # retained in the package and is not represented as an executed audit.
        audit = EXPECTED_LEAN_AUDIT_OUTPUT
        facts = bind_dynamic_lean_audit_output(
            self.manifest_payload,
            self.payloads,
            source,
            audit,
            exit_code=0,
            toolchain=LEAN_TOOLCHAIN,
        )
        self.assertEqual(facts.axiom_result, LEAN_EXPECTED_AXIOMS)
        self.assertEqual(
            facts.audit_output_payload_digest, EXPECTED_LEAN_AUDIT_OUTPUT_DIGEST
        )
        self.assertEqual(facts.theorem_name, LEAN_THEOREM_NAME)
        self.assertFalse(facts.execution_receipt_issued)
        self.assertFalse(facts.proofgraph_authorized)
        for changed_source, changed_audit, exit_code in (
            (source + b"\n", audit, 0),
            (source, audit + b"warning\n", 0),
            (source, audit, 1),
        ):
            with self.assertRaises(SATReceiptSchemaError):
                bind_dynamic_lean_audit_output(
                    self.manifest_payload,
                    self.payloads,
                    changed_source,
                    changed_audit,
                    exit_code=exit_code,
                    toolchain=LEAN_TOOLCHAIN,
                )

    def test_exported_validation_facts_cannot_be_self_asserted_or_rebound(self) -> None:
        producer = verify_php54_producer_chain(self.manifest_payload, self.payloads)
        c_facts = bind_c_validation_output(
            self.manifest_payload,
            self.payloads,
            EXPECTED_C_OUTPUT,
            exit_code=0,
            checker_source_payload_digest=C_CHECKER_SOURCE_DIGEST,
            checker_binary_payload_digest=C_CHECKER_BINARY_DIGEST,
            checker_binary_byte_count=C_CHECKER_BINARY_BYTE_COUNT,
        )
        source = render_dynamic_lean_validation_source(self.manifest_payload, self.payloads)
        audit = EXPECTED_LEAN_AUDIT_OUTPUT
        lean = bind_dynamic_lean_audit_output(
            self.manifest_payload,
            self.payloads,
            source,
            audit,
            exit_code=0,
            toolchain=LEAN_TOOLCHAIN,
        )
        mutations = (
            (producer, {"proofgraph_receipt_issued": True}),
            (producer, {"producer_provenance_only": False}),
            (producer, {"proof_step_count": True}),
            (producer, {"manifest_payload_digest": "sha256:" + "0" * 64}),
            (producer, {"formula_payload_digest": "sha256:" + "0" * 64}),
            (c_facts, {"execution_receipt_issued": True}),
            (c_facts, {"proofgraph_authorized": True}),
            (c_facts, {"final_empty_clause_id": True}),
            (c_facts, {"manifest_payload_digest": "sha256:" + "0" * 64}),
            (c_facts, {"checker_binary_payload_digest": "sha256:" + "0" * 64}),
            (lean, {"execution_receipt_issued": True}),
            (lean, {"proofgraph_authorized": True}),
            (lean, {"validation_route": "other"}),
            (lean, {"manifest_payload_digest": "sha256:" + "0" * 64}),
            (lean, {"generated_source_payload_digest": "sha256:" + "0" * 64}),
            (lean, {"audit_output_payload_digest": "sha256:" + "0" * 64}),
            (lean, {"axiom_result": ("sorryAx",)}),
            (lean, {"toolchain": "leanprover/lean4:v4.31.0"}),
        )
        for facts, mutation in mutations:
            with self.subTest(facts=type(facts).__name__, mutation=mutation), self.assertRaises(
                SATReceiptSchemaError
            ):
                replace(facts, **mutation)

    def test_new_domain_does_not_import_core_authority_or_existing_domains(self) -> None:
        imports: set[str] = set()
        source_text = ""
        for source in SOURCE_PACKAGE.glob("*.py"):
            text = source.read_text(encoding="utf-8")
            source_text += text
            tree = ast.parse(text)
            imports.update(
                alias.name
                for node in ast.walk(tree)
                if isinstance(node, ast.Import)
                for alias in node.names
            )
            imports.update(
                node.module or ""
                for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom)
            )
        for forbidden_module in (
            "proofgraph.runtime",
            "proofgraph.closure",
            "proofgraph.policy",
            "proofgraph.ledger",
            "proofgraph_graphs",
            "proofgraph_ramsey",
            "proofgraph_spiders",
        ):
            self.assertNotIn(forbidden_module, imports)
        for forbidden_symbol in (
            "ClosureRecord",
            "Approval",
            "CampaignActivation",
            "ValidationRecord",
            "PROOFGRAPH_AUTHORIZED = True",
        ):
            self.assertNotIn(forbidden_symbol, source_text)


if __name__ == "__main__":
    unittest.main()
