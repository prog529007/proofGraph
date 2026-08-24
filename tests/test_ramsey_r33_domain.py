from __future__ import annotations

import ast
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
from types import MappingProxyType
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.coverage import obligation_digest, validate_coverage_binding
from proofgraph.interfaces import DomainPack
from proofgraph.models import CoverageCertificate, CoverageObligation, ScopeRef
from proofgraph_ramsey.artifacts import (
    RAMSEY_ARTIFACT_KIND_REGISTRY,
    RamseyArtifactKindRegistration,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from proofgraph_ramsey.cnf import encode_triangle_avoidance_cnf
from proofgraph_ramsey.coverage import (
    R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE,
    R33_BOUNDARY_COVERAGE_RELATION,
    R33BoundaryCoveragePayload,
    R33BoundaryExactUnionValidator,
    r33_boundary_coverage_evidence,
    r33_scope_ref,
)
from proofgraph_ramsey.coverage_independent import (
    IndependentR33BoundaryExactUnionValidator,
)
from proofgraph_ramsey.domain_pack import (
    DOMAIN_PACK_AND_VERSION,
    RAMSEY_DOMAIN_PACK,
    RamseyDomainPack,
)
from proofgraph_ramsey.errors import RamseySchemaError
from proofgraph_ramsey.refutation_models import (
    FalsifiedClauseLeaf,
    R33RefutationCertificate,
    RamseyAssignmentCertificate,
)
from proofgraph_ramsey.scope import (
    K5_LOWER_BOUNDARY,
    K6_UPPER_BOUNDARY,
    R33_BOUNDARY_OBLIGATIONS,
    R33_BOUNDARY_SCOPE_SCHEMA,
    R33_BOUNDARY_SCOPE_TYPE,
    R33BoundaryScope,
    r33_lower_scope,
    r33_root_scope,
    r33_upper_scope,
)


ROOT = Path(__file__).resolve().parents[1]
PRIMARY_VALIDATOR_DIGEST = sha256_digest(b"r33-boundary-primary-v1")
INDEPENDENT_VALIDATOR_DIGEST = sha256_digest(
    b"r33-boundary-independent-v1"
)


class _StringSubclass(str):
    pass


class RamseyR33ScopeTests(unittest.TestCase):
    def test_only_three_exact_scope_values_have_canonical_wire_forms(self) -> None:
        lower = r33_lower_scope()
        upper = r33_upper_scope()
        root = r33_root_scope()

        self.assertEqual(
            lower.to_bytes(),
            b'{"obligations":["k5_lower_boundary"],"schema_version":1,'
            b'"scope_type":"r33-boundary-obligation-set-v1"}',
        )
        self.assertEqual(
            upper.to_bytes(),
            b'{"obligations":["k6_upper_boundary"],"schema_version":1,'
            b'"scope_type":"r33-boundary-obligation-set-v1"}',
        )
        self.assertEqual(
            root.to_bytes(),
            b'{"obligations":["k5_lower_boundary","k6_upper_boundary"],'
            b'"schema_version":1,"scope_type":'
            b'"r33-boundary-obligation-set-v1"}',
        )
        self.assertEqual(
            (lower.payload_digest, upper.payload_digest, root.payload_digest),
            (
                "sha256:86ce4ae1d887de60642e79c26e0fd886"
                "10ada3eda40743c0bc87736e38ba4d6e",
                "sha256:3069eea96aee94492978a543c430d718"
                "6e41609e88b55f20554d5ac06733acff",
                "sha256:738c74d9379cc156caa7a003be3624b5"
                "66df2b9e4f599dcd0cd3d5900e249e3a",
            ),
        )
        for scope in (lower, upper, root):
            with self.subTest(scope=scope.obligations):
                self.assertEqual(R33BoundaryScope.from_bytes(scope.to_bytes()), scope)
                self.assertEqual(R33BoundaryScope.from_dict(scope.to_dict()), scope)

    def test_scope_rejects_noncanonical_or_out_of_vocabulary_values(self) -> None:
        invalid_obligations: tuple[object, ...] = (
            (),
            [K5_LOWER_BOUNDARY],
            (K5_LOWER_BOUNDARY, K5_LOWER_BOUNDARY),
            (K6_UPPER_BOUNDARY, K5_LOWER_BOUNDARY),
            ("other_boundary",),
            (_StringSubclass(K5_LOWER_BOUNDARY),),
            (K5_LOWER_BOUNDARY, K6_UPPER_BOUNDARY, K6_UPPER_BOUNDARY),
        )
        for obligations in invalid_obligations:
            with self.subTest(obligations=obligations), self.assertRaises(
                RamseySchemaError
            ):
                R33BoundaryScope(obligations=obligations)  # type: ignore[arg-type]

        with self.assertRaises(RamseySchemaError):
            R33BoundaryScope(
                obligations=(K5_LOWER_BOUNDARY,), schema_version=True
            )
        with self.assertRaises(RamseySchemaError):
            R33BoundaryScope(
                obligations=(K5_LOWER_BOUNDARY,),
                scope_type=_StringSubclass(R33_BOUNDARY_SCOPE_TYPE),
            )
        with self.assertRaises(RamseySchemaError):
            R33BoundaryScope.from_dict(
                MappingProxyType(r33_root_scope().to_dict())
            )

    def test_scope_wire_is_strict_against_aliases_and_mutations(self) -> None:
        canonical = r33_root_scope().to_bytes()
        noncanonical = (
            b'{"scope_type":"r33-boundary-obligation-set-v1",'
            b'"schema_version":1,"obligations":'
            b'["k5_lower_boundary","k6_upper_boundary"]}'
        )
        duplicate_key = canonical[:-1] + b',"schema_version":1}'
        extra = canonical[:-1] + b',"extra":false}'
        array_root = b'[{"obligations":["k5_lower_boundary"]}]'
        for payload in (noncanonical, duplicate_key, extra, array_root):
            with self.subTest(payload=payload), self.assertRaises(
                RamseySchemaError
            ):
                R33BoundaryScope.from_bytes(payload)
        with self.assertRaises(RamseySchemaError):
            R33BoundaryScope.from_bytes(bytearray(canonical))  # type: ignore[arg-type]

    def test_preapproval_problem_source_uses_the_exact_adapter_root_scope(self) -> None:
        source_path = (
            ROOT / "problems" / "ramsey_r33_calibration" / "problem.source.json"
        )
        self.assertTrue(source_path.is_file())
        source = json.loads(source_path.read_text(encoding="utf-8"))
        self.assertEqual(
            source["parameters"]["target_region"], r33_root_scope().to_dict()
        )
        self.assertEqual(
            canonical_json_bytes(source["parameters"]["target_region"]),
            r33_root_scope().to_bytes(),
        )


class RamseyR33ArtifactRegistryTests(unittest.TestCase):
    @staticmethod
    def assignment() -> RamseyAssignmentCertificate:
        return RamseyAssignmentCertificate(
            vertex_count=5,
            formula_dimacs_digest=encode_triangle_avoidance_cnf(5).dimacs_digest,
            assignment_code=220,
        )

    @staticmethod
    def structural_refutation() -> R33RefutationCertificate:
        return R33RefutationCertificate(
            formula_dimacs_digest=encode_triangle_avoidance_cnf(6).dimacs_digest,
            nodes=(FalsifiedClauseLeaf(clause_index=0),),
        )

    def test_registry_is_closed_sorted_immutable_and_strictly_decodes(self) -> None:
        expected = (
            "proofgraph.ramsey/R33RefutationCertificate@1",
            "proofgraph.ramsey/RamseyAssignmentCertificate@1",
        )
        self.assertEqual(tuple(RAMSEY_ARTIFACT_KIND_REGISTRY), expected)
        with self.assertRaises(TypeError):
            RAMSEY_ARTIFACT_KIND_REGISTRY[expected[0]] = (  # type: ignore[index]
                RAMSEY_ARTIFACT_KIND_REGISTRY[expected[0]]
            )

        values = (
            (expected[0], self.structural_refutation(), R33RefutationCertificate),
            (expected[1], self.assignment(), RamseyAssignmentCertificate),
        )
        for kind, value, expected_type in values:
            with self.subTest(kind=kind):
                decoded = decode_registered_artifact(kind, value.to_bytes())
                self.assertIs(type(decoded), expected_type)
                self.assertEqual(decoded, value)
                with self.assertRaises(RamseySchemaError):
                    decode_registered_artifact(
                        kind, bytearray(value.to_bytes())  # type: ignore[arg-type]
                    )

        with self.assertRaises(RamseySchemaError):
            decode_registered_artifact(expected[0], self.assignment().to_bytes())
        with self.assertRaises(RamseySchemaError):
            decode_registered_artifact(
                expected[1], self.structural_refutation().to_bytes()
            )

    def test_registry_rejects_namespace_schema_type_and_kind_confusion(self) -> None:
        registration = get_artifact_kind_registration(
            "proofgraph.ramsey/RamseyAssignmentCertificate@1"
        )
        for mutation in (
            {"kind": "proofgraph.graphs/RamseyAssignmentCertificate@1"},
            {"kind": _StringSubclass(registration.kind)},
            {"schema_name": "R33RefutationCertificate"},
            {"schema_name": _StringSubclass(registration.schema_name)},
            {"logical_scope_required": 1},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(
                RamseySchemaError
            ):
                replace(registration, **mutation)
        with self.assertRaises(RamseySchemaError):
            RamseyArtifactKindRegistration(
                kind="proofgraph.ramsey/Unknown@1",
                schema_name="dict",
                payload_type=dict,
            )
        for unknown in (
            "proofgraph.ramsey/Unknown@1",
            "proofgraph.ramsey/RamseyAssignmentCertificate@2",
            "ramsey/RamseyAssignmentCertificate@1",
            "not a kind",
            _StringSubclass(
                "proofgraph.ramsey/RamseyAssignmentCertificate@1"
            ),
        ):
            with self.subTest(unknown=unknown), self.assertRaises(
                RamseySchemaError
            ):
                get_artifact_kind_registration(unknown)

    def test_both_registered_decoders_fail_closed_on_deep_json(self) -> None:
        deeply_nested = b'{"x":' + b"[" * 1_200 + b"0" + b"]" * 1_200 + b"}"
        for kind in RAMSEY_ARTIFACT_KIND_REGISTRY:
            with self.subTest(kind=kind), self.assertRaises(RamseySchemaError):
                decode_registered_artifact(kind, deeply_nested)


class RamseyR33CoverageTests(unittest.TestCase):
    def validators(self) -> tuple[
        R33BoundaryExactUnionValidator,
        IndependentR33BoundaryExactUnionValidator,
    ]:
        return (
            R33BoundaryExactUnionValidator(PRIMARY_VALIDATOR_DIGEST),
            IndependentR33BoundaryExactUnionValidator(
                INDEPENDENT_VALIDATOR_DIGEST
            ),
        )

    @staticmethod
    def rebound_certificate(
        obligation: CoverageObligation, payload: bytes
    ) -> CoverageCertificate:
        return CoverageCertificate(
            obligation_digest=obligation_digest(obligation),
            certificate_type=R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE,
            payload_digest=sha256_digest(payload),
        )

    def assert_rejected(
        self,
        obligation: object,
        certificate: object,
        payload: object,
    ) -> None:
        for validator in self.validators():
            with self.subTest(validator=type(validator).__name__):
                result = validator.validate(  # type: ignore[arg-type]
                    obligation, certificate, payload
                )
                self.assertFalse(result.accepted)
                self.assertEqual(
                    result.relation.value, R33_BOUNDARY_COVERAGE_RELATION
                )

    def test_exact_union_payload_and_both_replayers_accept(self) -> None:
        obligation, certificate, payload = r33_boundary_coverage_evidence()
        parsed = R33BoundaryCoveragePayload.from_bytes(payload)
        self.assertEqual(parsed.to_bytes(), payload)
        self.assertEqual(
            certificate.obligation_digest,
            "sha256:442806d8e6bbffa117878de265f01c9b9abe0ceb07997a1f2cfc14372ca140d3",
        )
        self.assertEqual(
            parsed.payload_digest,
            "sha256:61792870bc765dc1df03d558db45747ab75d2fde129b1fa64955b4bf70de6648",
        )
        self.assertEqual(parsed.parent_obligations, R33_BOUNDARY_OBLIGATIONS)
        self.assertEqual(
            parsed.child_obligation_sets,
            ((K5_LOWER_BOUNDARY,), (K6_UPPER_BOUNDARY,)),
        )
        self.assertEqual(
            parsed.child_scope_digests,
            tuple(
                scope.normalized_scope_digest
                for scope in obligation.child_scopes
            ),
        )

        for validator in self.validators():
            result = validate_coverage_binding(
                obligation, certificate, payload, validator
            )
            self.assertTrue(result.accepted, result.diagnostic)

    def test_reorder_overlap_truncation_and_wrong_union_are_rejected_rebound(
        self,
    ) -> None:
        obligation, _, payload = r33_boundary_coverage_evidence()
        payload_value = json.loads(payload)

        reversed_obligation = replace(
            obligation, child_scopes=tuple(reversed(obligation.child_scopes))
        )
        reversed_value = dict(payload_value)
        reversed_value["child_scope_digests"] = list(
            reversed(payload_value["child_scope_digests"])
        )
        reversed_value["child_obligation_sets"] = list(
            reversed(payload_value["child_obligation_sets"])
        )
        reversed_payload = canonical_json_bytes(reversed_value)
        self.assert_rejected(
            reversed_obligation,
            self.rebound_certificate(reversed_obligation, reversed_payload),
            reversed_payload,
        )

        duplicate_obligation = replace(
            obligation,
            child_scopes=(
                obligation.child_scopes[0],
                obligation.child_scopes[0],
            ),
        )
        duplicate_value = dict(payload_value)
        duplicate_value["child_scope_digests"] = [
            payload_value["child_scope_digests"][0],
            payload_value["child_scope_digests"][0],
        ]
        duplicate_value["child_obligation_sets"] = [
            [K5_LOWER_BOUNDARY],
            [K5_LOWER_BOUNDARY],
        ]
        duplicate_payload = canonical_json_bytes(duplicate_value)
        self.assert_rejected(
            duplicate_obligation,
            self.rebound_certificate(duplicate_obligation, duplicate_payload),
            duplicate_payload,
        )

        truncated_obligation = replace(
            obligation, child_scopes=obligation.child_scopes[:1]
        )
        truncated_value = dict(payload_value)
        truncated_value["child_scope_digests"] = payload_value[
            "child_scope_digests"
        ][:1]
        truncated_value["child_obligation_sets"] = payload_value[
            "child_obligation_sets"
        ][:1]
        truncated_payload = canonical_json_bytes(truncated_value)
        self.assert_rejected(
            truncated_obligation,
            self.rebound_certificate(truncated_obligation, truncated_payload),
            truncated_payload,
        )

        wrong_parent = obligation.child_scopes[0]
        wrong_union_obligation = replace(
            obligation, parent_scope=wrong_parent
        )
        wrong_union_value = dict(payload_value)
        wrong_union_value["parent_obligations"] = [K5_LOWER_BOUNDARY]
        wrong_union_value["parent_scope_digest"] = (
            wrong_parent.normalized_scope_digest
        )
        wrong_union_payload = canonical_json_bytes(wrong_union_value)
        self.assert_rejected(
            wrong_union_obligation,
            self.rebound_certificate(wrong_union_obligation, wrong_union_payload),
            wrong_union_payload,
        )

    def test_scope_and_envelope_digest_mutations_fail_even_when_rebound(self) -> None:
        obligation, certificate, payload = r33_boundary_coverage_evidence()
        bad_parent = replace(
            obligation.parent_scope,
            normalized_scope_digest=sha256_digest(b"other normalized scope"),
        )
        bad_obligation = replace(obligation, parent_scope=bad_parent)
        self.assert_rejected(
            bad_obligation,
            self.rebound_certificate(bad_obligation, payload),
            payload,
        )

        bad_scope_payload = {
            "obligations": ["unknown_boundary"],
            "schema_version": 1,
            "scope_type": R33_BOUNDARY_SCOPE_TYPE,
        }
        bad_child = ScopeRef(
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            normalized_scope_digest=sha256_digest(
                canonical_json_bytes(bad_scope_payload)
            ),
            scope_payload=bad_scope_payload,
        )
        bad_obligation = replace(
            obligation,
            child_scopes=(bad_child, obligation.child_scopes[1]),
        )
        self.assert_rejected(
            bad_obligation,
            self.rebound_certificate(bad_obligation, payload),
            payload,
        )

        self.assert_rejected(
            obligation,
            replace(
                certificate,
                obligation_digest=sha256_digest(b"another obligation"),
            ),
            payload,
        )
        self.assert_rejected(
            obligation,
            replace(certificate, payload_digest=sha256_digest(b"another payload")),
            payload,
        )
        self.assert_rejected(
            replace(obligation, relation="equality"),
            replace(
                certificate,
                obligation_digest=obligation_digest(
                    replace(obligation, relation="equality")
                ),
            ),
            payload,
        )
        self.assert_rejected(
            obligation,
            replace(certificate, certificate_type="core/ExactScopeIdentity@1"),
            payload,
        )

    def test_post_init_schema_mutations_are_recursively_rejected(self) -> None:
        targets = ("obligation", "certificate", "parent", "lower", "upper")
        for target in targets:
            with self.subTest(target=target):
                obligation, certificate, payload = r33_boundary_coverage_evidence()
                if target == "obligation":
                    object.__setattr__(obligation, "schema_version", 999)
                elif target == "certificate":
                    object.__setattr__(certificate, "schema_version", 999)
                elif target == "parent":
                    object.__setattr__(
                        obligation.parent_scope, "schema_version", 999
                    )
                elif target == "lower":
                    object.__setattr__(
                        obligation.child_scopes[0], "schema_version", 999
                    )
                else:
                    object.__setattr__(
                        obligation.child_scopes[1], "schema_version", 999
                    )
                if target != "certificate":
                    object.__setattr__(
                        certificate,
                        "obligation_digest",
                        obligation_digest(obligation),
                    )
                self.assert_rejected(obligation, certificate, payload)

    def test_exact_types_bools_subclasses_and_wrong_objects_fail_closed(self) -> None:
        with self.assertRaises(RamseySchemaError):
            R33BoundaryCoveragePayload(
                parent_scope_digest=r33_root_scope().payload_digest,
                child_scope_digests=(
                    r33_lower_scope().payload_digest,
                    r33_upper_scope().payload_digest,
                ),
                schema_version=True,
            )
        with self.assertRaises(RamseySchemaError):
            R33BoundaryCoveragePayload(
                parent_scope_digest=r33_root_scope().payload_digest,
                child_scope_digests=(
                    r33_lower_scope().payload_digest,
                    r33_upper_scope().payload_digest,
                ),
                relation=_StringSubclass(R33_BOUNDARY_COVERAGE_RELATION),
            )
        with self.assertRaises(RamseySchemaError):
            R33BoundaryCoveragePayload(
                parent_scope_digest=r33_root_scope().payload_digest,
                child_scope_digests=[  # type: ignore[arg-type]
                    r33_lower_scope().payload_digest,
                    r33_upper_scope().payload_digest,
                ],
            )
        with self.assertRaises(RamseySchemaError):
            r33_scope_ref(object())  # type: ignore[arg-type]
        with self.assertRaises(RamseySchemaError):
            R33BoundaryExactUnionValidator(
                _StringSubclass(PRIMARY_VALIDATOR_DIGEST)
            )
        with self.assertRaises(ValueError):
            IndependentR33BoundaryExactUnionValidator(
                _StringSubclass(INDEPENDENT_VALIDATOR_DIGEST)
            )

        obligation, certificate, payload = r33_boundary_coverage_evidence()

        class ObligationSubclass(CoverageObligation):
            pass

        class CertificateSubclass(CoverageCertificate):
            pass

        class ScopeSubclass(ScopeRef):
            pass

        obligation_subclass = ObligationSubclass.from_dict(obligation.to_dict())
        certificate_subclass = CertificateSubclass.from_dict(certificate.to_dict())
        scope_subclass = ScopeSubclass.from_dict(
            obligation.parent_scope.to_dict()
        )
        self.assert_rejected(obligation_subclass, certificate, payload)
        self.assert_rejected(obligation, certificate_subclass, payload)
        scope_subclass_obligation = replace(
            obligation, parent_scope=scope_subclass
        )
        self.assert_rejected(
            scope_subclass_obligation,
            self.rebound_certificate(scope_subclass_obligation, payload),
            payload,
        )
        self.assert_rejected(object(), object(), object())

    def test_deep_payload_is_typed_or_fail_closed_without_recursion_leak(self) -> None:
        deeply_nested = b'{"x":' + b"[" * 1_200 + b"0" + b"]" * 1_200 + b"}"
        with self.assertRaises(RamseySchemaError):
            R33BoundaryCoveragePayload.from_bytes(deeply_nested)
        obligation, _, _ = r33_boundary_coverage_evidence()
        certificate = self.rebound_certificate(obligation, deeply_nested)
        self.assert_rejected(obligation, certificate, deeply_nested)


class RamseyR33DomainPackTests(unittest.TestCase):
    def test_domain_pack_matches_protocol_and_metadata_is_canonical(self) -> None:
        pack = RamseyDomainPack()
        self.assertIsInstance(pack, DomainPack)
        self.assertEqual(pack.interface_version, "proofgraph.domain-pack/1")
        self.assertEqual(pack.domain_pack_id, "proofgraph.ramsey")
        self.assertEqual(pack.domain_pack_version, "1")
        self.assertEqual(pack.domain_pack_and_version, "proofgraph.ramsey@1")
        self.assertEqual(
            pack.normalize_scope(r33_root_scope().to_dict()),
            r33_root_scope().to_bytes(),
        )
        with self.assertRaises(AttributeError):
            pack.domain_pack_id = "mutated.ramsey"  # type: ignore[misc]

        metadata = pack.conformance_metadata()
        encoded = canonical_json_bytes(metadata)
        self.assertEqual(json.loads(encoded), metadata)
        self.assertEqual(metadata["scope_schema"], R33_BOUNDARY_SCOPE_SCHEMA)
        self.assertEqual(
            [item["kind"] for item in metadata["artifact_kinds"]],
            list(RAMSEY_ARTIFACT_KIND_REGISTRY),
        )
        self.assertNotIn("payload_type", encoded.decode("utf-8"))
        self.assertEqual(RAMSEY_DOMAIN_PACK.conformance_metadata(), metadata)
        self.assertIsNot(pack.conformance_metadata(), metadata)

    def test_independent_coverage_import_does_not_execute_primary_adapter(self) -> None:
        independent_path = (
            ROOT / "src" / "proofgraph_ramsey" / "coverage_independent.py"
        )
        tree = ast.parse(independent_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertFalse(
            {"scope", "coverage", "wire", "domain_pack", "artifacts"} & imported
        )

        environment = os.environ.copy()
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = str(ROOT / "src") + (
            os.pathsep + existing if existing else ""
        )
        script = (
            "import sys; import proofgraph_ramsey.coverage_independent; "
            "forbidden={'proofgraph_ramsey.scope','proofgraph_ramsey.coverage',"
            "'proofgraph_ramsey.wire','proofgraph_ramsey.domain_pack',"
            "'proofgraph_ramsey.artifacts'}; "
            "assert forbidden.isdisjoint(sys.modules), forbidden & set(sys.modules)"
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

    def test_core_stays_domain_neutral(self) -> None:
        offenders = [
            path.relative_to(ROOT)
            for path in sorted((ROOT / "src" / "proofgraph").glob("*.py"))
            if "proofgraph_ramsey" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(offenders, [])

    @unittest.skipUnless(
        os.environ.get("PROOFGRAPH_CHECK_HISTORICAL_C5_GENERATOR") == "1",
        "current-generator equality is an explicit historical-baseline check",
    )
    def test_existing_c5_package_lock_remains_current(self) -> None:
        completed = subprocess.run(
            [sys.executable, "tools/lock_graph_c5_package.py", "--check"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)


if __name__ == "__main__":
    unittest.main()
