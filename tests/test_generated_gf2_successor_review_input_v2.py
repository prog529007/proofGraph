from __future__ import annotations

import base64
from dataclasses import replace
import json
import os
import platform
from pathlib import Path
import stat
import sys
import tempfile
import unittest

from proofgraph.canonical import (
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.generated_gf2_successor_review_input_v2 import (
    GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_STATUS,
    GeneratedGF2SuccessorReviewInputV2Error,
    compose_generated_gf2_successor_review_input_v2,
    generated_gf2_successor_review_input_v2_bytes,
    parse_generated_gf2_successor_review_input_v2,
    read_generated_gf2_successor_review_input_v2,
    review_generated_gf2_successor_review_input_v2,
    write_generated_gf2_successor_review_input_v2,
)
from proofgraph.graph import ClaimGraph, DependencyClosure
from proofgraph.models import Claim, EvidenceEdge
from proofgraph.verification_operational_qualification_v2 import (
    OperationalQualificationCaseKindV2,
    export_operational_qualification_corpus_input_archive_v2,
    import_operational_qualification_corpus_input_archive_v2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2
from tools.build_generated_gf2_operational_corpus_v2 import (
    NATIVE_DARWIN_ARM64_PROFILE_ID,
    PROFILE_VERSION,
    compose_generated_gf2_positive_operational_inputs_v2,
)
from tools.run_generated_gf2_reproduction_v3 import (
    generated_gf2_reproduction_v3_runner_digest,
)
from tools.publish_generated_gf2_successor_review_input_v2 import (
    compose_published_generated_gf2_successor_review_input_v2,
)


ROOT = Path(__file__).resolve().parents[1]
AUDIT_ADAPTER = ROOT / "tools" / "audit_generated_gf2_dependency_v2.py"


class GeneratedGF2SuccessorReviewInputV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runtime_toolchain_digest = sha256_digest(
            b"test exact native-Darwin runtime toolchain manifest"
        )
        cls.inputs = compose_generated_gf2_positive_operational_inputs_v2(
            repository_root=ROOT,
            reproduction_toolchain_digest=cls.runtime_toolchain_digest,
        )
        cls.archive = export_operational_qualification_corpus_input_archive_v2(
            cls.inputs.corpus_bundle
        )
        cls.audit_payload = AUDIT_ADAPTER.read_bytes()
        cls.audit_digest = sha256_digest(cls.audit_payload)
        cls.runner_source_digest = generated_gf2_reproduction_v3_runner_digest()
        cls.manifest = compose_generated_gf2_successor_review_input_v2(
            target_profile_id=NATIVE_DARWIN_ARM64_PROFILE_ID,
            target_profile_version=PROFILE_VERSION,
            problem_manifest=cls.inputs.problem_manifest,
            problem_manifest_digest=cls.inputs.problem_manifest_digest,
            validator_registry=cls.inputs.validator_registry,
            acceptance_policy=cls.inputs.acceptance_policy,
            statement_artifact=cls.inputs.statement_artifact,
            corpus_archive=cls.archive,
            dependency_audit_adapter_payload=cls.audit_payload,
            reproduction_v3_runner_source_digest=cls.runner_source_digest,
            reproduction_runner_digest=cls.inputs.reproduction_runner_digest,
            reproduction_runner_python_executable_digest=(
                cls.inputs.python_executable_digest
            ),
            reproduction_runner_executable_alias=(
                cls.inputs.reproduction_runner_executable_alias
            ),
            reproduction_runner_executable_payload=(
                cls.inputs.reproduction_runner_executable_payload
            ),
            reproduction_carrier_commands=cls.inputs.reproduction_carriers,
            reproduction_commands_v2=cls.inputs.reproduction_commands,
            runtime_toolchain_manifest_digest=cls.runtime_toolchain_digest,
            blocking_issues=(
                "deployment-review",
                "external-semantic-review",
                "live-qualification-publication",
                "owner-approval",
            ),
        )

    def test_manifest_is_canonical_exact_and_authority_inert(self) -> None:
        payload = generated_gf2_successor_review_input_v2_bytes(self.manifest)
        reparsed = parse_generated_gf2_successor_review_input_v2(payload)

        self.assertEqual(reparsed, self.manifest)
        self.assertEqual(reparsed.authority_effect, "none")
        self.assertEqual(
            reparsed.status,
            GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_STATUS,
        )
        self.assertFalse(reparsed.qualification_created)
        self.assertFalse(reparsed.semantic_approval_created)
        self.assertFalse(reparsed.deployment_review_created)
        self.assertFalse(reparsed.owner_approval_created)
        self.assertFalse(reparsed.activation_created)
        self.assertEqual(
            reparsed.reproduction_runner_payload,
            self.inputs.reproduction_runner_executable_payload,
        )
        self.assertEqual(
            reparsed.runtime_toolchain_manifest_digest,
            self.runtime_toolchain_digest,
        )

        bundle = review_generated_gf2_successor_review_input_v2(
            reparsed,
            corpus_archive=self.archive,
            expected_dependency_audit_adapter_digest=self.audit_digest,
            expected_reproduction_v3_runner_source_digest=(
                self.runner_source_digest
            ),
        )
        self.assertEqual(
            bundle.corpus.corpus_digest,
            reparsed.operational_corpus_digest,
        )

    def test_launcher_tamper_is_rejected_even_with_recomputed_root_digest(self) -> None:
        value = self.manifest.to_dict()
        launcher = bytearray(self.manifest.reproduction_runner_payload)
        launcher[-1] ^= 1
        value["reproduction_runner_payload_base64"] = base64.b64encode(
            launcher
        ).decode("ascii")
        value["manifest_digest"] = record_digest(
            value, identity_field="manifest_digest"
        )

        with self.assertRaises(GeneratedGF2SuccessorReviewInputV2Error):
            parse_generated_gf2_successor_review_input_v2(
                canonical_json_bytes(value)
            )

    def test_archive_and_current_code_bindings_are_rechecked(self) -> None:
        foreign_archive = replace(
            self.manifest,
            manifest_digest="",
            operational_corpus_input_archive_digest=sha256_digest(
                b"foreign corpus archive"
            ),
        ).with_digest()
        with self.assertRaisesRegex(
            GeneratedGF2SuccessorReviewInputV2Error,
            "differs from its operational corpus companion",
        ):
            review_generated_gf2_successor_review_input_v2(
                foreign_archive,
                corpus_archive=self.archive,
                expected_dependency_audit_adapter_digest=self.audit_digest,
                expected_reproduction_v3_runner_source_digest=(
                    self.runner_source_digest
                ),
            )

    def test_statement_substitution_is_rejected_by_corpus_cross_review(self) -> None:
        substituted_statement = replace(
            self.manifest.statement_artifact,
            artifact_digest="",
            producer_attempt="substituted-review-input-statement",
        ).with_digest()
        substituted_manifest = replace(
            self.manifest,
            manifest_digest="",
            statement_artifact=substituted_statement,
        ).with_digest()

        with self.assertRaisesRegex(
            GeneratedGF2SuccessorReviewInputV2Error,
            "does not retain the exact statement envelope",
        ):
            review_generated_gf2_successor_review_input_v2(
                substituted_manifest,
                corpus_archive=self.archive,
                expected_dependency_audit_adapter_digest=self.audit_digest,
                expected_reproduction_v3_runner_source_digest=(
                    self.runner_source_digest
                ),
            )

    def test_self_consistent_foreign_audit_route_is_rejected(self) -> None:
        bundle = import_operational_qualification_corpus_input_archive_v2(
            self.archive
        )
        audit_cases = {
            case.case_kind: case
            for case in bundle.corpus.cases
            if case.case_id.startswith("gf2-positive.dependency-audit.")
        }
        self.assertEqual(
            set(audit_cases), set(OperationalQualificationCaseKindV2)
        )

        def case_input(case_kind: OperationalQualificationCaseKindV2, role: str):
            selected = tuple(
                item
                for item in audit_cases[case_kind].inputs
                if item.role == role
            )
            self.assertEqual(len(selected), 1)
            return selected[0]

        original_blobs = {
            item.payload_digest: item for item in bundle.blobs
        }
        accepted_kind = OperationalQualificationCaseKindV2.ACCEPTED
        original_edge_input = case_input(
            accepted_kind, "audit_supporting_edge_envelope"
        )
        original_edge = EvidenceEdge.from_dict(
            json.loads(
                original_blobs[original_edge_input.payload_digest]
                .payload.decode("utf-8")
            )
        )
        original_edge.require_valid_digest()

        scope = self.manifest.statement_artifact.logical_scope
        self.assertIsNotNone(scope)
        foreign_claim = Claim(
            problem_version=self.manifest.problem_manifest.version,
            kind="existence",
            statement_artifact_digest=sha256_digest(
                b"self-consistent foreign GF(2) statement"
            ),
            logical_scope=scope,
        ).with_digest()
        foreign_edge = EvidenceEdge(
            kind="verified_by",
            parent_claim_digest=foreign_claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=original_edge.evidence_artifact_digests,
        ).with_digest()
        foreign_accepted_subject = ClaimGraph(
            (foreign_claim,), (foreign_edge,)
        ).dependency_closure(
            root_claim_digest=foreign_claim.claim_digest,
            selected_edges={
                foreign_claim.claim_digest: foreign_edge.edge_digest
            },
        )
        foreign_rejected_subject = DependencyClosure(
            root_claim_digest=foreign_claim.claim_digest,
            claim_digests=(foreign_claim.claim_digest,),
            edge_digests=(foreign_edge.edge_digest,),
            artifact_digests=(foreign_claim.statement_artifact_digest,),
            child_closure_digests=(),
        ).with_digest()

        claim_payload = canonical_json_bytes(foreign_claim.to_dict())
        edge_payload = canonical_json_bytes(foreign_edge.to_dict())
        accepted_payload = canonical_json_bytes(
            foreign_accepted_subject.to_dict()
        )
        rejected_payload = canonical_json_bytes(
            foreign_rejected_subject.to_dict()
        )
        subject_payloads = {
            OperationalQualificationCaseKindV2.ACCEPTED: accepted_payload,
            OperationalQualificationCaseKindV2.ORDINARY_REJECTED: (
                rejected_payload
            ),
            OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED: b"{",
        }
        subject_digests = {
            OperationalQualificationCaseKindV2.ACCEPTED: (
                foreign_accepted_subject.digest
            ),
            OperationalQualificationCaseKindV2.ORDINARY_REJECTED: (
                foreign_rejected_subject.digest
            ),
            OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED: (
                foreign_accepted_subject.digest
            ),
        }

        mutated_blobs = dict(original_blobs)
        mutated_cases = {}
        for case_kind, case in audit_cases.items():
            payloads = {
                "audit_root_claim_envelope": claim_payload,
                "audit_subject_envelope": subject_payloads[case_kind],
                "audit_supporting_edge_envelope": edge_payload,
            }
            inputs = []
            for item in case.inputs:
                payload = payloads.get(item.role)
                if payload is None:
                    inputs.append(item)
                    continue
                blob = QualificationEvidenceBlobV2.capture(payload)
                mutated_blobs[blob.payload_digest] = blob
                inputs.append(
                    replace(
                        item,
                        payload_digest=blob.payload_digest,
                        size_bytes=blob.size_bytes,
                    )
                )
            mutated_cases[case.case_digest] = replace(
                case,
                case_digest="",
                subject_digest=subject_digests[case_kind],
                inputs=tuple(inputs),
            ).with_digest()

        foreign_corpus = replace(
            bundle.corpus,
            corpus_digest="",
            cases=tuple(
                mutated_cases.get(case.case_digest, case)
                for case in bundle.corpus.cases
            ),
        ).with_digest()
        required_blob_digests = {
            item.payload_digest
            for case in foreign_corpus.cases
            for item in case.inputs
        } | {
            case.expected_semantic_result_blob_digest
            for case in foreign_corpus.cases
            if case.expected_semantic_result_blob_digest is not None
        }
        foreign_bundle = replace(
            bundle,
            corpus=foreign_corpus,
            blobs=tuple(
                sorted(
                    (
                        mutated_blobs[digest]
                        for digest in required_blob_digests
                    ),
                    key=lambda item: item.payload_digest,
                )
            ),
        )
        foreign_archive = export_operational_qualification_corpus_input_archive_v2(
            foreign_bundle
        )
        foreign_manifest = replace(
            self.manifest,
            manifest_digest="",
            operational_corpus_digest=foreign_archive.corpus_digest,
            operational_corpus_input_archive_digest=(
                foreign_archive.archive_digest
            ),
            operational_corpus_input_archive_size_bytes=(
                foreign_archive.size_bytes
            ),
        ).with_digest()

        with self.assertRaisesRegex(
            GeneratedGF2SuccessorReviewInputV2Error,
            "dependency-audit Claim differs from the retained GF\\(2\\) root statement",
        ):
            review_generated_gf2_successor_review_input_v2(
                foreign_manifest,
                corpus_archive=foreign_archive,
                expected_dependency_audit_adapter_digest=self.audit_digest,
                expected_reproduction_v3_runner_source_digest=(
                    self.runner_source_digest
                ),
            )

    def test_logical_runner_is_derived_from_exact_python_identity(self) -> None:
        value = self.manifest.to_dict()
        value["reproduction_runner_python_executable_digest"] = sha256_digest(
            b"substituted Python executable"
        )
        value["manifest_digest"] = record_digest(
            value, identity_field="manifest_digest"
        )

        with self.assertRaisesRegex(
            GeneratedGF2SuccessorReviewInputV2Error,
            "schema or record digest",
        ):
            parse_generated_gf2_successor_review_input_v2(
                canonical_json_bytes(value)
            )

        with self.assertRaisesRegex(
            GeneratedGF2SuccessorReviewInputV2Error,
            "current implementation identities",
        ):
            review_generated_gf2_successor_review_input_v2(
                self.manifest,
                corpus_archive=self.archive,
                expected_dependency_audit_adapter_digest=self.audit_digest,
                expected_reproduction_v3_runner_source_digest=sha256_digest(
                    b"foreign runner source"
                ),
            )

    def test_parser_rejects_noncanonical_and_unknown_fields(self) -> None:
        decoded = self.manifest.to_dict()
        pretty = json.dumps(decoded, indent=2, sort_keys=True).encode("utf-8")
        with self.assertRaisesRegex(
            GeneratedGF2SuccessorReviewInputV2Error, "not one canonical"
        ):
            parse_generated_gf2_successor_review_input_v2(pretty)

        decoded["unexpected"] = "field"
        decoded["manifest_digest"] = record_digest(
            decoded, identity_field="manifest_digest"
        )
        with self.assertRaisesRegex(
            GeneratedGF2SuccessorReviewInputV2Error, "schema or record digest"
        ):
            parse_generated_gf2_successor_review_input_v2(
                canonical_json_bytes(decoded)
            )

    def test_writer_is_exclusive_mode_0400_and_reader_reparses(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory).resolve() / "successor-review-input.json"
            published = write_generated_gf2_successor_review_input_v2(
                target, self.manifest
            )

            self.assertEqual(published, target)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
            self.assertEqual(
                read_generated_gf2_successor_review_input_v2(target),
                self.manifest,
            )
            with self.assertRaisesRegex(
                GeneratedGF2SuccessorReviewInputV2Error,
                "already exists",
            ):
                write_generated_gf2_successor_review_input_v2(
                    target, self.manifest
                )

    @unittest.skipUnless(
        os.environ.get(
            "PROOFGRAPH_REQUIRE_GENERATED_GF2_DARWIN_ARM64_PUBLISHER"
        )
        == "1",
        "explicit native Darwin ARM64 publisher integration target required",
    )
    def test_standalone_publisher_recomposes_the_exact_archive(self) -> None:
        self.assertEqual(sys.platform, "darwin")
        self.assertEqual(platform.machine().lower(), "arm64")
        recomposed = compose_published_generated_gf2_successor_review_input_v2(
            repository_root=ROOT,
            python_executable=self.inputs.python_executable_path,
            runtime_toolchain_manifest_digest=self.runtime_toolchain_digest,
            corpus_archive=self.archive,
        )

        self.assertEqual(
            recomposed.operational_corpus_input_archive_digest,
            self.archive.archive_digest,
        )
        self.assertEqual(
            recomposed.reproduction_runner_payload,
            self.inputs.reproduction_runner_executable_payload,
        )
        self.assertEqual(recomposed.authority_effect, "none")


if __name__ == "__main__":
    unittest.main()
