from __future__ import annotations

from dataclasses import replace
import unittest

import proofgraph.verification_operational_qualification_v2 as operational

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.models import (
    AcceptancePolicy,
    NativeDecidePolicy,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.verification_execution_v2 import (
    AUDIT_RESULT_RECORD_V2,
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
    VerificationExecutionV2Error,
    review_audit_result_bytes_v2,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalQualificationV2Error,
    OperationalSemanticOutcomeV2,
    review_operational_qualification_corpus_v2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2


def _digest(label: str | bytes) -> str:
    payload = label.encode("utf-8") if type(label) is str else label
    return sha256_digest(payload)


class OperationalAuditResultV2Tests(unittest.TestCase):
    subject_digest = _digest("operational-audit-subject")
    run_nonce = "ab" * 32

    def _audit_result(self, *, passed: bool) -> bytes:
        return canonical_json_bytes(
            {
                "schema_version": 1,
                "record_type": AUDIT_RESULT_RECORD_V2,
                "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                "subject_digest": self.subject_digest,
                "stage": "dependency_audit",
                "run_nonce": self.run_nonce,
                "result": "audited" if passed else "audit_failed",
                "check_results": [
                    {"check": "dependency-closure", "passed": passed}
                ],
                "findings": (
                    []
                    if passed
                    else [{"code": "missing", "severity": "error"}]
                ),
            }
        ) + b"\n"

    def _contract(self) -> tuple[ValidatorWorkflowSpec, ValidatorCommandSpec]:
        spec = ValidatorCommandSpec(
            stage="dependency_audit",
            stage_implementation_digest=_digest("audit-implementation"),
            stage_toolchain_digest=_digest("audit-stage-toolchain"),
            executable_alias="auditor",
            executable_digest=_digest("auditor-bytes"),
            argv_template=("auditor", "{audit_subject_envelope}"),
            input_layout={
                "audit_subject_envelope": "dependency-closure.json"
            },
            fixed_input_digests={},
            dynamic_input_roles=("audit_subject_envelope",),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_INLINE,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 10,
                "memory_bytes": 64 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        workflow = ValidatorWorkflowSpec(
            validator_digest=_digest("audit-validator"),
            toolchain_digest=_digest("audit-toolchain"),
            command_spec_digests=(spec.digest,),
        ).with_digest()
        return workflow, spec

    def test_public_decoder_returns_exact_fail_closed_boolean(self) -> None:
        self.assertIs(
            review_audit_result_bytes_v2(
                self._audit_result(passed=True),
                subject_digest=self.subject_digest,
                stage="dependency_audit",
                run_nonce=self.run_nonce,
            ),
            True,
        )
        self.assertIs(
            review_audit_result_bytes_v2(
                self._audit_result(passed=False),
                subject_digest=self.subject_digest,
                stage="dependency_audit",
                run_nonce=self.run_nonce,
            ),
            False,
        )

    def test_public_decoder_rejects_binding_and_status_contradictions(self) -> None:
        with self.assertRaises(VerificationExecutionV2Error):
            review_audit_result_bytes_v2(
                self._audit_result(passed=True),
                subject_digest=_digest("other-subject"),
                stage="dependency_audit",
                run_nonce=self.run_nonce,
            )
        with self.assertRaises(VerificationExecutionV2Error):
            review_audit_result_bytes_v2(
                self._audit_result(passed=True),
                subject_digest=self.subject_digest,
                stage="dependency_audit",
                run_nonce="0" * 64,
            )
        contradictory = self._audit_result(passed=False).replace(
            b'"result":"audit_failed"', b'"result":"audited"'
        )
        with self.assertRaises(VerificationExecutionV2Error):
            review_audit_result_bytes_v2(
                contradictory,
                subject_digest=self.subject_digest,
                stage="dependency_audit",
                run_nonce=self.run_nonce,
            )

    def test_operational_decoder_routes_only_exact_single_stage_audit(self) -> None:
        workflow, spec = self._contract()
        self.assertIs(
            operational._review_operational_result_bytes_v2(
                self._audit_result(passed=True),
                subject_digest=self.subject_digest,
                workflow=workflow,
                spec=spec,
                run_nonce=self.run_nonce,
                final_stage=True,
                audit_result=True,
            ),
            True,
        )

        non_audit_spec = replace(spec, stage="semantic_check").with_digest()
        non_audit_workflow = replace(
            workflow, command_spec_digests=(non_audit_spec.digest,)
        ).with_digest()
        inline_result = {"answer": 42}
        payload = canonical_json_bytes(
            {
                "schema_version": 1,
                "record_type": VALIDATOR_RESULT_RECORD_V2,
                "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                "subject_digest": self.subject_digest,
                "stage": non_audit_spec.stage,
                "run_nonce": self.run_nonce,
                "passed": True,
                "result": inline_result,
            }
        ) + b"\n"
        self.assertEqual(
            operational._review_operational_result_bytes_v2(
                payload,
                subject_digest=self.subject_digest,
                workflow=non_audit_workflow,
                spec=non_audit_spec,
                run_nonce=self.run_nonce,
                final_stage=True,
                audit_result=False,
            ),
            canonical_json_bytes(inline_result).decode("utf-8"),
        )
        with self.assertRaises(VerificationExecutionV2Error):
            operational._review_operational_result_bytes_v2(
                self._audit_result(passed=True),
                subject_digest=self.subject_digest,
                workflow=non_audit_workflow,
                spec=non_audit_spec,
                run_nonce=self.run_nonce,
                final_stage=True,
                audit_result=False,
            )

    def test_corpus_accepts_boolean_audit_cases_and_keeps_inline_strict(self) -> None:
        workflow, spec = self._contract()
        input_blob = QualificationEvidenceBlobV2.capture(b"{}")
        true_blob = QualificationEvidenceBlobV2.capture(canonical_json_bytes(True))
        false_blob = QualificationEvidenceBlobV2.capture(canonical_json_bytes(False))
        input_record = OperationalQualificationInputV2(
            role="audit_subject_envelope",
            relative_path="dependency-closure.json",
            source=OperationalInputSourceV2.DYNAMIC,
            payload_digest=input_blob.payload_digest,
            size_bytes=input_blob.size_bytes,
        )

        def case(
            kind: OperationalQualificationCaseKindV2,
            outcome: OperationalSemanticOutcomeV2,
            semantic_digest: str | None,
        ) -> OperationalQualificationCaseV2:
            return OperationalQualificationCaseV2(
                case_id=f"dependency-audit.{kind.value}",
                case_kind=kind,
                workflow_spec_digest=workflow.digest,
                command_spec_digest=spec.digest,
                subject_digest=self.subject_digest,
                inputs=(input_record,),
                expected_exit_code=0,
                expected_exit_status="succeeded",
                expected_timed_out=False,
                expected_semantic_outcome=outcome,
                expected_semantic_result_blob_digest=semantic_digest,
            ).with_digest()

        cases = tuple(
            sorted(
                (
                    case(
                        OperationalQualificationCaseKindV2.ACCEPTED,
                        OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                        true_blob.payload_digest,
                    ),
                    case(
                        OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
                        OperationalSemanticOutcomeV2.REJECTED_FALSE,
                        false_blob.payload_digest,
                    ),
                    case(
                        OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
                        OperationalSemanticOutcomeV2.DECODER_REJECTED,
                        None,
                    ),
                ),
                key=lambda item: (
                    item.workflow_spec_digest,
                    item.command_spec_digest,
                    item.case_kind.value,
                ),
            )
        )
        registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="core.audit.dependency",
                    validator_digest=workflow.validator_digest,
                    implementation_digest=workflow.digest,
                    toolchain_digest=workflow.toolchain_digest,
                    supported_trust_classification=(
                        TrustClassification.EXTERNAL_CHECKED
                    ),
                ),
            ),
            reproducer_entries=(),
        ).with_digest()
        policy = AcceptancePolicy(
            version="operational-audit-v2-test/1",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=("core.audit.dependency",),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="none",
            mathlib_revision="none",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        corpus = OperationalQualificationCorpusV2(
            validator_registry=registry,
            acceptance_policy=policy,
            workflow_specs=(workflow,),
            command_specs=(spec,),
            reproduction_only_checker_bindings={},
            cases=cases,
            timeout_control_executable_alias="auditor",
            timeout_control_executable_digest=spec.executable_digest,
            timeout_control_argv_template=("auditor", "{timeout_driver}"),
            timeout_control_seconds=1,
            timeout_control_memory_bytes=64 * 1024 * 1024,
        ).with_digest()
        bundle = OperationalQualificationCorpusBundleV2(
            corpus=corpus,
            blobs=tuple(
                sorted(
                    (input_blob, true_blob, false_blob),
                    key=lambda item: item.payload_digest,
                )
            ),
        )
        self.assertIs(review_operational_qualification_corpus_v2(bundle), corpus)
        self.assertTrue(
            operational._uses_audit_result_envelope(corpus, workflow, spec)
        )
        same_stage_unbound_workflow = replace(
            workflow,
            validator_digest=sha256_digest(b"ordinary-inline-validator"),
        ).with_digest()
        self.assertFalse(
            operational._uses_audit_result_envelope(
                corpus,
                same_stage_unbound_workflow,
                spec,
            )
        )

        non_audit_spec = replace(spec, stage="semantic_check").with_digest()
        non_audit_workflow = replace(
            workflow, command_spec_digests=(non_audit_spec.digest,)
        ).with_digest()
        with self.assertRaises(OperationalQualificationV2Error):
            operational._require_case_for_spec(
                replace(
                    cases[0],
                    workflow_spec_digest=non_audit_workflow.digest,
                    command_spec_digest=non_audit_spec.digest,
                ).with_digest(),
                workflow=non_audit_workflow,
                spec=non_audit_spec,
                final_stage=True,
                audit_result=False,
            )


if __name__ == "__main__":
    unittest.main()
