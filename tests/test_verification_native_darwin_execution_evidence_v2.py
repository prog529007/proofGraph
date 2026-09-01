from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_darwin_v2 import (
    NativeDarwinExecutableBindingV2,
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2X86_64,
)
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    NativeDecidePolicy,
    ScopeRef,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.verification_authority import (
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
)
from proofgraph.verification_execution_archive_v2 import (
    build_execution_evidence_archive_v2,
    parse_execution_evidence_archive_v2,
    reopen_execution_evidence_archive_v2,
)
from proofgraph.verification_execution_journal_v2 import (
    append_execution_evidence_archive_to_journal_v2,
    create_execution_evidence_journal_v2,
    parse_execution_evidence_journal_checkpoint_v2,
    serialize_execution_evidence_journal_checkpoint_v2,
    verify_execution_evidence_journal_v2,
)
from proofgraph.verification_execution_v2 import (
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
    VerifierResultChannelV2,
    VerifierResultSourceV2,
    issue_validation_execution_v2,
)
from proofgraph.verification_native_darwin_deployment_v2 import (
    NativeDarwinDeploymentReviewConclusionV2,
    NativeDarwinRuntimeClosureBasisV2,
    capture_native_darwin_verifier_candidate_v2,
    review_native_darwin_runtime_closure_v2,
    review_native_darwin_verifier_deployment_v2,
)
from proofgraph.verification_native_darwin_environment_v2 import (
    observed_native_darwin_coordinator_runtime_files_v2,
)
from proofgraph.verification_native_darwin_qualification_v2 import (
    run_native_darwin_qualification_v2,
)
from proofgraph.verification_operational_qualification_v2 import (
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalSemanticOutcomeV2,
)
from proofgraph.verification_qualification_archive_v2 import (
    export_qualification_bundle_archive_v2,
)
from proofgraph.verification_qualification_v2 import QualificationEvidenceBlobV2
from proofgraph.verification_runtime_v2 import (
    NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
    ProductionVerifierRuntimeV2,
    VerifierRunConfigurationV2,
)
from tests import test_verification_native_darwin_deployment_v2 as deployment_fixtures
from tests.verification_authority_state_v2_fixtures import (
    ExternalAuthorityStateWriterV3,
)


_XCODE_RUNTIME = Path(
    os.environ.get(
        "PROOFGRAPH_DARWIN_V2_TEST_RUNTIME",
        "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/"
        "Python3.framework/Versions/3.9",
    )
)
_XCODE_PYTHON = Path(
    os.environ.get(
        "PROOFGRAPH_DARWIN_V2_TEST_PYTHON",
        str(_XCODE_RUNTIME / "Resources/Python.app/Contents/MacOS/Python"),
    )
)


def _digest(value: str | bytes) -> str:
    payload = value.encode("utf-8") if type(value) is str else value
    return sha256_digest(payload)


def _timestamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


@unittest.skipUnless(sys.platform == "darwin", "native Darwin execution evidence test")
class NativeDarwinExecutionEvidenceV2Tests(unittest.TestCase):
    """Exercise the native host from qualification through durable review."""

    @classmethod
    def setUpClass(cls) -> None:
        if not _XCODE_PYTHON.is_file() or not _XCODE_RUNTIME.is_dir():
            raise unittest.SkipTest(
                "exact immutable Xcode Python runtime is unavailable"
            )
        cls.temporary = tempfile.TemporaryDirectory(
            prefix="pg-darwin-execution-evidence-v2-"
        )
        cls.root = Path(cls.temporary.name).resolve(strict=True)
        os.chmod(cls.root, 0o700)
        checker_digest = "sha256:" + hashlib.sha256(
            _XCODE_PYTHON.read_bytes()
        ).hexdigest()
        cls.checker_digest = checker_digest
        binding = NativeDarwinExecutableBindingV2(
            _XCODE_PYTHON,
            checker_digest,
            (_XCODE_RUNTIME,),
            (),
        )
        executor_type = (
            NativeDarwinExecutorV2Arm64
            if os.uname().machine == "arm64"
            else NativeDarwinExecutorV2X86_64
        )
        cls.executor = executor_type(
            executable_bindings={"python": binding},
            execution_roots=(cls.root,),
            launcher_python=_XCODE_PYTHON,
            launcher_runtime_read_paths=(_XCODE_RUNTIME,),
        )

        cls.script = ";".join(
            (
                "import json,os,pathlib,sys",
                "artifact=json.loads(pathlib.Path(sys.argv[1]).read_text())",
                "value=pathlib.Path(sys.argv[2]).read_bytes()",
                "malformed=value==b'malformed'",
                "record=dict(schema_version=1,record_type="
                + json.dumps(VALIDATOR_RESULT_RECORD_V2)
                + ",generation="
                + json.dumps(VERIFICATION_EXECUTION_GENERATION_V2)
                + ",subject_digest=artifact['artifact_digest'],"
                "stage='artifact_binding',"
                "run_nonce=os.environ['PROOFGRAPH_RUN_NONCE'],"
                "accepted=value==b'accept')",
                "sys.stdout.write(chr(123)+'malformed\\n' if malformed else "
                "json.dumps(record,separators=(',',':'),sort_keys=True)+'\\n')",
            )
        )
        cls.command_spec = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=_digest("darwin-artifact-binding-stage"),
            stage_toolchain_digest=_digest("darwin-artifact-binding-toolchain"),
            executable_alias="python",
            executable_digest=checker_digest,
            argv_template=(
                "python",
                "-I",
                "-S",
                "-B",
                "-c",
                cls.script,
                "{artifact_envelope}",
                "{artifact_payload}",
            ),
            input_layout={
                "artifact_envelope": "artifact.json",
                "artifact_payload": "input.bin",
            },
            fixed_input_digests={},
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 5,
                "memory_bytes": 256 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        cls.workflow = ValidatorWorkflowSpec(
            validator_digest=_digest("native-darwin-e2e-validator"),
            toolchain_digest=_digest("native-darwin-e2e-validator-toolchain"),
            command_spec_digests=(cls.command_spec.digest,),
        ).with_digest()
        cls.capability = "tests.native-darwin.e2e"
        cls.registry = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability=cls.capability,
                    validator_digest=cls.workflow.validator_digest,
                    implementation_digest=cls.workflow.digest,
                    toolchain_digest=cls.workflow.toolchain_digest,
                    supported_trust_classification=(
                        TrustClassification.EXTERNAL_CHECKED
                    ),
                ),
            ),
            reproducer_entries=(),
        ).with_digest()
        cls.policy = AcceptancePolicy(
            version="native-darwin-execution-evidence-test/1",
            validator_registry_digest=cls.registry.digest,
            required_validation_capabilities=(cls.capability,),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.24.0",
            mathlib_revision="native-darwin-e2e-test",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        cls.scope = ScopeRef(
            domain_pack_and_version="native-darwin-e2e@1",
            normalized_scope_digest=_digest("native-darwin-e2e-scope"),
            scope_payload={"case": "native-darwin-durable-evidence"},
        )
        cls.artifact_payload = b"accept"
        cls.artifact = Artifact(
            payload_digest=_digest(cls.artifact_payload),
            kind="core/FormalStatement@1",
            problem_version="native-darwin-e2e@1",
            domain_pack_and_version=cls.scope.domain_pack_and_version,
            logical_scope=cls.scope,
            producer_attempt="native-darwin-e2e-test",
            parent_artifact_digests=(),
            declared_trust_requirements={"policy_digest": cls.policy.digest},
            provenance={"fixture": "native-darwin-execution-evidence-v2"},
            media_type="application/octet-stream",
        ).with_digest()

        blobs: dict[str, QualificationEvidenceBlobV2] = {}

        def capture(payload: bytes) -> str:
            blob = QualificationEvidenceBlobV2.capture(payload)
            blobs[blob.payload_digest] = blob
            return blob.payload_digest

        qualification_subject_digest = _digest("native-darwin-e2e-qualification")
        qualification_artifact = canonical_json_bytes(
            {"artifact_digest": qualification_subject_digest}
        )
        qualification_artifact_digest = capture(qualification_artifact)
        cases: list[OperationalQualificationCaseV2] = []
        for kind, payload, outcome, semantic in (
            (
                OperationalQualificationCaseKindV2.ACCEPTED,
                b"accept",
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
                canonical_json_bytes(True),
            ),
            (
                OperationalQualificationCaseKindV2.ORDINARY_REJECTED,
                b"reject",
                OperationalSemanticOutcomeV2.REJECTED_FALSE,
                canonical_json_bytes(False),
            ),
            (
                OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED,
                b"malformed",
                OperationalSemanticOutcomeV2.DECODER_REJECTED,
                None,
            ),
        ):
            payload_digest = capture(payload)
            semantic_digest = capture(semantic) if semantic is not None else None
            cases.append(
                OperationalQualificationCaseV2(
                    case_id=f"artifact-binding.{kind.value}",
                    case_kind=kind,
                    workflow_spec_digest=cls.workflow.digest,
                    command_spec_digest=cls.command_spec.digest,
                    subject_digest=qualification_subject_digest,
                    inputs=(
                        OperationalQualificationInputV2(
                            role="artifact_envelope",
                            relative_path="artifact.json",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=qualification_artifact_digest,
                            size_bytes=len(qualification_artifact),
                        ),
                        OperationalQualificationInputV2(
                            role="artifact_payload",
                            relative_path="input.bin",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=payload_digest,
                            size_bytes=len(payload),
                        ),
                    ),
                    result_relative_path=None,
                    expected_exit_code=0,
                    expected_exit_status="succeeded",
                    expected_timed_out=False,
                    expected_semantic_outcome=outcome,
                    expected_semantic_result_blob_digest=semantic_digest,
                ).with_digest()
            )
        cases.sort(
            key=lambda item: (
                item.workflow_spec_digest,
                item.command_spec_digest,
                item.case_kind.value,
            )
        )
        corpus = OperationalQualificationCorpusV2(
            validator_registry=cls.registry,
            acceptance_policy=cls.policy,
            workflow_specs=(cls.workflow,),
            command_specs=(cls.command_spec,),
            reproduction_only_checker_bindings={},
            cases=tuple(cases),
            timeout_control_executable_alias="python",
            timeout_control_executable_digest=checker_digest,
            timeout_control_argv_template=("python", "{timeout_driver}"),
            timeout_control_seconds=1,
            timeout_control_memory_bytes=256 * 1024 * 1024,
        ).with_digest()
        corpus_bundle = OperationalQualificationCorpusBundleV2(
            corpus=corpus,
            blobs=tuple(blobs[digest] for digest in sorted(blobs)),
        )
        cls.candidate = capture_native_darwin_verifier_candidate_v2(
            profile_id="proofgraph.native-darwin-e2e-evidence-test",
            profile_version=2,
            executor=cls.executor,
            validator_registry=cls.registry,
            acceptance_policy=cls.policy,
            operational_corpus_bundle=corpus_bundle,
            coordinator_runtime_files=(
                observed_native_darwin_coordinator_runtime_files_v2()
            ),
        )
        qualification_root = cls.root / "qualification"
        qualification_root.mkdir(mode=0o700)
        qualification_bundle = run_native_darwin_qualification_v2(
            candidate=cls.candidate,
            corpus_bundle=corpus_bundle,
            executor=cls.executor,
            qualification_root=qualification_root,
        )
        qualification_archive = export_qualification_bundle_archive_v2(
            qualification_bundle
        )
        cls.runtime_closure_review = review_native_darwin_runtime_closure_v2(
            candidate=cls.candidate,
            closure_basis_artifacts=(
                (
                    NativeDarwinRuntimeClosureBasisV2.EXACT_RUNTIME_FILE_INVENTORY,
                    b"native-darwin-e2e-runtime-closure-inventory",
                ),
            ),
            external_closure_evidence=(
                b"native-darwin-e2e-runtime-closure-corroboration",
            ),
            reviewer_conclusion=(
                NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="native-darwin-e2e-closure-reviewer",
            reviewed_at="2026-08-31T12:00:00Z",
            reviewer_statement=(
                "Reviewed the exact native Darwin runtime closure for the "
                "execution-evidence lifecycle test."
            ),
        )
        output_manifest = (
            deployment_fixtures.native_darwin_qualification_output_manifest_fixture(
                candidate=cls.candidate,
                runtime_closure_review=cls.runtime_closure_review,
                qualification_report=qualification_bundle.report,
                qualification_archive_digest=qualification_archive.archive_digest,
                qualification_archive_manifest_digest=(
                    qualification_archive.manifest_digest
                ),
                qualification_archive_size=qualification_archive.size_bytes,
            )
        )
        external = {
            label: f"native-darwin-e2e:{label}".encode("utf-8")
            for label in (
                "environment",
                "toolchain",
                "containment",
                "signing",
                "seatbelt",
                "operator",
                "storage",
                "lifecycle",
                "monitoring",
            )
        }
        cls.deployment_review = review_native_darwin_verifier_deployment_v2(
            candidate=cls.candidate,
            qualification_archive=qualification_archive,
            qualification_output_manifest=output_manifest,
            environment_evidence=external["environment"],
            toolchain_closure_evidence=external["toolchain"],
            containment_evidence=external["containment"],
            runner_signing_evidence=external["signing"],
            seatbelt_policy_review_evidence=external["seatbelt"],
            operator_installation_execution_evidence=external["operator"],
            evidence_storage_durability_custody=external["storage"],
            lifecycle_cleanup_recovery_evidence=external["lifecycle"],
            operational_monitoring_plan=external["monitoring"],
            runtime_closure_review=cls.runtime_closure_review,
            reviewer_conclusion=(
                NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
            ),
            reviewed_by="native-darwin-e2e-deployment-reviewer",
            reviewed_at="2026-08-31T12:30:00Z",
            reviewer_statement=(
                "Reviewed the exact native Darwin baseline deployment and "
                "qualification evidence."
            ),
        ).with_digest()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_live_validation_survives_authenticated_historical_reopen(self) -> None:
        command = tuple(
            self.command_spec.input_layout[item[1:-1]]
            if item.startswith("{") and item.endswith("}")
            else item
            for item in self.command_spec.argv_template
        )
        run = VerifierRunConfigurationV2.for_executor(
            self.executor,
            command=command,
            timeout_seconds=5,
            memory_bytes=256 * 1024 * 1024,
            request_environment=None,
        )
        now = datetime.now(timezone.utc).replace(microsecond=0)
        approval = issue_verifier_approval_v3(
            self.deployment_review,
            run,
            certification_scope_digest=_digest("native-darwin-e2e-scope"),
            approved_by="native-darwin-e2e-owner",
            approved_at=_timestamp(now - timedelta(minutes=2)),
            valid_from=_timestamp(now - timedelta(minutes=2)),
            valid_until=_timestamp(now + timedelta(hours=1)),
        )
        writer = ExternalAuthorityStateWriterV3(
            f"native-darwin-e2e:{approval.approval_digest}"
        )
        authority_store = writer.new_store(
            enabled=(approval.approval_digest,),
            observed_at=now,
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(self.candidate.profile,),
            deployment_reviews=(self.deployment_review,),
            approvals=(approval,),
            authority_state_store=authority_store,
        )
        active = resolver.resolve_for_issuance(
            approval.approval_digest,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=approval.certification_scope_digest,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture=self.candidate.profile.architecture,
            isolation_backend=self.candidate.profile.isolation_backend,
            deployment_configuration_digest=(
                self.deployment_review.deployment_configuration_digest
            ),
            environment_manifest_digest=(
                self.deployment_review.environment_manifest_digest
            ),
            run_configuration_digest=run.digest,
        )
        authority_root = self.root / "authority"
        authority_root.mkdir(mode=0o700)
        artifact_envelope = canonical_json_bytes(self.artifact.to_dict())
        raw = ProductionVerifierRuntimeV2(
            authority_root=authority_root,
            executor=self.executor,
            environment_manifest=self.candidate.environment_manifest,
        ).execute(
            active,
            subject_digest=self.artifact.artifact_digest,
            stage=self.command_spec.stage,
            command=command,
            inputs=(
                (
                    "artifact.json",
                    artifact_envelope,
                    _digest(artifact_envelope),
                ),
                (
                    "input.bin",
                    self.artifact_payload,
                    _digest(self.artifact_payload),
                ),
            ),
            timeout_seconds=5,
            memory_bytes=256 * 1024 * 1024,
            request_environment=None,
        )
        self.assertEqual(raw.execution_origin, NATIVE_DARWIN_EXECUTION_ORIGIN_V2)

        issuance = issue_validation_execution_v2(
            raw_executions=(raw,),
            active_verifiers=(active,),
            result_sources=(
                VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT),
            ),
            artifact=self.artifact,
            logical_scope=self.scope,
            policy=self.policy,
            registry=self.registry,
            capability=self.capability,
            workflow_spec=self.workflow,
            command_specs=(self.command_spec,),
        )
        self.assertIs(issuance.validation_record.result, True)
        archive = build_execution_evidence_archive_v2(
            validation_issuances=(issuance,)
        )
        parsed = parse_execution_evidence_archive_v2(archive.archive_bytes)
        self.assertFalse(hasattr(parsed, "validation_snapshot"))

        journal_root = self.root / "journal"
        journal_root.mkdir(mode=0o700)
        journal_path = journal_root / "execution-evidence.journal"
        journal_key = b"native-darwin-e2e-journal-authentication-key" * 2
        initial = create_execution_evidence_journal_v2(
            journal_path,
            authentication_key=journal_key,
        )
        checkpoint = append_execution_evidence_archive_to_journal_v2(
            journal_path,
            archive,
            authentication_key=journal_key,
            expected_checkpoint=initial,
        )
        checkpoint_bytes = serialize_execution_evidence_journal_checkpoint_v2(
            checkpoint,
            authentication_key=journal_key,
        )
        trusted_checkpoint = parse_execution_evidence_journal_checkpoint_v2(
            checkpoint_bytes,
            authentication_key=journal_key,
        )

        # Durable review must use the retained historical interval, not a
        # still-enabled approval.  The transition occurs after this raw run.
        writer.advance(
            authority_store,
            enabled=(),
            observed_at=now + timedelta(minutes=2),
        )
        with self.assertRaises(VerifierAuthorityError):
            resolver.resolve_for_issuance(
                approval.approval_digest,
                minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
                certification_scope_digest=approval.certification_scope_digest,
                operating_system=VerifierOperatingSystem.DARWIN,
                architecture=self.candidate.profile.architecture,
                isolation_backend=self.candidate.profile.isolation_backend,
                deployment_configuration_digest=(
                    self.deployment_review.deployment_configuration_digest
                ),
                environment_manifest_digest=(
                    self.deployment_review.environment_manifest_digest
                ),
                run_configuration_digest=run.digest,
            )
        trusted_journal = verify_execution_evidence_journal_v2(
            journal_path,
            authentication_key=journal_key,
            trusted_checkpoint=trusted_checkpoint,
        )
        durable = reopen_execution_evidence_archive_v2(
            archive.archive_bytes,
            trusted_journal_state=trusted_journal,
            authority_resolver=resolver,
        )
        receipt = issuance.execution_records[0]
        self.assertEqual(
            durable.validation_snapshot.executions_for(
                issuance.validation_record.digest
            ),
            (receipt,),
        )
        self.assertEqual(
            durable.validation_snapshot.result_bytes(receipt),
            raw.stdout,
        )
        self.assertEqual(
            durable.validation_snapshot.require_chain(
                issuance.validation_record,
                artifact=self.artifact,
                capability=self.capability,
                policy=self.policy,
                registry=self.registry,
                expected_execution_digests=(receipt.execution_digest,),
                profile_digest=self.candidate.profile.profile_digest,
                approval_digests=(approval.approval_digest,),
                run_configuration_digests=(run.digest,),
            ),
            (receipt,),
        )


if __name__ == "__main__":
    unittest.main()
