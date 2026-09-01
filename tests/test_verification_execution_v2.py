from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
)
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.graph import DependencyClosure
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    AuditRecord,
    AuditStatus,
    NativeDecidePolicy,
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorExecutionRecord,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorRegistry,
    ValidatorUpstreamBinding,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)
from proofgraph.policy import require_lean_artifact_verifier_output
from proofgraph.runtime import ValidationExecutionSnapshot
from proofgraph.verification_authority import (
    ActiveVerifierV2,
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from proofgraph.verification_authority_controller_v2 import (
    issue_verifier_approval_v3,
)
from proofgraph.verification_execution_v2 import (
    AUDIT_EXECUTION_RECORD_V2,
    AUDIT_RESULT_RECORD_V2,
    VALIDATOR_EXECUTION_RECORD_V2,
    VALIDATOR_RESULT_RECORD_V2,
    VERIFICATION_EXECUTION_GENERATION_V2,
    AuditExecutionIssuanceV2,
    AuditExecutionRecordV2,
    AuditExecutionSnapshotV2,
    ValidationExecutionIssuanceV2,
    ValidationExecutionSnapshotV2,
    ValidatorExecutionRecordV2,
    VerifierResultChannelV2,
    VerifierResultSourceV2,
    VerificationExecutionV2Error,
    issue_audit_execution_v2,
    issue_validation_execution_v2,
    require_audit_execution_v2,
    require_validation_execution_v2,
    verification_execution_v2_implementation_digest,
)
from proofgraph.verification_environment_v2 import (
    capture_verification_environment_v2,
)
from proofgraph.verification_runtime_v2 import (
    ProductionVerifierRuntimeV2,
    RawVerifierExecutionV2,
    VerifierRuntimeV2Error,
    VerifierRunConfigurationV2,
    local_executor_v2_capability_report_digest,
    local_executor_v2_interface_digest,
    local_linux_v2_isolation_policy_digest,
    local_linux_v2_network_policy_digest,
    local_linux_v2_required_profile_component_digests,
    local_linux_v2_resource_policy_digest,
    verification_runtime_v2_implementation_digest,
)
from tests.verification_deployment_review_v2_fixtures import (
    compose_review_candidate_for_native_deployment_v2,
    make_fixture_operational_corpus_bundle_v2,
    make_reviewed_native_deployment_v2,
)
from tests.verification_authority_state_v2_fixtures import (
    make_authority_state_store_v3,
)


def digest(value: str | bytes) -> str:
    payload = value.encode("utf-8") if type(value) is str else value
    return sha256_digest(payload)


def capability_report() -> LocalExecutorV2CapabilityReport:
    return LocalExecutorV2CapabilityReport(
        machine=LocalExecutorV2.native_machine,
        kernel_release="6.12.0-qualified",
        landlock_abi=6,
        libseccomp_argument_filtering=True,
        seccomp_filter_probe_passed=True,
        descriptor_execve=True,
        known_qemu_user_indicators_absent=True,
        stable_unprivileged_identity=True,
        capability_sets_empty=True,
    )


class VerificationExecutionImplementationIdentityTests(unittest.TestCase):
    def test_digest_covers_authority_state_and_deployment_review(self) -> None:
        original_read_bytes = Path.read_bytes
        baseline = verification_execution_v2_implementation_digest()

        for target in (
            "verification_authority_state_v2.py",
            "verification_deployment_review_v2.py",
            "verification_native_darwin_deployment_v2.py",
            "verification_reproducer_binding_v2.py",
        ):
            def altered(path: Path, selected: str = target) -> bytes:
                payload = original_read_bytes(path)
                if path.name == selected:
                    return payload + b"\n# authority identity mutation\n"
                return payload

            with self.subTest(source=target), patch.object(
                Path,
                "read_bytes",
                new=altered,
            ):
                self.assertNotEqual(
                    verification_execution_v2_implementation_digest(),
                    baseline,
                )


class PortableExecutionEvidenceFixture:
    """Runs the real coordinator factory around an exact behavior-mocked executor."""

    def __init__(self, root: Path) -> None:
        self.base_root = root.resolve(strict=True)
        self.root = self.base_root / "authority"
        self.root.mkdir(mode=0o700)
        toolchain_root = self.base_root / "toolchain"
        toolchain_root.mkdir(mode=0o700)
        self.checker_path = toolchain_root / "checker"
        self.checker_path.write_bytes(b"qualified-checker-bytes")
        self.checker_path.chmod(0o500)
        self.other_checker_path = toolchain_root / "other-checker"
        self.other_checker_path.write_bytes(b"other-qualified-checker-bytes")
        self.other_checker_path.chmod(0o500)
        self.policy_limits = LocalExecutorV2Policy(
            max_stdout_bytes=16 * 1024,
            max_stderr_bytes=4096,
            max_output_file_bytes=16 * 1024,
            max_aggregate_output_bytes=32 * 1024,
            max_output_entries=8,
            max_output_depth=4,
            max_timeout_seconds=60,
            min_memory_bytes=64 * 1024 * 1024,
            max_memory_bytes=1024 * 1024 * 1024,
            open_files=64,
            max_input_paths=16,
        )
        self.executor = object.__new__(LocalExecutorV2)
        self.executor.policy = self.policy_limits
        self.executor._configuration_digest = digest("executor-config")
        self.executor._execution_roots = (SimpleNamespace(path=self.root),)
        self.executor._system_read_paths = ()
        self.checker_digest = digest(self.checker_path.read_bytes())
        self.other_checker_digest = digest(self.other_checker_path.read_bytes())
        checker_identity = SimpleNamespace(
            path=self.checker_path,
            digest=self.checker_digest,
            mode=self.checker_path.stat().st_mode,
        )
        other_checker_identity = SimpleNamespace(
            path=self.other_checker_path,
            digest=self.other_checker_digest,
            mode=self.other_checker_path.stat().st_mode,
        )
        self.executor._worker_identity = checker_identity
        self.executor._python_identity = checker_identity
        binding = ExecutableBindingV2(
            path=self.checker_path,
            digest=self.checker_digest,
        )
        self.executor._bindings = {
            "checker": (
                binding,
                checker_identity,
                (),
                (),
            ),
            "other-checker": (
                ExecutableBindingV2(
                    path=self.other_checker_path,
                    digest=self.other_checker_digest,
                ),
                other_checker_identity,
                (),
                (),
            ),
        }
        self.environment_manifest = capture_verification_environment_v2(
            critical_files=(
                ("checker.other", self.other_checker_path),
                ("checker.primary", self.checker_path),
            ),
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            executor_configuration_digest=self.executor.configuration_digest,
            coordinator_runtime_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
        )
        self.toolchain_manifest_digest = (
            self.environment_manifest.toolchain_manifest_digest
        )
        self.toolchain_digest = digest("semantic-validator-toolchain")
        self.validation_capability = "tests.validator"
        self.audit_capability = "core.audit.dependency"
        self.validation_validator_digest = digest("logical-validator")
        self.audit_validator_digest = digest("logical-auditor")
        self.validation_command_spec = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=digest("artifact-binding-implementation"),
            stage_toolchain_digest=digest("artifact-binding-toolchain"),
            executable_alias="checker",
            executable_digest=self.checker_digest,
            argv_template=("checker", "{artifact_payload}"),
            input_layout={
                "artifact_envelope": "artifact.json",
                "artifact_payload": "input.bin",
            },
            fixed_input_digests={},
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={},
            passive_input_roles=("artifact_envelope",),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 30,
                "memory_bytes": 128 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.validation_workflow_spec = ValidatorWorkflowSpec(
            validator_digest=self.validation_validator_digest,
            toolchain_digest=self.toolchain_digest,
            command_spec_digests=(self.validation_command_spec.digest,),
        ).with_digest()
        self.validation_command_specs = (self.validation_command_spec,)
        self.audit_command_spec = ValidatorCommandSpec(
            stage="dependency_audit",
            stage_implementation_digest=digest("dependency-audit-implementation"),
            stage_toolchain_digest=digest("dependency-audit-toolchain"),
            executable_alias="checker",
            executable_digest=self.checker_digest,
            argv_template=("checker", "{audit_subject_envelope}"),
            input_layout={"audit_subject_envelope": "dependency-closure.json"},
            fixed_input_digests={},
            dynamic_input_roles=("audit_subject_envelope",),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.OUTPUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_INLINE,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 30,
                "memory_bytes": 128 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        self.audit_workflow_spec = ValidatorWorkflowSpec(
            validator_digest=self.audit_validator_digest,
            toolchain_digest=self.toolchain_digest,
            command_spec_digests=(self.audit_command_spec.digest,),
        ).with_digest()
        self.validation_entry = ValidatorEntry(
            capability=self.validation_capability,
            validator_digest=self.validation_validator_digest,
            implementation_digest=self.validation_workflow_spec.digest,
            toolchain_digest=self.toolchain_digest,
            supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        )
        self.audit_entry = ValidatorEntry(
            capability=self.audit_capability,
            validator_digest=self.audit_validator_digest,
            implementation_digest=self.audit_workflow_spec.digest,
            toolchain_digest=self.toolchain_digest,
            supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        )
        self.registry = ValidatorRegistry(
            validator_entries=(self.validation_entry, self.audit_entry),
            reproducer_entries=(),
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="verification-execution-v2-test/1",
            validator_registry_digest=self.registry.digest,
            required_validation_capabilities=(self.validation_capability,),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.24.0",
            mathlib_revision="none",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        self.scope = ScopeRef(
            domain_pack_and_version="tests@2",
            normalized_scope_digest=digest("logical-scope"),
            scope_payload={"case": "v2"},
        )
        self.artifact_payload = b"candidate"
        self.artifact = Artifact(
            payload_digest=digest(self.artifact_payload),
            kind="core/FormalStatement@1",
            problem_version="2.0.0",
            domain_pack_and_version=self.scope.domain_pack_and_version,
            logical_scope=self.scope,
            producer_attempt="verification-v2-fixture",
            parent_artifact_digests=(),
            declared_trust_requirements={"policy_digest": self.policy.digest},
            provenance={"fixture": "verification-execution-v2"},
            media_type="application/octet-stream",
        ).with_digest()
        self.audited_subject = DependencyClosure(
            root_claim_digest=digest("audit-root-claim"),
            claim_digests=(digest("audit-root-claim"),),
            edge_digests=(digest("audit-edge"),),
            artifact_digests=(self.artifact.artifact_digest,),
            child_closure_digests=(),
        ).with_digest()
        self.subject_digest = self.artifact.artifact_digest

    def install_validation_workflow(
        self, command_specs: tuple[ValidatorCommandSpec, ...]
    ) -> None:
        self.validation_command_specs = command_specs
        self.validation_workflow_spec = ValidatorWorkflowSpec(
            validator_digest=self.validation_validator_digest,
            toolchain_digest=self.toolchain_digest,
            command_spec_digests=tuple(spec.digest for spec in command_specs),
        ).with_digest()
        self.validation_entry = ValidatorEntry(
            capability=self.validation_capability,
            validator_digest=self.validation_validator_digest,
            implementation_digest=self.validation_workflow_spec.digest,
            toolchain_digest=self.toolchain_digest,
            supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        )
        self.registry = ValidatorRegistry(
            validator_entries=(self.validation_entry, self.audit_entry),
            reproducer_entries=(),
        ).with_digest()
        self.policy = replace(
            self.policy,
            digest="",
            validator_registry_digest=self.registry.digest,
        ).with_digest()

    def run_configuration(
        self, command: tuple[str, ...] = ("checker", "input.bin")
    ) -> VerifierRunConfigurationV2:
        return VerifierRunConfigurationV2.for_executor(
            self.executor,
            command=command,
            timeout_seconds=30,
            memory_bytes=128 * 1024 * 1024,
        )

    def active(
        self,
        command: tuple[str, ...] = ("checker", "input.bin"),
        *,
        include_execution_issuer: bool = True,
    ) -> ActiveVerifierV2:
        run = self.run_configuration(command)
        profile = VerifierProfileV2(
            profile_id="linux-x86-64-evidence-test",
            profile_version=1,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.LINUX,
            architecture=LocalExecutorV2.native_machine,
            isolation_backend=LocalExecutorV2.isolation_backend,
            executor_interface_digest=local_executor_v2_interface_digest(),
            executor_implementation_digest=LocalExecutorV2.implementation_digest(),
            runner_implementation_digest=verification_runtime_v2_implementation_digest(),
            critical_component_digests=tuple(
                sorted(
                    (
                        self.checker_digest,
                        self.other_checker_digest,
                        self.validation_entry.implementation_digest,
                        self.audit_entry.implementation_digest,
                        self.audit_command_spec.digest,
                        *local_linux_v2_required_profile_component_digests(
                            self.executor
                        ),
                        *(
                            (verification_execution_v2_implementation_digest(),)
                            if include_execution_issuer
                            else ()
                        ),
                        *(spec.digest for spec in self.validation_command_specs),
                    )
                )
            ),
            toolchain_manifest_digest=self.toolchain_manifest_digest,
            checker_identity_digests=(self.checker_digest,),
            validator_registry_digest=self.registry.digest,
            verification_policy_digest=self.policy.digest,
            isolation_policy_digest=local_linux_v2_isolation_policy_digest(
                self.executor
            ),
            resource_policy_digest=local_linux_v2_resource_policy_digest(
                self.executor
            ),
            network_policy_digest=local_linux_v2_network_policy_digest(
                self.executor
            ),
            required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        ).with_digest()
        operational_corpus = make_fixture_operational_corpus_bundle_v2(
            validator_registry=self.registry,
            acceptance_policy=self.policy,
            workflow_specs=(
                self.validation_workflow_spec,
                self.audit_workflow_spec,
            ),
            command_specs=(
                *self.validation_command_specs,
                self.audit_command_spec,
            ),
            checker_bindings={
                "checker": self.checker_digest,
                "other-checker": self.other_checker_digest,
            },
        )
        candidate = compose_review_candidate_for_native_deployment_v2(
            profile=profile,
            executor=self.executor,
            environment_manifest=self.environment_manifest,
            validator_registry=self.registry,
            acceptance_policy=self.policy,
            operational_corpus_bundle=operational_corpus,
            checker_executable_aliases=("checker",),
            qualification_probe_alias="checker",
        )
        self.environment_manifest = candidate.environment_manifest
        report_digest = local_executor_v2_capability_report_digest(
            self.executor, capability_report()
        )
        deployment_review = make_reviewed_native_deployment_v2(
            candidate=candidate,
            capability_report_digest=report_digest,
            qualification_suite_digest=digest("qualification-suite"),
            evidence_digests=(digest("qualification-evidence"),),
            verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
            label="verification-execution-v2",
        )
        approval = issue_verifier_approval_v3(
            deployment_review,
            run,
            certification_scope_digest=digest("certification-scope"),
            approved_by="test-owner",
            approved_at="2026-01-01T00:00:00Z",
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
        )
        resolver = VerifierAuthorityResolverV2(
            profiles=(profile,),
            deployment_reviews=(deployment_review,),
            approvals=(approval,),
            authority_state_store=make_authority_state_store_v3(
                enabled=(approval.approval_digest,),
                label=(
                    "verification-execution-v2:"
                    f"{approval.approval_digest}"
                ),
            ),
        )
        return resolver.resolve_for_issuance(
            approval.approval_digest,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=approval.certification_scope_digest,
            operating_system=profile.operating_system,
            architecture=profile.architecture,
            isolation_backend=profile.isolation_backend,
            deployment_configuration_digest=(
                deployment_review.deployment_configuration_digest
            ),
            environment_manifest_digest=deployment_review.environment_manifest_digest,
            run_configuration_digest=approval.run_configuration_digest,
        )

    def raw(
        self,
        *,
        stage: str,
        semantic_result: dict[str, object],
        active: ActiveVerifierV2 | None = None,
        result_channel: VerifierResultChannelV2 = VerifierResultChannelV2.STDOUT,
        output_path: str = "semantic.json",
        inputs: tuple[tuple[str, bytes, str], ...] | None = None,
        command: tuple[str, ...] = ("checker", "input.bin"),
        subject_digest: str | None = None,
    ) -> tuple[RawVerifierExecutionV2, ActiveVerifierV2]:
        selected_active = self.active(command) if active is None else active
        selected_subject = (
            self.artifact.artifact_digest
            if subject_digest is None
            else subject_digest
        )

        def execute(request: ExecutionRequest) -> ExecutionResult:
            envelope = {
                **semantic_result,
                "subject_digest": selected_subject,
                "stage": stage,
                "run_nonce": request.attempt_id,
            }
            payload = canonical_json_bytes(envelope) + b"\n"
            stdout = payload if result_channel is VerifierResultChannelV2.STDOUT else b""
            stderr = payload if result_channel is VerifierResultChannelV2.STDERR else b""
            outputs: tuple[Path, ...] = ()
            if result_channel is VerifierResultChannelV2.OUTPUT:
                path = request.output_directory / output_path
                path.write_bytes(payload)
                outputs = (path,)
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=stdout,
                stderr=stderr,
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=outputs,
            )

        self.executor.execute = execute
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ):
            raw = ProductionVerifierRuntimeV2(
                authority_root=self.root,
                executor=self.executor,
                environment_manifest=self.environment_manifest,
            ).execute(
                selected_active,
                subject_digest=selected_subject,
                stage=stage,
                command=command,
                inputs=(
                    (
                        (
                            "artifact.json",
                            canonical_json_bytes(self.artifact.to_dict()),
                            digest(canonical_json_bytes(self.artifact.to_dict())),
                        ),
                        ("input.bin", self.artifact_payload, digest(self.artifact_payload)),
                    )
                    if inputs is None
                    else inputs
                ),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        return raw, selected_active

    def validator_result(self, result: object = True) -> dict[str, object]:
        envelope: dict[str, object] = {
            "schema_version": 1,
            "record_type": VALIDATOR_RESULT_RECORD_V2,
            "generation": VERIFICATION_EXECUTION_GENERATION_V2,
        }
        if type(result) is bool:
            envelope["accepted"] = result
        else:
            envelope["passed"] = True
            envelope["result"] = result
        return envelope

    def audit_result(
        self,
        *,
        status: str = "audited",
        checks: list[dict[str, object]] | None = None,
        findings: list[dict[str, object]] | None = None,
    ) -> dict[str, object]:
        return {
            "schema_version": 1,
            "record_type": AUDIT_RESULT_RECORD_V2,
            "generation": VERIFICATION_EXECUTION_GENERATION_V2,
            "result": status,
            "check_results": [{"check": "closure", "passed": True}]
            if checks is None
            else checks,
            "findings": [] if findings is None else findings,
        }


class VerificationExecutionV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(root, 0o700)
        self.platform_patch = patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "x86_64", "6.12.0-qualified"),
        )
        self.platform_patch.start()
        self.fixture = PortableExecutionEvidenceFixture(root)

    def tearDown(self) -> None:
        self.platform_patch.stop()
        self.temporary.cleanup()

    def validation_issuance(
        self, result: bool | str = True
    ) -> ValidationExecutionIssuanceV2:
        raw, active = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(result),
        )
        return issue_validation_execution_v2(
            raw_executions=(raw,),
            active_verifiers=(active,),
            result_sources=(
                VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT),
            ),
            artifact=self.fixture.artifact,
            logical_scope=self.fixture.scope,
            policy=self.fixture.policy,
            registry=self.fixture.registry,
            capability=self.fixture.validation_capability,
            workflow_spec=self.fixture.validation_workflow_spec,
            command_specs=(self.fixture.validation_command_spec,),
        )

    def audit_issuance(
        self,
        *,
        status: str = "audited",
        checks: list[dict[str, object]] | None = None,
        findings: list[dict[str, object]] | None = None,
    ) -> AuditExecutionIssuanceV2:
        raw, active = self.fixture.raw(
            stage="dependency_audit",
            semantic_result=self.fixture.audit_result(
                status=status,
                checks=checks,
                findings=findings,
            ),
            result_channel=VerifierResultChannelV2.OUTPUT,
            inputs=((
                "dependency-closure.json",
                canonical_json_bytes(self.fixture.audited_subject.to_dict()),
                digest(canonical_json_bytes(self.fixture.audited_subject.to_dict())),
            ),),
            command=("checker", "dependency-closure.json"),
            subject_digest=self.fixture.audited_subject.digest,
        )
        return issue_audit_execution_v2(
            raw_execution=raw,
            active_verifier=active,
            result_source=VerifierResultSourceV2(
                channel=VerifierResultChannelV2.OUTPUT,
                relative_path="semantic.json",
            ),
            audited_subject=self.fixture.audited_subject,
            policy=self.fixture.policy,
            registry=self.fixture.registry,
            capability=self.fixture.audit_capability,
            workflow_spec=self.fixture.audit_workflow_spec,
            command_spec=self.fixture.audit_command_spec,
        )

    def test_active_profile_must_bind_exact_execution_issuer(self) -> None:
        # Reviewed candidate composition rejects the missing issuer before an
        # ActiveVerifierV2 can be manufactured.
        with self.assertRaisesRegex(
            AssertionError,
            "profile differs from composed candidate",
        ):
            self.fixture.active(include_execution_issuer=False)

    def test_inline_result_derives_exact_inner_lean_semantics(self) -> None:
        inline_spec = replace(
            self.fixture.validation_command_spec,
            digest="",
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_INLINE,
        ).with_digest()
        workflow = ValidatorWorkflowSpec(
            validator_digest=self.fixture.validation_validator_digest,
            toolchain_digest=self.fixture.toolchain_digest,
            command_spec_digests=(inline_spec.digest,),
        ).with_digest()
        entry = ValidatorEntry(
            capability=self.fixture.validation_capability,
            validator_digest=self.fixture.validation_validator_digest,
            implementation_digest=workflow.digest,
            toolchain_digest=self.fixture.toolchain_digest,
            supported_trust_classification=(
                TrustClassification.LEAN_KERNEL_VERIFIED
            ),
        )
        registry = ValidatorRegistry(
            validator_entries=(entry, self.fixture.audit_entry),
            reproducer_entries=(),
        ).with_digest()
        policy = replace(
            self.fixture.policy,
            digest="",
            validator_registry_digest=registry.digest,
            minimum_trust_classification=(
                TrustClassification.LEAN_KERNEL_VERIFIED
            ),
        ).with_digest()
        lean_provenance = {
            "schema_version": 1,
            "locked_spec_digest": digest("locked-lean-spec"),
            "theorem_name": "Tests.target",
            "theorem_type": "True",
            "build_output_digest": digest("lean-build-output"),
            "command_digest": digest("lean-command"),
        }
        artifact = replace(
            self.fixture.artifact,
            artifact_digest="",
            declared_trust_requirements={"policy_digest": policy.digest},
            provenance={"lean_validation": lean_provenance},
        ).with_digest()
        self.fixture.validation_command_spec = inline_spec
        self.fixture.validation_command_specs = (inline_spec,)
        self.fixture.validation_workflow_spec = workflow
        self.fixture.validation_entry = entry
        self.fixture.registry = registry
        self.fixture.policy = policy
        self.fixture.artifact = artifact
        self.fixture.subject_digest = artifact.artifact_digest

        inner = {
            "schema_version": 1,
            "accepted": True,
            "artifact_digest": artifact.artifact_digest,
            "artifact_envelope_digest": digest(
                canonical_json_bytes(artifact.to_dict())
            ),
            "payload_digest": artifact.payload_digest,
            "validator_digest": entry.validator_digest,
            "validator_implementation_digest": entry.implementation_digest,
            "toolchain_digest": entry.toolchain_digest,
            "policy_digest": policy.digest,
            "locked_spec_digest": lean_provenance["locked_spec_digest"],
            "theorem_name": lean_provenance["theorem_name"],
            "theorem_type": lean_provenance["theorem_type"],
            "build_output_digest": lean_provenance["build_output_digest"],
            "axiom_result": [],
            "command_digest": lean_provenance["command_digest"],
            "exit_status": "succeeded",
            "exit_code": 0,
        }

        def attempt(result: object) -> ValidationExecutionIssuanceV2:
            envelope = {
                "schema_version": 1,
                "record_type": VALIDATOR_RESULT_RECORD_V2,
                "generation": VERIFICATION_EXECUTION_GENERATION_V2,
                "passed": True,
                "result": result,
            }
            raw, active = self.fixture.raw(
                stage="artifact_binding",
                semantic_result=envelope,
            )
            return issue_validation_execution_v2(
                raw_executions=(raw,),
                active_verifiers=(active,),
                result_sources=(
                    VerifierResultSourceV2(
                        channel=VerifierResultChannelV2.STDOUT
                    ),
                ),
                artifact=artifact,
                logical_scope=self.fixture.scope,
                policy=policy,
                registry=registry,
                capability=self.fixture.validation_capability,
                workflow_spec=workflow,
                command_specs=(inline_spec,),
            )

        issuance = attempt(inner)
        expected_inner = canonical_json_bytes(inner).decode("utf-8")
        self.assertEqual(issuance.validation_record.result, expected_inner)
        self.assertEqual(issuance.execution_records[-1].semantic_result, expected_inner)
        self.assertEqual(
            issuance.execution_records[-1].semantic_result_digest,
            digest(issuance.semantic_result_bytes[-1]),
        )
        self.assertNotEqual(
            issuance.validation_record.result.encode("utf-8"),
            issuance.semantic_result_bytes[-1].removesuffix(b"\n"),
        )
        self.assertEqual(
            require_lean_artifact_verifier_output(
                issuance.validation_record.result,
                artifact=artifact,
                entry=entry,
                policy=policy,
            ),
            inner,
        )
        receipt = issuance.execution_records[0]
        self.assertEqual(
            issuance.snapshot().require_chain(
                issuance.validation_record,
                artifact=artifact,
                capability=self.fixture.validation_capability,
                policy=policy,
                registry=registry,
                expected_execution_digests=(receipt.execution_digest,),
                profile_digest=receipt.run.profile_digest,
                approval_digests=(receipt.run.approval_digest,),
                run_configuration_digests=(receipt.run.run_configuration_digest,),
            ),
            (receipt,),
        )

        for ambiguous in (True, '{"accepted":true, "schema_version":1}'):
            with self.subTest(ambiguous=ambiguous):
                with self.assertRaisesRegex(
                    VerificationExecutionV2Error,
                    "inner result object",
                ):
                    attempt(ambiguous)
        forged = {**inner, "artifact_digest": digest("forged-artifact")}
        with self.assertRaisesRegex(
            VerificationExecutionV2Error,
            "Lean validation result",
        ):
            attempt(forged)

    def test_validator_factory_issues_canonical_record_and_deep_snapshot(self) -> None:
        issuance = self.validation_issuance()
        record = issuance.validation_record
        receipt = issuance.execution_records[0]
        self.assertIs(issuance.artifact, self.fixture.artifact)
        self.assertEqual(
            issuance.artifact_envelope_bytes,
            canonical_json_bytes(self.fixture.artifact.to_dict()),
        )
        self.assertEqual(issuance.artifact_payload_bytes, self.fixture.artifact_payload)
        self.assertTrue(record.verify_digest())
        self.assertTrue(receipt.verify_digest())
        self.assertEqual(receipt.record_type, VALIDATOR_EXECUTION_RECORD_V2)
        self.assertEqual(receipt.generation, VERIFICATION_EXECUTION_GENERATION_V2)
        self.assertEqual(
            ValidatorExecutionRecordV2.from_dict(receipt.to_dict()), receipt
        )
        self.assertEqual(receipt.run.subject_digest, self.fixture.subject_digest)
        self.assertEqual(receipt.run.stage, "artifact_binding")
        self.assertEqual(receipt.run.command_digest, issuance.raw_executions[0].command_digest)
        self.assertEqual(receipt.run.checker_digest, self.fixture.checker_digest)
        self.assertEqual(
            receipt.validator_toolchain_digest,
            self.fixture.toolchain_digest,
        )
        self.assertEqual(
            receipt.run.toolchain_manifest_digest,
            self.fixture.toolchain_manifest_digest,
        )
        self.assertNotEqual(
            receipt.validator_toolchain_digest,
            receipt.run.toolchain_manifest_digest,
        )
        self.assertEqual(
            {item.relative_path: item.payload_digest for item in receipt.run.inputs}[
                "input.bin"
            ],
            digest(b"candidate"),
        )
        self.assertEqual(
            receipt.workflow_spec_digest,
            self.fixture.validation_workflow_spec.digest,
        )
        self.assertEqual(
            receipt.command_spec_digest,
            self.fixture.validation_command_spec.digest,
        )
        self.assertEqual(
            receipt.stage_implementation_digest,
            self.fixture.validation_command_spec.stage_implementation_digest,
        )
        self.assertEqual(
            receipt.stage_toolchain_digest,
            self.fixture.validation_command_spec.stage_toolchain_digest,
        )
        self.assertEqual(receipt.run.stdout_digest, digest(issuance.semantic_result_bytes[0]))
        self.assertEqual(
            receipt.run.environment_manifest_digest,
            self.fixture.environment_manifest.environment_manifest_digest,
        )
        self.assertEqual(receipt.run.capability_report_digest, issuance.raw_executions[0].capability_report_digest)

        snapshot = issuance.snapshot()
        resolved = snapshot.require_chain(
            record,
            artifact=self.fixture.artifact,
            capability=self.fixture.validation_capability,
            policy=self.fixture.policy,
            registry=self.fixture.registry,
            expected_execution_digests=(receipt.execution_digest,),
            profile_digest=receipt.run.profile_digest,
            approval_digests=(receipt.run.approval_digest,),
            run_configuration_digests=(receipt.run.run_configuration_digest,),
        )
        self.assertEqual(resolved, (receipt,))
        self.assertEqual(snapshot.result_bytes(receipt), issuance.semantic_result_bytes[0])

    def test_multistage_validation_binds_workflow_order_roles_and_upstream_bytes(self) -> None:
        compile_spec = ValidatorCommandSpec(
            stage="compile",
            stage_implementation_digest=digest("compile-implementation"),
            stage_toolchain_digest=digest("compile-toolchain"),
            executable_alias="checker",
            executable_digest=self.fixture.checker_digest,
            argv_template=("checker", "{source}"),
            input_layout={"config": "config.json", "source": "source.bin"},
            fixed_input_digests={"config": digest(b"fixed-config")},
            dynamic_input_roles=("source",),
            required_upstream_bindings={},
            passive_input_roles=("config",),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 30,
                "memory_bytes": 128 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        final_spec = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=digest("final-implementation"),
            stage_toolchain_digest=digest("final-toolchain"),
            executable_alias="checker",
            executable_digest=self.fixture.checker_digest,
            argv_template=("checker", "{artifact_payload}", "{compile_result}"),
            input_layout={
                "artifact_envelope": "artifact.json",
                "artifact_payload": "input.bin",
                "compile_result": "compile.json",
            },
            fixed_input_digests={},
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={
                "compile_result": ValidatorUpstreamBinding(
                    stage="compile",
                    channel=ValidatorUpstreamChannel.RESULT,
                )
            },
            passive_input_roles=("artifact_envelope",),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": 30,
                "memory_bytes": 128 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        specs = (compile_spec, final_spec)
        self.fixture.install_validation_workflow(specs)
        first_active = self.fixture.active(("checker", "source.bin"))
        unlinked_final_active = self.fixture.active(
            ("checker", "input.bin", "compile.json")
        )
        nonfinal = {
            "schema_version": 1,
            "record_type": VALIDATOR_RESULT_RECORD_V2,
            "generation": VERIFICATION_EXECUTION_GENERATION_V2,
            "passed": True,
        }
        first, _ = self.fixture.raw(
            stage="compile",
            semantic_result=nonfinal,
            active=first_active,
            command=("checker", "source.bin"),
            inputs=(
                ("config.json", b"fixed-config", digest(b"fixed-config")),
                ("source.bin", b"source", digest(b"source")),
            ),
        )
        unlinked_second, _ = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(),
            active=unlinked_final_active,
            command=("checker", "input.bin", "compile.json"),
            inputs=(
                (
                    "artifact.json",
                    canonical_json_bytes(self.fixture.artifact.to_dict()),
                    digest(canonical_json_bytes(self.fixture.artifact.to_dict())),
                ),
                ("compile.json", b"wrong", digest(b"wrong")),
                (
                    "input.bin",
                    self.fixture.artifact_payload,
                    digest(self.fixture.artifact_payload),
                ),
            ),
        )
        source = VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT)
        with self.assertRaisesRegex(
            VerificationExecutionV2Error, "upstream input role"
        ):
            issue_validation_execution_v2(
                raw_executions=(first, unlinked_second),
                active_verifiers=(first_active, unlinked_final_active),
                result_sources=(source, source),
                artifact=self.fixture.artifact,
                logical_scope=self.fixture.scope,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.validation_capability,
                workflow_spec=self.fixture.validation_workflow_spec,
                command_specs=specs,
            )
        final_active = self.fixture.active(("checker", "input.bin", "compile.json"))
        second, _ = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(),
            active=final_active,
            command=("checker", "input.bin", "compile.json"),
            inputs=(
                (
                    "artifact.json",
                    canonical_json_bytes(self.fixture.artifact.to_dict()),
                    digest(canonical_json_bytes(self.fixture.artifact.to_dict())),
                ),
                ("compile.json", first.stdout, digest(first.stdout)),
                (
                    "input.bin",
                    self.fixture.artifact_payload,
                    digest(self.fixture.artifact_payload),
                ),
            ),
        )
        issuance = issue_validation_execution_v2(
            raw_executions=(first, second),
            active_verifiers=(first_active, final_active),
            result_sources=(source, source),
            artifact=self.fixture.artifact,
            logical_scope=self.fixture.scope,
            policy=self.fixture.policy,
            registry=self.fixture.registry,
            capability=self.fixture.validation_capability,
            workflow_spec=self.fixture.validation_workflow_spec,
            command_specs=specs,
        )
        compile_receipt, final_receipt = issuance.execution_records
        self.assertIsNone(compile_receipt.semantic_result)
        self.assertIs(final_receipt.semantic_result, True)
        self.assertEqual(compile_receipt.upstream_execution_digests, ())
        self.assertEqual(
            final_receipt.upstream_execution_digests,
            (compile_receipt.execution_digest,),
        )
        self.assertEqual(
            final_receipt.upstream_result_bindings[0].role,
            "compile_result",
        )
        self.assertEqual(
            compile_receipt.input_bindings[0].source.value,
            "fixed",
        )
        self.assertEqual(
            issuance.snapshot().require_chain(
                issuance.validation_record,
                artifact=self.fixture.artifact,
                capability=self.fixture.validation_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digests=tuple(
                    item.execution_digest for item in issuance.execution_records
                ),
                profile_digest=compile_receipt.run.profile_digest,
                approval_digests=(
                    compile_receipt.run.approval_digest,
                    final_receipt.run.approval_digest,
                ),
                run_configuration_digests=(
                    compile_receipt.run.run_configuration_digest,
                    final_receipt.run.run_configuration_digest,
                ),
            ),
            issuance.execution_records,
        )

    def test_audit_factory_constructs_record_from_actual_output_and_resolves(self) -> None:
        issuance = self.audit_issuance()
        record = issuance.audit_record
        receipt = issuance.execution_record
        self.assertIs(issuance.audited_subject, self.fixture.audited_subject)
        self.assertEqual(
            issuance.audited_subject_envelope_bytes,
            canonical_json_bytes(self.fixture.audited_subject.to_dict()),
        )
        self.assertTrue(record.verify_digest())
        self.assertIs(record.result, AuditStatus.AUDITED)
        self.assertEqual(receipt.record_type, AUDIT_EXECUTION_RECORD_V2)
        self.assertEqual(AuditExecutionRecordV2.from_dict(receipt.to_dict()), receipt)
        snapshot = issuance.snapshot()
        resolved = snapshot.require_execution(
            record,
            audited_subject=self.fixture.audited_subject,
            capability=self.fixture.audit_capability,
            policy=self.fixture.policy,
            registry=self.fixture.registry,
            expected_execution_digest=receipt.execution_digest,
            profile_digest=receipt.run.profile_digest,
            approval_digest=receipt.run.approval_digest,
            run_configuration_digest=receipt.run.run_configuration_digest,
        )
        self.assertEqual(resolved, receipt)
        self.assertEqual(snapshot.result_bytes(receipt), issuance.semantic_result_bytes)

    def test_digest_valid_caller_authored_passing_audit_has_no_authority(self) -> None:
        issuance = self.audit_issuance()
        fabricated = AuditRecord(
            subject_digest=issuance.audit_record.subject_digest,
            acceptance_policy_digest=issuance.audit_record.acceptance_policy_digest,
            check_results=issuance.audit_record.check_results,
            findings=issuance.audit_record.findings,
            result=AuditStatus.AUDITED,
            auditor_digest=issuance.audit_record.auditor_digest,
            toolchain_digest=issuance.audit_record.toolchain_digest,
            environment_digest=digest("attacker-environment"),
            timestamp=issuance.audit_record.timestamp,
        ).with_digest()
        self.assertTrue(fabricated.verify_digest())
        with self.assertRaisesRegex(
            VerificationExecutionV2Error, "no retained V2 auditor execution"
        ):
            issuance.snapshot().require_execution(
                fabricated,
                audited_subject=self.fixture.audited_subject,
                capability=self.fixture.audit_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digest=issuance.execution_record.execution_digest,
                profile_digest=issuance.execution_record.run.profile_digest,
                approval_digest=issuance.execution_record.run.approval_digest,
                run_configuration_digest=issuance.execution_record.run.run_configuration_digest,
            )

    def test_validation_subject_envelope_payload_and_object_are_exact(self) -> None:
        source = VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT)

        def attempt(
            raw: RawVerifierExecutionV2,
            active: ActiveVerifierV2,
            artifact: Artifact,
        ) -> ValidationExecutionIssuanceV2:
            return issue_validation_execution_v2(
                raw_executions=(raw,),
                active_verifiers=(active,),
                result_sources=(source,),
                artifact=artifact,
                logical_scope=self.fixture.scope,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.validation_capability,
                workflow_spec=self.fixture.validation_workflow_spec,
                command_specs=self.fixture.validation_command_specs,
            )

        wrong_envelope, active = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(),
            inputs=(
                ("artifact.json", b"{}", digest(b"{}")),
                (
                    "input.bin",
                    self.fixture.artifact_payload,
                    digest(self.fixture.artifact_payload),
                ),
            ),
        )
        with self.assertRaisesRegex(
            VerificationExecutionV2Error, "artifact_envelope bytes"
        ):
            attempt(wrong_envelope, active, self.fixture.artifact)

        wrong_payload, active = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(),
            inputs=(
                (
                    "artifact.json",
                    canonical_json_bytes(self.fixture.artifact.to_dict()),
                    digest(canonical_json_bytes(self.fixture.artifact.to_dict())),
                ),
                ("input.bin", b"other-payload", digest(b"other-payload")),
            ),
        )
        with self.assertRaisesRegex(
            VerificationExecutionV2Error, "artifact_payload bytes"
        ):
            attempt(wrong_payload, active, self.fixture.artifact)

        other_artifact = replace(
            self.fixture.artifact,
            artifact_digest="",
            provenance={"fixture": "different-artifact"},
        ).with_digest()
        raw, active = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(),
        )
        with self.assertRaisesRegex(
            VerificationExecutionV2Error, "raw validation subject"
        ):
            attempt(raw, active, other_artifact)

        same_digest_hostile = replace(
            self.fixture.artifact,
            payload_digest=digest("substituted-payload-identity"),
        )
        self.assertEqual(
            same_digest_hostile.artifact_digest,
            self.fixture.artifact.artifact_digest,
        )
        with self.assertRaisesRegex(VerificationExecutionV2Error, "invalid identity"):
            attempt(raw, active, same_digest_hostile)

        issuance = attempt(raw, active, self.fixture.artifact)
        equal_but_distinct = Artifact.from_dict(self.fixture.artifact.to_dict())
        self.assertEqual(equal_but_distinct, self.fixture.artifact)
        self.assertIsNot(equal_but_distinct, self.fixture.artifact)
        receipt = issuance.execution_records[0]
        with self.assertRaisesRegex(VerificationExecutionV2Error, "Artifact"):
            issuance.snapshot().require_chain(
                issuance.validation_record,
                artifact=equal_but_distinct,
                capability=self.fixture.validation_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digests=(receipt.execution_digest,),
                profile_digest=receipt.run.profile_digest,
                approval_digests=(receipt.run.approval_digest,),
                run_configuration_digests=(receipt.run.run_configuration_digest,),
            )

    def test_audit_subject_envelope_and_object_are_exact(self) -> None:
        source = VerifierResultSourceV2(
            channel=VerifierResultChannelV2.OUTPUT,
            relative_path="semantic.json",
        )

        def attempt(
            raw: RawVerifierExecutionV2,
            active: ActiveVerifierV2,
            subject: DependencyClosure,
        ) -> AuditExecutionIssuanceV2:
            return issue_audit_execution_v2(
                raw_execution=raw,
                active_verifier=active,
                result_source=source,
                audited_subject=subject,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.audit_capability,
                workflow_spec=self.fixture.audit_workflow_spec,
                command_spec=self.fixture.audit_command_spec,
            )

        wrong_envelope, active = self.fixture.raw(
            stage="dependency_audit",
            semantic_result=self.fixture.audit_result(),
            result_channel=VerifierResultChannelV2.OUTPUT,
            inputs=(("dependency-closure.json", b"{}", digest(b"{}")),),
            command=("checker", "dependency-closure.json"),
            subject_digest=self.fixture.audited_subject.digest,
        )
        with self.assertRaisesRegex(
            VerificationExecutionV2Error, "audit_subject_envelope bytes"
        ):
            attempt(wrong_envelope, active, self.fixture.audited_subject)

        other_subject = replace(
            self.fixture.audited_subject,
            digest="",
            edge_digests=(digest("different-audit-edge"),),
        ).with_digest()
        raw, active = self.fixture.raw(
            stage="dependency_audit",
            semantic_result=self.fixture.audit_result(),
            result_channel=VerifierResultChannelV2.OUTPUT,
            inputs=((
                "dependency-closure.json",
                canonical_json_bytes(self.fixture.audited_subject.to_dict()),
                digest(canonical_json_bytes(self.fixture.audited_subject.to_dict())),
            ),),
            command=("checker", "dependency-closure.json"),
            subject_digest=self.fixture.audited_subject.digest,
        )
        with self.assertRaisesRegex(VerificationExecutionV2Error, "raw audit subject"):
            attempt(raw, active, other_subject)

        same_digest_hostile = replace(
            self.fixture.audited_subject,
            edge_digests=(digest("substituted-edge"),),
        )
        self.assertEqual(
            same_digest_hostile.digest,
            self.fixture.audited_subject.digest,
        )
        with self.assertRaisesRegex(VerificationExecutionV2Error, "invalid identity"):
            attempt(raw, active, same_digest_hostile)

        issuance = attempt(raw, active, self.fixture.audited_subject)
        equal_but_distinct = DependencyClosure.from_dict(
            self.fixture.audited_subject.to_dict()
        )
        self.assertEqual(equal_but_distinct, self.fixture.audited_subject)
        self.assertIsNot(equal_but_distinct, self.fixture.audited_subject)
        receipt = issuance.execution_record
        with self.assertRaisesRegex(VerificationExecutionV2Error, "audited subject"):
            issuance.snapshot().require_execution(
                issuance.audit_record,
                audited_subject=equal_but_distinct,
                capability=self.fixture.audit_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digest=receipt.execution_digest,
                profile_digest=receipt.run.profile_digest,
                approval_digest=receipt.run.approval_digest,
                run_configuration_digest=receipt.run.run_configuration_digest,
            )

    def test_semantic_replay_wrong_nonce_generation_and_channel_fail_closed(self) -> None:
        bad_generation = self.fixture.validator_result()
        bad_generation["generation"] = "proofgraph.verification-execution/1"
        raw, active = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=bad_generation,
        )
        with self.assertRaisesRegex(VerificationExecutionV2Error, "generation"):
            issue_validation_execution_v2(
                raw_executions=(raw,),
                active_verifiers=(active,),
                result_sources=(VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT),),
                artifact=self.fixture.artifact,
                logical_scope=self.fixture.scope,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.validation_capability,
                workflow_spec=self.fixture.validation_workflow_spec,
                command_specs=self.fixture.validation_command_specs,
            )

        raw, active = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(),
        )
        with self.assertRaisesRegex(VerificationExecutionV2Error, "result channel"):
            issue_validation_execution_v2(
                raw_executions=(raw,),
                active_verifiers=(active,),
                result_sources=(VerifierResultSourceV2(channel=VerifierResultChannelV2.STDERR),),
                artifact=self.fixture.artifact,
                logical_scope=self.fixture.scope,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.validation_capability,
                workflow_spec=self.fixture.validation_workflow_spec,
                command_specs=self.fixture.validation_command_specs,
            )

        def stale_execute(request: ExecutionRequest) -> ExecutionResult:
            payload = canonical_json_bytes(
                {
                    **self.fixture.validator_result(),
                    "subject_digest": self.fixture.subject_digest,
                    "stage": "artifact_binding",
                    "run_nonce": "1" * 64,
                }
            ) + b"\n"
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=payload,
                stderr=b"",
                wall_time_seconds=0.1,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=(),
            )

        self.fixture.executor.execute = stale_execute
        active = self.fixture.active()
        with patch.object(LocalExecutorV2, "capability_report", return_value=capability_report()):
            stale_raw = ProductionVerifierRuntimeV2(
                authority_root=self.fixture.root,
                executor=self.fixture.executor,
                environment_manifest=self.fixture.environment_manifest,
            ).execute(
                active,
                subject_digest=self.fixture.artifact.artifact_digest,
                stage="artifact_binding",
                command=("checker", "input.bin"),
                inputs=(
                    (
                        "artifact.json",
                        canonical_json_bytes(self.fixture.artifact.to_dict()),
                        digest(canonical_json_bytes(self.fixture.artifact.to_dict())),
                    ),
                    (
                        "input.bin",
                        self.fixture.artifact_payload,
                        digest(self.fixture.artifact_payload),
                    ),
                ),
                timeout_seconds=30,
                memory_bytes=128 * 1024 * 1024,
            )
        with self.assertRaisesRegex(VerificationExecutionV2Error, "run_nonce"):
            issue_validation_execution_v2(
                raw_executions=(stale_raw,),
                active_verifiers=(active,),
                result_sources=(VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT),),
                artifact=self.fixture.artifact,
                logical_scope=self.fixture.scope,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.validation_capability,
                workflow_spec=self.fixture.validation_workflow_spec,
                command_specs=self.fixture.validation_command_specs,
            )

    def test_generation_three_results_reject_generation_two_wire_identity(
        self,
    ) -> None:
        self.assertEqual(VALIDATOR_RESULT_RECORD_V2, "proofgraph.validator-result/3")
        self.assertEqual(AUDIT_RESULT_RECORD_V2, "proofgraph.audit-result/3")
        self.assertEqual(
            VERIFICATION_EXECUTION_GENERATION_V2,
            "proofgraph.verification-execution/3",
        )

        def issue_validator(envelope: dict[str, object]) -> None:
            raw, active = self.fixture.raw(
                stage="artifact_binding",
                semantic_result=envelope,
            )
            issue_validation_execution_v2(
                raw_executions=(raw,),
                active_verifiers=(active,),
                result_sources=(
                    VerifierResultSourceV2(
                        channel=VerifierResultChannelV2.STDOUT
                    ),
                ),
                artifact=self.fixture.artifact,
                logical_scope=self.fixture.scope,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.validation_capability,
                workflow_spec=self.fixture.validation_workflow_spec,
                command_specs=self.fixture.validation_command_specs,
            )

        def issue_audit(envelope: dict[str, object]) -> None:
            subject_bytes = canonical_json_bytes(
                self.fixture.audited_subject.to_dict()
            )
            raw, active = self.fixture.raw(
                stage="dependency_audit",
                semantic_result=envelope,
                result_channel=VerifierResultChannelV2.OUTPUT,
                inputs=((
                    "dependency-closure.json",
                    subject_bytes,
                    digest(subject_bytes),
                ),),
                command=("checker", "dependency-closure.json"),
                subject_digest=self.fixture.audited_subject.digest,
            )
            issue_audit_execution_v2(
                raw_execution=raw,
                active_verifier=active,
                result_source=VerifierResultSourceV2(
                    channel=VerifierResultChannelV2.OUTPUT,
                    relative_path="semantic.json",
                ),
                audited_subject=self.fixture.audited_subject,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                capability=self.fixture.audit_capability,
                workflow_spec=self.fixture.audit_workflow_spec,
                command_spec=self.fixture.audit_command_spec,
            )

        cases = (
            (
                "validator-record-type",
                issue_validator,
                {
                    **self.fixture.validator_result(),
                    "record_type": "proofgraph.validator-result/2",
                },
            ),
            (
                "validator-generation",
                issue_validator,
                {
                    **self.fixture.validator_result(),
                    "generation": "proofgraph.verification-execution/2",
                },
            ),
            (
                "audit-record-type",
                issue_audit,
                {
                    **self.fixture.audit_result(),
                    "record_type": "proofgraph.audit-result/2",
                },
            ),
            (
                "audit-generation",
                issue_audit,
                {
                    **self.fixture.audit_result(),
                    "generation": "proofgraph.verification-execution/2",
                },
            ),
        )
        for label, attempt, envelope in cases:
            with self.subTest(case=label), self.assertRaisesRegex(
                VerificationExecutionV2Error,
                "record_type|generation",
            ):
                attempt(envelope)

    def test_profile_allowed_other_checker_and_success_printer_cannot_issue(self) -> None:
        source = VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT)
        common = {
            "result_sources": (source,),
            "artifact": self.fixture.artifact,
            "logical_scope": self.fixture.scope,
            "policy": self.fixture.policy,
            "registry": self.fixture.registry,
            "capability": self.fixture.validation_capability,
            "workflow_spec": self.fixture.validation_workflow_spec,
            "command_specs": self.fixture.validation_command_specs,
        }

        other_command = ("other-checker", "input.bin")
        with self.assertRaisesRegex(
            VerifierRuntimeV2Error,
            "does not authorize the selected checker executable",
        ):
            self.fixture.raw(
                stage="artifact_binding",
                semantic_result=self.fixture.validator_result(),
                command=other_command,
            )

        printer_command = ("checker", "--print-success")
        printer_raw, printer_active = self.fixture.raw(
            stage="artifact_binding",
            semantic_result=self.fixture.validator_result(),
            command=printer_command,
        )
        self.assertEqual(printer_raw.executable_digest, self.fixture.checker_digest)
        with self.assertRaisesRegex(VerificationExecutionV2Error, "raw command"):
            issue_validation_execution_v2(
                raw_executions=(printer_raw,),
                active_verifiers=(printer_active,),
                **common,
            )

    def test_negative_validation_and_failed_audit_are_retained_but_ineligible(self) -> None:
        validation = self.validation_issuance(False)
        receipt = validation.execution_records[0]
        with self.assertRaisesRegex(VerificationExecutionV2Error, "not affirmative"):
            validation.snapshot().require_chain(
                validation.validation_record,
                artifact=self.fixture.artifact,
                capability=self.fixture.validation_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digests=(receipt.execution_digest,),
                profile_digest=receipt.run.profile_digest,
                approval_digests=(receipt.run.approval_digest,),
                run_configuration_digests=(receipt.run.run_configuration_digest,),
            )

        audit = self.audit_issuance(
            status="audit_failed",
            checks=[{"check": "closure", "passed": False}],
        )
        with self.assertRaisesRegex(VerificationExecutionV2Error, "did not pass"):
            audit.snapshot().require_execution(
                audit.audit_record,
                audited_subject=self.fixture.audited_subject,
                capability=self.fixture.audit_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digest=audit.execution_record.execution_digest,
                profile_digest=audit.execution_record.run.profile_digest,
                approval_digest=audit.execution_record.run.approval_digest,
                run_configuration_digest=audit.execution_record.run.run_configuration_digest,
            )

    def test_inconsistent_audit_status_and_malformed_checks_cannot_issue(self) -> None:
        cases = (
            self.fixture.audit_result(
                status="audited",
                checks=[{"check": "closure", "passed": False}],
            ),
            self.fixture.audit_result(
                status="audited",
                findings=[{"severity": "error", "finding": "bad"}],
            ),
            self.fixture.audit_result(
                status="audited",
                checks=[{"check": "closure", "passed": "yes"}],
            ),
        )
        for semantic in cases:
            raw, active = self.fixture.raw(
                stage="dependency_audit",
                semantic_result=semantic,
                result_channel=VerifierResultChannelV2.OUTPUT,
                inputs=((
                    "dependency-closure.json",
                    canonical_json_bytes(self.fixture.audited_subject.to_dict()),
                    digest(canonical_json_bytes(self.fixture.audited_subject.to_dict())),
                ),),
                command=("checker", "dependency-closure.json"),
                subject_digest=self.fixture.audited_subject.digest,
            )
            with self.subTest(semantic=semantic), self.assertRaises(
                VerificationExecutionV2Error
            ):
                issue_audit_execution_v2(
                    raw_execution=raw,
                    active_verifier=active,
                    result_source=VerifierResultSourceV2(
                        channel=VerifierResultChannelV2.OUTPUT,
                        relative_path="semantic.json",
                    ),
                    audited_subject=self.fixture.audited_subject,
                    policy=self.fixture.policy,
                    registry=self.fixture.registry,
                    capability=self.fixture.audit_capability,
                    workflow_spec=self.fixture.audit_workflow_spec,
                    command_spec=self.fixture.audit_command_spec,
                )

    def test_v1_records_and_resolvers_are_rejected_by_exact_generation_gates(self) -> None:
        validation = self.validation_issuance()
        v2_receipt = validation.execution_records[0]
        v1_receipt = object.__new__(ValidatorExecutionRecord)
        with self.assertRaisesRegex(VerificationExecutionV2Error, "rejects V1"):
            validation.snapshot().result_bytes(v1_receipt)  # type: ignore[arg-type]
        with self.assertRaisesRegex(VerificationExecutionV2Error, "rejects V1"):
            require_validation_execution_v2(
                validation.validation_record,
                execution_resolver=object.__new__(ValidationExecutionSnapshot),
                artifact=self.fixture.artifact,
                capability=self.fixture.validation_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digests=(v2_receipt.execution_digest,),
                profile_digest=v2_receipt.run.profile_digest,
                approval_digests=(v2_receipt.run.approval_digest,),
                run_configuration_digests=(v2_receipt.run.run_configuration_digest,),
            )

        audit = self.audit_issuance()
        with self.assertRaisesRegex(VerificationExecutionV2Error, "rejects V1"):
            audit.snapshot().result_bytes(audit.audit_record)  # type: ignore[arg-type]
        with self.assertRaisesRegex(VerificationExecutionV2Error, "rejects V1"):
            require_audit_execution_v2(
                audit.audit_record,
                execution_resolver=object(),  # type: ignore[arg-type]
                audited_subject=self.fixture.audited_subject,
                capability=self.fixture.audit_capability,
                policy=self.fixture.policy,
                registry=self.fixture.registry,
                expected_execution_digest=audit.execution_record.execution_digest,
                profile_digest=audit.execution_record.run.profile_digest,
                approval_digest=audit.execution_record.run.approval_digest,
                run_configuration_digest=audit.execution_record.run.run_configuration_digest,
            )

    def test_object_new_issuance_and_snapshot_forgeries_are_rejected(self) -> None:
        validation = self.validation_issuance()
        forged_issuance = object.__new__(ValidationExecutionIssuanceV2)
        for field in validation.__dataclass_fields__:
            object.__setattr__(forged_issuance, field, getattr(validation, field))
        with self.assertRaisesRegex(VerificationExecutionV2Error, "not issued"):
            ValidationExecutionSnapshotV2.from_issuances((forged_issuance,))

        forged_snapshot = object.__new__(ValidationExecutionSnapshotV2)
        object.__setattr__(forged_snapshot, "_issuances", validation.snapshot()._issuances)
        with self.assertRaisesRegex(VerificationExecutionV2Error, "not issued"):
            forged_snapshot.executions_for(validation.validation_record.digest)

        audit = self.audit_issuance()
        forged_audit = object.__new__(AuditExecutionIssuanceV2)
        for field in audit.__dataclass_fields__:
            object.__setattr__(forged_audit, field, getattr(audit, field))
        with self.assertRaisesRegex(VerificationExecutionV2Error, "not issued"):
            AuditExecutionSnapshotV2.from_issuances((forged_audit,))

        forged_audit_snapshot = object.__new__(AuditExecutionSnapshotV2)
        object.__setattr__(forged_audit_snapshot, "_issuances", audit.snapshot()._issuances)
        with self.assertRaisesRegex(VerificationExecutionV2Error, "not issued"):
            forged_audit_snapshot.execution_for(audit.audit_record.digest)

    def test_mutated_issuance_and_receipt_substitution_fail_closed(self) -> None:
        issuance = self.validation_issuance()
        original = issuance.execution_records
        replacement = (replace(original[0]),)
        self.assertEqual(replacement, original)
        self.assertIsNot(replacement, original)
        object.__setattr__(issuance, "execution_records", replacement)
        try:
            with self.assertRaisesRegex(VerificationExecutionV2Error, "identity was mutated"):
                ValidationExecutionSnapshotV2.from_issuances((issuance,))
        finally:
            object.__setattr__(issuance, "execution_records", original)

        original_artifact = issuance.artifact
        equal_artifact = Artifact.from_dict(original_artifact.to_dict())
        object.__setattr__(issuance, "artifact", equal_artifact)
        try:
            with self.assertRaisesRegex(
                VerificationExecutionV2Error, "artifact identity was mutated"
            ):
                ValidationExecutionSnapshotV2.from_issuances((issuance,))
        finally:
            object.__setattr__(issuance, "artifact", original_artifact)

        original_payload = issuance.artifact_payload_bytes
        equal_payload = bytes(bytearray(original_payload))
        self.assertEqual(equal_payload, original_payload)
        self.assertIsNot(equal_payload, original_payload)
        object.__setattr__(issuance, "artifact_payload_bytes", equal_payload)
        try:
            with self.assertRaisesRegex(
                VerificationExecutionV2Error,
                "artifact_payload_bytes identity was mutated",
            ):
                ValidationExecutionSnapshotV2.from_issuances((issuance,))
        finally:
            object.__setattr__(issuance, "artifact_payload_bytes", original_payload)

        original_domain = issuance.logical_scope.domain_pack_and_version
        object.__setattr__(
            issuance.logical_scope,
            "domain_pack_and_version",
            "attacker@2",
        )
        try:
            with self.assertRaisesRegex(
                VerificationExecutionV2Error, "content was mutated"
            ):
                ValidationExecutionSnapshotV2.from_issuances((issuance,))
        finally:
            object.__setattr__(
                issuance.logical_scope,
                "domain_pack_and_version",
                original_domain,
            )

        snapshot = issuance.snapshot()
        substituted = replace(
            original[0],
            run=replace(original[0].run, environment_manifest_digest=digest("other-env")),
        ).with_digest()
        with self.assertRaises(VerificationExecutionV2Error):
            snapshot.result_bytes(substituted)

        semantic_toolchain_substitution = replace(
            original[0],
            validator_toolchain_digest=digest("other-semantic-toolchain"),
        ).with_digest()
        manifest_substitution = replace(
            original[0],
            run=replace(
                original[0].run,
                toolchain_manifest_digest=digest("other-critical-file-closure"),
            ),
        ).with_digest()
        workflow_substitution = replace(
            original[0],
            workflow_spec_digest=digest("other-workflow"),
            validator_implementation_digest=digest("other-workflow"),
        ).with_digest()
        command_substitution = replace(
            original[0],
            command_spec_digest=digest("other-command-spec"),
        ).with_digest()
        stage_substitution = replace(
            original[0],
            stage_implementation_digest=digest("other-stage-implementation"),
            stage_toolchain_digest=digest("other-stage-toolchain"),
        ).with_digest()
        for hostile in (
            semantic_toolchain_substitution,
            manifest_substitution,
            workflow_substitution,
            command_substitution,
            stage_substitution,
        ):
            with self.subTest(hostile=hostile.execution_digest), self.assertRaises(
                VerificationExecutionV2Error
            ):
                snapshot.result_bytes(hostile)

    def test_expected_profile_approval_configuration_and_receipt_are_exact(self) -> None:
        issuance = self.validation_issuance()
        receipt = issuance.execution_records[0]
        common = {
            "artifact": self.fixture.artifact,
            "capability": self.fixture.validation_capability,
            "policy": self.fixture.policy,
            "registry": self.fixture.registry,
            "expected_execution_digests": (receipt.execution_digest,),
            "profile_digest": receipt.run.profile_digest,
            "approval_digests": (receipt.run.approval_digest,),
            "run_configuration_digests": (receipt.run.run_configuration_digest,),
        }
        mutations = (
            {"expected_execution_digests": (digest("other-receipt"),)},
            {"profile_digest": digest("other-profile")},
            {"approval_digests": (digest("other-approval"),)},
            {"run_configuration_digests": (digest("other-config"),)},
        )
        for mutation in mutations:
            supplied = {**common, **mutation}
            with self.subTest(mutation=mutation), self.assertRaises(
                VerificationExecutionV2Error
            ):
                issuance.snapshot().require_chain(
                    issuance.validation_record,
                    **supplied,
                )

    def test_canonical_record_generation_cannot_be_relabeled(self) -> None:
        validation = self.validation_issuance()
        receipt = validation.execution_records[0]
        hostile = receipt.to_dict()
        hostile["record_type"] = "proofgraph.validator-execution/1"
        with self.assertRaises(Exception):
            ValidatorExecutionRecordV2.from_dict(hostile)
        hostile = receipt.to_dict()
        hostile["generation"] = "proofgraph.verification-execution/1"
        with self.assertRaises(Exception):
            ValidatorExecutionRecordV2.from_dict(hostile)


if __name__ == "__main__":
    unittest.main()
