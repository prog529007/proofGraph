from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.bundle import (
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_bundle,
    verify_bundle,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.closure import ClosureRepository
from proofgraph.closure_v2 import (
    CLOSURE_V2_GENERATION,
    ClosureEvidenceBindingV2,
    ClosureEvidenceKindV2,
    ClosureRecordV2,
    ClosureRepositoryV2,
    ClosureRouteSubjectV2,
    VerifierExecutionAuthorityBindingV2,
    claim_status_v2,
    closure_v2_implementation_digest,
)
from proofgraph.errors import ClosureError
from proofgraph.graph import ClaimGraph, DependencyClosure
from proofgraph.executor_v2 import LocalExecutorV2
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    AuditRecord,
    Claim,
    ClaimStatus,
    ClosureRecord,
    EvidenceEdge,
    NativeDecidePolicy,
    ProblemManifest,
    ReproducerEntry,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.reproduction import ReproductionExecutionSnapshot
from proofgraph.reproduction_v2 import BundleCommandV2, ReproductionOutputSpecV2
from proofgraph.reproduction_v3 import (
    REPRODUCTION_V3_ARTIFACT_PREFIX,
    REPRODUCTION_V3_BUNDLE_INPUT_PATH,
    REPRODUCTION_V3_COMMAND_PROVENANCE_KEY,
    REPRODUCTION_V3_REQUEST_INPUT_PATH,
    REPRODUCTION_V3_RESULT_OUTPUT_PATH,
    REPRODUCTION_V3_STAGE,
    REPRODUCTION_V3_STDERR_OUTPUT_PATH,
    REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
    ReproductionExecutionRecordV3,
    ReproductionExecutionSnapshotV3,
    canonical_reproduction_request_v3,
    canonical_reproduction_result_v3,
    issue_reproduction_v3,
    reproduction_v3_issuer_implementation_digest,
    reproduction_v3_runtime_command,
)
from proofgraph.runtime import ValidationExecutionSnapshot
from proofgraph.verification_authority import (
    ActiveVerifierV2,
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierActivationV2,
    VerifierApprovalV2,
    VerifierAssuranceTier,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
    VerifierProfileV2,
    VerifierQualificationV2,
    VerifierRevocationV2,
)
from proofgraph.verification_execution_v2 import (
    AuditExecutionRecordV2,
    AuditExecutionSnapshotV2,
    ValidationExecutionSnapshotV2,
    ValidatorExecutionRecordV2,
    VerifierResultChannelV2,
    VerifierResultSourceV2,
    issue_audit_execution_v2,
    issue_validation_execution_v2,
    verification_execution_v2_implementation_digest,
)
from tests.test_verification_execution_v2 import (
    PortableExecutionEvidenceFixture,
    capability_report,
    digest,
)
from proofgraph.verification_runtime_v2 import (
    ProductionVerifierRuntimeV2,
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
    make_qualification_for_review_v2,
    make_reviewed_native_deployment_v2,
)
from tests.verification_authority_state_v2_fixtures import (
    make_authority_state_store_v2,
)


ARTIFACT_KINDS = (
    "core/FormalStatement@1",
    "core/ExecutableCertificate@1",
    "core/CoverageCertificate@1",
)


def scope(label: str) -> ScopeRef:
    return ScopeRef(
        domain_pack_and_version="closure-v2-tests@1",
        normalized_scope_digest=digest(f"scope:{label}"),
        scope_payload={"case": label},
    )


def artifact(
    label: str,
    kind: str,
    logical_scope: ScopeRef,
) -> tuple[Artifact, bytes]:
    payload = f"exact artifact payload: {label}".encode("utf-8")
    record = Artifact(
        payload_digest=digest(payload),
        kind=kind,
        problem_version="closure-v2-tests@1",
        domain_pack_and_version="closure-v2-tests@1",
        logical_scope=logical_scope,
        producer_attempt=f"attempt:{label}",
        parent_artifact_digests=(),
        declared_trust_requirements={"minimum": "external_checked"},
        provenance={"label": label},
        media_type="application/octet-stream",
    ).with_digest()
    return record, payload


def authority_binding(
    receipt: ValidatorExecutionRecordV2 | AuditExecutionRecordV2,
    *,
    operating_system,
    architecture: str,
) -> VerifierExecutionAuthorityBindingV2:
    run = receipt.run
    return VerifierExecutionAuthorityBindingV2(
        execution_digest=receipt.execution_digest,
        profile_digest=run.profile_digest,
        qualification_digest=run.qualification_digest,
        approval_digest=run.approval_digest,
        activation_digest=run.activation_digest,
        certification_scope_digest=run.certification_scope_digest,
        operating_system=operating_system,
        architecture=architecture,
        isolation_backend=run.isolation_backend,
        deployment_configuration_digest=run.deployment_configuration_digest,
        environment_manifest_digest=run.environment_manifest_digest,
        run_configuration_digest=run.run_configuration_digest,
        authority_timestamp=run.authority_timestamp,
    )


def reproduction_authority_binding(
    receipt: ReproductionExecutionRecordV3,
    active: ActiveVerifierV2,
) -> VerifierExecutionAuthorityBindingV2:
    return VerifierExecutionAuthorityBindingV2(
        execution_digest=receipt.digest,
        profile_digest=receipt.profile_digest,
        qualification_digest=receipt.qualification_digest,
        approval_digest=receipt.approval_digest,
        activation_digest=receipt.activation_digest,
        certification_scope_digest=receipt.certification_scope_digest,
        operating_system=active.profile.operating_system,
        architecture=active.profile.architecture,
        isolation_backend=receipt.isolation_backend,
        deployment_configuration_digest=receipt.deployment_configuration_digest,
        environment_manifest_digest=receipt.environment_manifest_digest,
        run_configuration_digest=receipt.runtime_run_configuration_digest,
        authority_timestamp=receipt.timestamp,
    )


def active_for(
    fixture: PortableExecutionEvidenceFixture,
    command: tuple[str, ...],
    *,
    timeout_seconds: int = 30,
    memory_bytes: int = 128 * 1024 * 1024,
) -> ActiveVerifierV2:
    """Issue test authority while binding every combined-registry component."""

    run = VerifierRunConfigurationV2.for_executor(
        fixture.executor,
        command=command,
        timeout_seconds=timeout_seconds,
        memory_bytes=memory_bytes,
    )
    critical_components = {
        verification_execution_v2_implementation_digest(),
        reproduction_v3_issuer_implementation_digest(),
        *local_linux_v2_required_profile_component_digests(fixture.executor),
        fixture.checker_digest,
        fixture.other_checker_digest,
        fixture.audit_command_spec.digest,
        *(spec.digest for spec in fixture.validation_command_specs),
        *(entry.implementation_digest for entry in fixture.registry.validator_entries),
        *(entry.implementation_digest for entry in fixture.registry.reproducer_entries),
    }
    profile = VerifierProfileV2(
        profile_id="linux-x86-64-closure-v2-test",
        profile_version=1,
        assurance_tier=VerifierAssuranceTier.BASELINE,
        operating_system=VerifierOperatingSystem.LINUX,
        architecture=LocalExecutorV2.native_machine,
        isolation_backend=LocalExecutorV2.isolation_backend,
        executor_interface_digest=local_executor_v2_interface_digest(),
        executor_implementation_digest=LocalExecutorV2.implementation_digest(),
        runner_implementation_digest=verification_runtime_v2_implementation_digest(),
        critical_component_digests=tuple(sorted(critical_components)),
        toolchain_manifest_digest=fixture.toolchain_manifest_digest,
        checker_identity_digests=(fixture.checker_digest,),
        validator_registry_digest=fixture.registry.digest,
        verification_policy_digest=fixture.policy.digest,
        isolation_policy_digest=local_linux_v2_isolation_policy_digest(
            fixture.executor
        ),
        resource_policy_digest=local_linux_v2_resource_policy_digest(
            fixture.executor
        ),
        network_policy_digest=local_linux_v2_network_policy_digest(
            fixture.executor
        ),
        required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
    ).with_digest()
    operational_corpus = make_fixture_operational_corpus_bundle_v2(
        validator_registry=fixture.registry,
        acceptance_policy=fixture.policy,
        workflow_specs=(
            fixture.validation_workflow_spec,
            fixture.audit_workflow_spec,
        ),
        command_specs=(
            *fixture.validation_command_specs,
            fixture.audit_command_spec,
        ),
        checker_bindings={
            "checker": fixture.checker_digest,
            "other-checker": fixture.other_checker_digest,
        },
    )
    candidate = compose_review_candidate_for_native_deployment_v2(
        profile=profile,
        executor=fixture.executor,
        environment_manifest=fixture.environment_manifest,
        validator_registry=fixture.registry,
        acceptance_policy=fixture.policy,
        operational_corpus_bundle=operational_corpus,
        checker_executable_aliases=("checker",),
        qualification_probe_alias="checker",
    )
    fixture.environment_manifest = candidate.environment_manifest
    report_digest = local_executor_v2_capability_report_digest(
        fixture.executor,
        capability_report(),
    )
    deployment_review = make_reviewed_native_deployment_v2(
        candidate=candidate,
        capability_report_digest=report_digest,
        qualification_suite_digest=digest("qualification-suite"),
        evidence_digests=(digest("qualification-evidence"),),
        verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        label="closure-v2",
    )
    qualification = make_qualification_for_review_v2(
        deployment_review,
        qualified_by="test-qualification-owner",
        qualified_at="2026-01-01T00:00:00Z",
    )
    approval = VerifierApprovalV2(
        profile_digest=profile.profile_digest,
        qualification_digest=qualification.qualification_digest,
        assurance_tier=profile.assurance_tier,
        operating_system=profile.operating_system,
        architecture=profile.architecture,
        isolation_backend=profile.isolation_backend,
        certification_scope_digest=digest("certification-scope"),
        approved_by="test-independent-reviewer",
        approved_at="2026-01-02T00:00:00Z",
        valid_from="2026-01-03T00:00:00Z",
        valid_until="2027-01-01T00:00:00Z",
    ).with_digest()
    activation = VerifierActivationV2(
        profile_digest=profile.profile_digest,
        qualification_digest=qualification.qualification_digest,
        approval_digest=approval.approval_digest,
        assurance_tier=profile.assurance_tier,
        operating_system=profile.operating_system,
        architecture=profile.architecture,
        isolation_backend=profile.isolation_backend,
        certification_scope_digest=approval.certification_scope_digest,
        deployment_configuration_digest=qualification.deployment_configuration_digest,
        environment_manifest_digest=qualification.environment_manifest_digest,
        run_configuration_digest=run.digest,
        activated_by="test-deployment-owner",
        activated_at="2026-01-04T00:00:00Z",
    ).with_digest()
    resolver = VerifierAuthorityResolverV2(
        profiles=(profile,),
        deployment_reviews=(deployment_review,),
        qualifications=(qualification,),
        approvals=(approval,),
        activations=(activation,),
        authority_state_store=make_authority_state_store_v2(
            approvals=(approval.approval_digest,),
            enabled=(activation.activation_digest,),
            label=f"closure-v2-active:{activation.activation_digest}",
        ),
    )
    return resolver.resolve_for_issuance(
        activation.activation_digest,
        minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
        certification_scope_digest=approval.certification_scope_digest,
        operating_system=profile.operating_system,
        architecture=profile.architecture,
        isolation_backend=profile.isolation_backend,
        deployment_configuration_digest=activation.deployment_configuration_digest,
        environment_manifest_digest=activation.environment_manifest_digest,
        run_configuration_digest=activation.run_configuration_digest,
    )


@dataclass(frozen=True)
class ClosureV2Fixture:
    runtime_fixture: PortableExecutionEvidenceFixture
    manifest: ProblemManifest
    manifest_digest: str
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    claim: Claim
    edge: EvidenceEdge
    artifacts: tuple[Artifact, ...]
    dependency: DependencyClosure
    validations: tuple[ValidationRecord, ...]
    audits: tuple[AuditRecord, ...]
    reproductions: tuple[ReproductionRecord, ...]
    route: ClosureRouteSubjectV2
    semantic_route: object
    closure: ClosureRecordV2
    validation_snapshot: ValidationExecutionSnapshotV2
    audit_snapshot: AuditExecutionSnapshotV2
    reproduction_snapshot: ReproductionExecutionSnapshotV3
    authority_resolver: VerifierAuthorityResolverV2
    certification_scope_digest: str
    reproduction_bundles: tuple[VerifiedReproductionBundle, ...]
    reproduction_commands: tuple[BundleCommandV2, ...]
    profiles: tuple[object, ...]
    qualifications: tuple[object, ...]
    approvals: tuple[object, ...]
    activations: tuple[object, ...]
    deployment_reviews: tuple[object, ...]

    def repository(
        self,
        *,
        closures: tuple[object, ...] | None = None,
        routes: tuple[ClosureRouteSubjectV2, ...] | None = None,
        semantic_routes: tuple[object, ...] | None = None,
        validations: tuple[ValidationRecord, ...] | None = None,
        audits: tuple[AuditRecord, ...] | None = None,
        dependencies: tuple[DependencyClosure, ...] | None = None,
        validation_snapshot: object | None = None,
        audit_snapshot: object | None = None,
        authority_resolver: VerifierAuthorityResolverV2 | None = None,
    ) -> ClosureRepositoryV2:
        return ClosureRepositoryV2(
            claims=(self.claim,),
            edges=(self.edge,),
            artifacts=self.artifacts,
            dependency_closures=(self.dependency,)
            if dependencies is None
            else dependencies,
            validations=self.validations if validations is None else validations,
            audits=self.audits if audits is None else audits,
            reproductions=self.reproductions,
            closures=(self.closure,) if closures is None else closures,
            route_subjects=(self.route,) if routes is None else routes,
            semantic_route_subjects=(self.semantic_route,)
            if semantic_routes is None
            else semantic_routes,
            reproduction_bundles=self.reproduction_bundles,
            reproduction_commands=self.reproduction_commands,
            problem_manifest=self.manifest,
            problem_manifest_digest=self.manifest_digest,
            validation_execution_resolver=self.validation_snapshot
            if validation_snapshot is None
            else validation_snapshot,
            audit_execution_resolver=self.audit_snapshot
            if audit_snapshot is None
            else audit_snapshot,
            reproduction_execution_resolver=self.reproduction_snapshot,
            authority_resolver=self.authority_resolver
            if authority_resolver is None
            else authority_resolver,
            certification_scope_digest=self.certification_scope_digest,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            policy=self.policy,
            registry=self.registry,
        )


def make_fixture(
    root: Path,
    *,
    require_reproduction: bool = False,
    include_coverage: bool = False,
    lean_validation: bool = False,
) -> ClosureV2Fixture:
    runtime_fixture = PortableExecutionEvidenceFixture(root)
    closure_entry = ValidatorEntry(
        capability="core.closure.validate",
        validator_digest=digest("closure-v2-validator"),
        implementation_digest=closure_v2_implementation_digest(),
        toolchain_digest=digest("closure-v2-toolchain"),
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
    )
    audit_command = ValidatorCommandSpec(
        stage="dependency_audit",
        stage_implementation_digest=digest("dependency-audit-implementation"),
        stage_toolchain_digest=digest("dependency-audit-toolchain"),
        executable_alias="checker",
        executable_digest=runtime_fixture.checker_digest,
        argv_template=("checker", "{audit_subject_envelope}"),
        input_layout={"audit_subject_envelope": "input.bin"},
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
    audit_workflow = ValidatorWorkflowSpec(
        validator_digest=runtime_fixture.audit_validator_digest,
        toolchain_digest=runtime_fixture.toolchain_digest,
        command_spec_digests=(audit_command.digest,),
    ).with_digest()
    runtime_fixture.audit_command_spec = audit_command
    runtime_fixture.audit_workflow_spec = audit_workflow
    runtime_fixture.audit_entry = replace(
        runtime_fixture.audit_entry,
        implementation_digest=audit_workflow.digest,
    )
    if lean_validation:
        inline_validation_command = replace(
            runtime_fixture.validation_command_spec,
            digest="",
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_INLINE,
        ).with_digest()
        inline_validation_workflow = ValidatorWorkflowSpec(
            validator_digest=runtime_fixture.validation_validator_digest,
            toolchain_digest=runtime_fixture.toolchain_digest,
            command_spec_digests=(inline_validation_command.digest,),
        ).with_digest()
        runtime_fixture.validation_command_spec = inline_validation_command
        runtime_fixture.validation_command_specs = (inline_validation_command,)
        runtime_fixture.validation_workflow_spec = inline_validation_workflow
        runtime_fixture.validation_entry = ValidatorEntry(
            capability=runtime_fixture.validation_capability,
            validator_digest=runtime_fixture.validation_validator_digest,
            implementation_digest=inline_validation_workflow.digest,
            toolchain_digest=runtime_fixture.toolchain_digest,
            supported_trust_classification=(
                TrustClassification.LEAN_KERNEL_VERIFIED
            ),
        )
    reproduction_carrier: BundleCommand | None = None
    reproduction_command: BundleCommandV2 | None = None
    reproduction_entry: ReproducerEntry | None = None
    reproduction_output_payload = b"exact reproduced proof"
    if require_reproduction:
        reproduction_carrier = BundleCommand.create(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            argv=("checker", "payload.txt", "{output:proof}"),
            executable_digest=runtime_fixture.checker_digest,
            expected_exit_code=20,
            timeout_seconds=3,
            memory_bytes=128 * 1024 * 1024,
            process_limit=1,
        )
        output = ReproductionOutputSpecV2(
            role="proof",
            relative_path="candidate.lrat",
            media_type="application/vnd.proofgraph.lrat",
            size_bytes=len(reproduction_output_payload),
            payload_digest=digest(reproduction_output_payload),
        )
        reproduction_command = BundleCommandV2.create(
            level=reproduction_carrier.level,
            carrier_command_digest=reproduction_carrier.command_digest,
            executable_alias="checker",
            executable_digest=runtime_fixture.checker_digest,
            argv_template=reproduction_carrier.argv,
            environment={},
            expected_exit_code=20,
            expected_stdout_digest=digest(b"s UNSATISFIABLE\n"),
            expected_stderr_digest=digest(b""),
            outputs=(output,),
            timeout_seconds=reproduction_carrier.timeout_seconds,
            memory_bytes=reproduction_carrier.memory_bytes,
            process_limit=1,
            max_stdout_bytes=128,
            max_stderr_bytes=128,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=1024,
            max_output_entries=2,
        )
        reproduction_entry = ReproducerEntry(
            level=reproduction_command.level,
            runner_digest=runtime_fixture.checker_digest,
            allowed_command_digests=(reproduction_command.command_digest,),
            implementation_digest=reproduction_v3_issuer_implementation_digest(),
            toolchain_digest=runtime_fixture.toolchain_manifest_digest,
        )
    registry = ValidatorRegistry(
        validator_entries=(
            runtime_fixture.validation_entry,
            runtime_fixture.audit_entry,
            closure_entry,
        ),
        reproducer_entries=()
        if reproduction_entry is None
        else (reproduction_entry,),
    ).with_digest()
    policy = AcceptancePolicy(
        version="closure-v2-tests/1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(runtime_fixture.validation_capability,),
        artifact_validation_requirements=tuple(
            ArtifactValidationRequirement(
                artifact_kind=kind,
                required_capabilities=(),
            )
            for kind in ARTIFACT_KINDS
        ),
        minimum_trust_classification=(
            TrustClassification.LEAN_KERNEL_VERIFIED
            if lean_validation
            else TrustClassification.EXTERNAL_CHECKED
        ),
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="not-used",
        mathlib_revision="not-used",
        result_verification_required=False,
        build_reproduction_required=require_reproduction,
        independent_second_check_required=False,
    ).with_digest()
    runtime_fixture.registry = registry
    runtime_fixture.policy = policy

    logical_scope = scope("leaf")
    statement, statement_payload = artifact(
        "statement",
        "core/FormalStatement@1",
        logical_scope,
    )
    evidence, evidence_payload = artifact(
        "evidence",
        "core/ExecutableCertificate@1",
        logical_scope,
    )
    coverage_artifact: Artifact | None = None
    coverage_payload: bytes | None = None
    if include_coverage:
        coverage_artifact, coverage_payload = artifact(
            "coverage",
            "core/CoverageCertificate@1",
            logical_scope,
        )
    if lean_validation:
        def bind_lean_provenance(record: Artifact, label: str) -> Artifact:
            return replace(
                record,
                artifact_digest="",
                declared_trust_requirements={"policy_digest": policy.digest},
                provenance={
                    "lean_validation": {
                        "schema_version": 1,
                        "locked_spec_digest": digest(f"lean-spec:{label}"),
                        "theorem_name": f"ClosureV2Tests.{label}",
                        "theorem_type": "True",
                        "build_output_digest": digest(f"lean-build:{label}"),
                        "command_digest": digest(f"lean-command:{label}"),
                    }
                },
            ).with_digest()

        statement = bind_lean_provenance(statement, "statement")
        evidence = bind_lean_provenance(evidence, "evidence")
        if coverage_artifact is not None:
            coverage_artifact = bind_lean_provenance(
                coverage_artifact,
                "coverage",
            )
    claim = Claim(
        problem_version="closure-v2-tests@1",
        kind="Goal",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=logical_scope,
    ).with_digest()
    edge = EvidenceEdge(
        kind="verified_by",
        parent_claim_digest=claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(evidence.artifact_digest,),
        coverage_obligation_digest=(
            None
            if coverage_artifact is None
            else coverage_artifact.artifact_digest
        ),
    ).with_digest()
    dependency = ClaimGraph((claim,), (edge,)).dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    manifest = ProblemManifest(
        id="proofgraph.tests.closure-v2",
        version="closure-v2-tests@1",
        source={"statement_snapshot": "statement.md"},
        parameters={"variables": []},
        formal_target={
            "module": "ClosureV2Tests",
            "theorem": "ClosureV2Tests.target",
            "specification_hash": digest("closure-v2-specification"),
        },
        acceptance_policy_digest=policy.digest,
        models={"executable": "model.py", "lean": "Spec.lean"},
        symmetries=(),
    )
    manifest_digest = sha256_digest(canonical_json_bytes(manifest.to_dict()))

    validation_issuances = []
    active_verifiers = []
    payloads = {
        statement.artifact_digest: statement_payload,
        evidence.artifact_digest: evidence_payload,
    }
    artifacts_by_digest = {
        statement.artifact_digest: statement,
        evidence.artifact_digest: evidence,
    }
    if coverage_artifact is not None and coverage_payload is not None:
        payloads[coverage_artifact.artifact_digest] = coverage_payload
        artifacts_by_digest[coverage_artifact.artifact_digest] = coverage_artifact
    regular_validation_bindings = []
    coverage_validation_bindings = []
    for artifact_digest in dependency.artifact_digests:
        selected = artifacts_by_digest[artifact_digest]
        payload = payloads[artifact_digest]
        runtime_fixture.subject_digest = selected.artifact_digest
        validation_active = active_for(runtime_fixture, ("checker", "input.bin"))
        if lean_validation:
            provenance = selected.provenance["lean_validation"]
            semantic_result: object = {
                "schema_version": 1,
                "accepted": True,
                "artifact_digest": selected.artifact_digest,
                "artifact_envelope_digest": digest(
                    canonical_json_bytes(selected.to_dict())
                ),
                "payload_digest": selected.payload_digest,
                "validator_digest": runtime_fixture.validation_entry.validator_digest,
                "validator_implementation_digest": (
                    runtime_fixture.validation_entry.implementation_digest
                ),
                "toolchain_digest": runtime_fixture.validation_entry.toolchain_digest,
                "policy_digest": policy.digest,
                "locked_spec_digest": provenance["locked_spec_digest"],
                "theorem_name": provenance["theorem_name"],
                "theorem_type": provenance["theorem_type"],
                "build_output_digest": provenance["build_output_digest"],
                "axiom_result": [],
                "command_digest": provenance["command_digest"],
                "exit_status": "succeeded",
                "exit_code": 0,
            }
        else:
            semantic_result = True
        raw, active = runtime_fixture.raw(
            stage="artifact_binding",
            semantic_result=runtime_fixture.validator_result(semantic_result),
            active=validation_active,
            subject_digest=selected.artifact_digest,
            inputs=(
                (
                    "artifact.json",
                    canonical_json_bytes(selected.to_dict()),
                    digest(canonical_json_bytes(selected.to_dict())),
                ),
                ("input.bin", payload, digest(payload)),
            ),
        )
        issuance = issue_validation_execution_v2(
            raw_executions=(raw,),
            active_verifiers=(active,),
            result_sources=(
                VerifierResultSourceV2(channel=VerifierResultChannelV2.STDOUT),
            ),
            artifact=selected,
            logical_scope=logical_scope,
            policy=policy,
            registry=registry,
            capability=runtime_fixture.validation_capability,
            workflow_spec=runtime_fixture.validation_workflow_spec,
            command_specs=(runtime_fixture.validation_command_spec,),
        )
        validation_issuances.append(issuance)
        active_verifiers.append(active)
        receipt = issuance.execution_records[0]
        target_bindings = (
            coverage_validation_bindings
            if coverage_artifact is not None
            and selected.artifact_digest == coverage_artifact.artifact_digest
            else regular_validation_bindings
        )
        target_bindings.append(
            ClosureEvidenceBindingV2(
                kind=(
                    ClosureEvidenceKindV2.COVERAGE_VALIDATION
                    if target_bindings is coverage_validation_bindings
                    else ClosureEvidenceKindV2.VALIDATION
                ),
                semantic_record_digest=issuance.validation_record.digest,
                executions=(
                    authority_binding(
                        receipt,
                        operating_system=active.profile.operating_system,
                        architecture=active.profile.architecture,
                    ),
                ),
            ).with_digest()
        )

    runtime_fixture.subject_digest = dependency.digest
    dependency_bytes = canonical_json_bytes(dependency.to_dict())
    selected_audit_active = active_for(runtime_fixture, ("checker", "input.bin"))
    raw_audit, audit_active = runtime_fixture.raw(
        stage="dependency_audit",
        semantic_result=runtime_fixture.audit_result(),
        active=selected_audit_active,
        subject_digest=dependency.digest,
        result_channel=VerifierResultChannelV2.OUTPUT,
        inputs=(("input.bin", dependency_bytes, digest(dependency_bytes)),),
    )
    audit_issuance = issue_audit_execution_v2(
        raw_execution=raw_audit,
        active_verifier=audit_active,
        result_source=VerifierResultSourceV2(
            channel=VerifierResultChannelV2.OUTPUT,
            relative_path="semantic.json",
        ),
        audited_subject=dependency,
        policy=policy,
        registry=registry,
        workflow_spec=audit_workflow,
        command_spec=audit_command,
        capability=runtime_fixture.audit_capability,
    )
    active_verifiers.append(audit_active)
    audit_binding = ClosureEvidenceBindingV2(
        kind=ClosureEvidenceKindV2.DEPENDENCY_AUDIT,
        semantic_record_digest=audit_issuance.audit_record.digest,
        executions=(
            authority_binding(
                audit_issuance.execution_record,
                operating_system=audit_active.profile.operating_system,
                architecture=audit_active.profile.architecture,
            ),
        ),
    ).with_digest()

    route = ClosureRouteSubjectV2.create(
        problem_manifest_digest=manifest_digest,
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        acceptance_policy_digest=policy.digest,
        closure_validator_digest=closure_entry.validator_digest,
    )
    semantic_route = route.semantic_carrier()
    reproduction_issuances = []
    reproduction_bindings = []
    reproduction_bundles: tuple[VerifiedReproductionBundle, ...] = ()
    reproduction_commands: tuple[BundleCommandV2, ...] = ()
    if require_reproduction:
        assert reproduction_carrier is not None
        assert reproduction_command is not None
        assert reproduction_entry is not None
        source_payload = b"canonical reproduction input"
        source_file = BundleFile.from_bytes(
            path="payload.txt",
            payload=source_payload,
            media_type="text/plain",
        )
        bundle_manifest = ReproductionBundleManifest(
            subject_digest=semantic_route.digest,
            problem_id=manifest.id,
            problem_version=manifest.version,
            problem_manifest_digest=manifest_digest,
            problem_specification_hash=str(
                manifest.formal_target["specification_hash"]
            ),
            acceptance_policy_digest=policy.digest,
            toolchain_digest=reproduction_entry.toolchain_digest,
            required_platform={"machine": "x86_64", "system": "Linux"},
            files=(source_file,),
            commands=(reproduction_carrier,),
            provenance={
                REPRODUCTION_V3_COMMAND_PROVENANCE_KEY: (
                    reproduction_command.command_digest
                )
            },
            citation={"title": "closure V2 reproduction test"},
            license={"spdx": "MIT"},
        ).with_digest()
        bundle = verify_bundle(
            build_bundle(bundle_manifest, {"payload.txt": source_payload})
        )
        request_bytes = canonical_reproduction_request_v3(
            bundle=bundle,
            command=reproduction_command,
            route_subject=semantic_route,
            problem_manifest_digest=manifest_digest,
            policy=policy,
            registry=registry,
            entry=reproduction_entry,
        )
        semantic_stdout = b"s UNSATISFIABLE\n"
        semantic_stderr = b""
        result_bytes = canonical_reproduction_result_v3(
            request_bytes=request_bytes,
            command=reproduction_command,
            semantic_exit_code=reproduction_command.expected_exit_code,
            semantic_stdout=semantic_stdout,
            semantic_stderr=semantic_stderr,
            output_items=(("proof", reproduction_output_payload),),
        )

        def execute_reproduction(request: ExecutionRequest) -> ExecutionResult:
            outputs = {
                REPRODUCTION_V3_RESULT_OUTPUT_PATH: result_bytes,
                REPRODUCTION_V3_STDOUT_OUTPUT_PATH: semantic_stdout,
                REPRODUCTION_V3_STDERR_OUTPUT_PATH: semantic_stderr,
                f"{REPRODUCTION_V3_ARTIFACT_PREFIX}candidate.lrat": (
                    reproduction_output_payload
                ),
            }
            paths: list[Path] = []
            for relative_path, payload in outputs.items():
                target = request.output_directory.joinpath(
                    *relative_path.split("/")
                )
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                paths.append(target)
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.25,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=LocalExecutorV2.isolation_backend,
                output_paths=tuple(sorted(paths)),
            )

        runtime_command = reproduction_v3_runtime_command(reproduction_command)
        reproduction_active = active_for(
            runtime_fixture,
            runtime_command,
            timeout_seconds=reproduction_command.timeout_seconds,
            memory_bytes=reproduction_command.memory_bytes,
        )
        runtime_fixture.executor.execute = execute_reproduction
        with patch.object(
            LocalExecutorV2,
            "capability_report",
            return_value=capability_report(),
        ):
            raw_reproduction = ProductionVerifierRuntimeV2(
                authority_root=runtime_fixture.root,
                executor=runtime_fixture.executor,
                environment_manifest=runtime_fixture.environment_manifest,
            ).execute(
                reproduction_active,
                subject_digest=semantic_route.digest,
                stage=REPRODUCTION_V3_STAGE,
                command=runtime_command,
                inputs=tuple(
                    sorted(
                        (
                            (
                                REPRODUCTION_V3_BUNDLE_INPUT_PATH,
                                bundle.archive_bytes,
                                digest(bundle.archive_bytes),
                            ),
                            (
                                REPRODUCTION_V3_REQUEST_INPUT_PATH,
                                request_bytes,
                                digest(request_bytes),
                            ),
                        )
                    )
                ),
                timeout_seconds=reproduction_command.timeout_seconds,
                memory_bytes=reproduction_command.memory_bytes,
            )
        reproduction_issuance = issue_reproduction_v3(
            active_verifier=reproduction_active,
            raw_execution=raw_reproduction,
            bundle=bundle,
            command=reproduction_command,
            route_subject=semantic_route,
            problem_manifest_digest=manifest_digest,
            policy=policy,
            registry=registry,
            entry=reproduction_entry,
        )
        reproduction_issuances.append(reproduction_issuance)
        active_verifiers.append(reproduction_active)
        reproduction_bindings.append(
            ClosureEvidenceBindingV2(
                kind=ClosureEvidenceKindV2.REPRODUCTION,
                semantic_record_digest=(
                    reproduction_issuance.reproduction_record.digest
                ),
                executions=(
                    reproduction_authority_binding(
                        reproduction_issuance.execution_record,
                        reproduction_active,
                    ),
                ),
            ).with_digest()
        )
        reproduction_bundles = (bundle,)
        reproduction_commands = (reproduction_command,)
    latest_authority_time = max(
        datetime.fromisoformat(
            item.authority_timestamp.removesuffix("Z") + "+00:00"
        )
        for item in active_verifiers
    )
    closure_time = (latest_authority_time + timedelta(seconds=1)).astimezone(
        timezone.utc
    ).isoformat(timespec="microseconds").removesuffix("+00:00") + "Z"
    closure = ClosureRecordV2(
        route_subject_digest=route.digest,
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        acceptance_policy_digest=policy.digest,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        closure_validator_digest=closure_entry.validator_digest,
        validation_evidence=tuple(regular_validation_bindings),
        coverage_validation_evidence=tuple(coverage_validation_bindings),
        audit_evidence=(audit_binding,),
        reproduction_evidence=tuple(reproduction_bindings),
        timestamp=closure_time,
    ).with_digest()

    profiles = {item.profile.profile_digest: item.profile for item in active_verifiers}
    qualifications = {
        item.qualification.qualification_digest: item.qualification
        for item in active_verifiers
    }
    approvals = {item.approval.approval_digest: item.approval for item in active_verifiers}
    activations = {
        item.activation.activation_digest: item.activation for item in active_verifiers
    }
    authority_resolver = VerifierAuthorityResolverV2(
        profiles=tuple(profiles.values()),
        deployment_reviews=tuple(
            {
                item.deployment_review.deployment_review_digest: (
                    item.deployment_review
                )
                for item in active_verifiers
            }.values()
        ),
        qualifications=tuple(qualifications.values()),
        approvals=tuple(approvals.values()),
        activations=tuple(activations.values()),
        authority_state_store=make_authority_state_store_v2(
            approvals=tuple(approvals),
            enabled=tuple(activations),
            label=(
                "closure-v2-aggregate:"
                + digest(":".join(sorted(activations)))
            ),
        ),
    )
    certification_scope_digest = active_verifiers[0].activation.certification_scope_digest
    return ClosureV2Fixture(
        runtime_fixture=runtime_fixture,
        manifest=manifest,
        manifest_digest=manifest_digest,
        policy=policy,
        registry=registry,
        claim=claim,
        edge=edge,
        artifacts=tuple(artifacts_by_digest.values()),
        dependency=dependency,
        validations=tuple(item.validation_record for item in validation_issuances),
        audits=(audit_issuance.audit_record,),
        reproductions=tuple(
            item.reproduction_record for item in reproduction_issuances
        ),
        route=route,
        semantic_route=semantic_route,
        closure=closure,
        validation_snapshot=ValidationExecutionSnapshotV2.from_issuances(
            tuple(validation_issuances)
        ),
        audit_snapshot=AuditExecutionSnapshotV2.from_issuances((audit_issuance,)),
        reproduction_snapshot=ReproductionExecutionSnapshotV3.from_issuances(
            tuple(reproduction_issuances)
        ),
        authority_resolver=authority_resolver,
        certification_scope_digest=certification_scope_digest,
        reproduction_bundles=reproduction_bundles,
        reproduction_commands=reproduction_commands,
        profiles=tuple(profiles.values()),
        qualifications=tuple(qualifications.values()),
        approvals=tuple(approvals.values()),
        activations=tuple(activations.values()),
        deployment_reviews=tuple(
            {
                item.deployment_review.deployment_review_digest: (
                    item.deployment_review
                )
                for item in active_verifiers
            }.values()
        ),
    )


class ClosureV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(root, 0o700)
        self.platform_patch = patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "x86_64", "6.12.0-qualified"),
        )
        self.platform_patch.start()
        self.fixture = make_fixture(root)

    def tearDown(self) -> None:
        self.platform_patch.stop()
        self.temporary.cleanup()

    def test_exact_v2_evidence_closes_and_derives_status(self) -> None:
        repository = self.fixture.repository()
        self.assertEqual(repository.require_eligible(self.fixture.closure), self.fixture.closure)
        self.assertIs(
            claim_status_v2(
                self.fixture.claim,
                self.fixture.claim.logical_scope,
                self.fixture.policy,
                repository,
            ),
            ClaimStatus.PROVED,
        )
        self.assertEqual(
            ClosureRecordV2.from_dict(self.fixture.closure.to_dict()),
            self.fixture.closure,
        )
        self.assertEqual(self.fixture.closure.generation, CLOSURE_V2_GENERATION)

    def test_digest_valid_semantic_records_without_factory_evidence_fail(self) -> None:
        original_binding = self.fixture.closure.validation_evidence[0]
        original_record = self.fixture.repository().validation(
            original_binding.semantic_record_digest
        )
        fabricated = replace(
            original_record,
            digest="",
            timestamp="2026-01-05T00:00:01Z",
        ).with_digest()
        changed_binding = replace(
            original_binding,
            digest="",
            semantic_record_digest=fabricated.digest,
        ).with_digest()
        changed = replace(
            self.fixture.closure,
            digest="",
            validation_evidence=(
                changed_binding,
                *self.fixture.closure.validation_evidence[1:],
            ),
        ).with_digest()
        repository = self.fixture.repository(
            closures=(changed,),
            validations=(
                fabricated,
                *tuple(
                    record
                    for record in self.fixture.validations
                    if record.digest != original_record.digest
                ),
            ),
        )
        with self.assertRaises(ClosureError):
            repository.require_eligible(changed)
        self.assertIs(
            repository.claim_status(
                self.fixture.claim,
                self.fixture.claim.logical_scope,
                self.fixture.policy,
            ),
            ClaimStatus.UNRESOLVED,
        )

    def test_digest_valid_passing_audit_without_factory_execution_fails(self) -> None:
        original_binding = self.fixture.closure.audit_evidence[0]
        original = self.fixture.audits[0]
        fabricated = replace(
            original,
            digest="",
            timestamp="2026-01-05T00:00:01Z",
        ).with_digest()
        changed_binding = replace(
            original_binding,
            digest="",
            semantic_record_digest=fabricated.digest,
        ).with_digest()
        changed = replace(
            self.fixture.closure,
            digest="",
            audit_evidence=(changed_binding,),
        ).with_digest()
        repository = self.fixture.repository(
            closures=(changed,),
            audits=(fabricated,),
        )
        with self.assertRaises(ClosureError):
            repository.require_eligible(changed)

    def test_structural_or_unsealed_snapshots_cannot_enter_authority(self) -> None:
        with self.assertRaisesRegex(ClosureError, "exact V2 validation snapshot"):
            self.fixture.repository(validation_snapshot=object())
        unsealed = object.__new__(ValidationExecutionSnapshotV2)
        repository = self.fixture.repository(validation_snapshot=unsealed)
        with self.assertRaises(ClosureError):
            repository.require_eligible(self.fixture.closure)

    def test_authority_or_environment_substitution_fails(self) -> None:
        original = self.fixture.closure.validation_evidence[0]
        authority = original.executions[0]
        substitutions = (
            replace(
                authority,
                environment_manifest_digest=digest("substituted-environment"),
            ),
            replace(
                authority,
                operating_system=VerifierOperatingSystem.DARWIN,
            ),
            replace(authority, architecture="aarch64"),
        )
        for substituted in substitutions:
            with self.subTest(substitution=substituted):
                binding = replace(
                    original,
                    digest="",
                    executions=(substituted,),
                ).with_digest()
                closure = replace(
                    self.fixture.closure,
                    digest="",
                    validation_evidence=(
                        binding,
                        *self.fixture.closure.validation_evidence[1:],
                    ),
                ).with_digest()
                with self.assertRaises(ClosureError):
                    self.fixture.repository(closures=(closure,)).require_eligible(
                        closure
                    )

    def test_closure_cannot_predate_any_execution(self) -> None:
        premature = replace(
            self.fixture.closure,
            digest="",
            timestamp="2026-01-04T23:59:59Z",
        ).with_digest()
        with self.assertRaises(ClosureError):
            self.fixture.repository(closures=(premature,)).require_eligible(
                premature
            )

    def test_dependency_cannot_name_v1_or_unavailable_child_closure(self) -> None:
        v1_child = ClosureRecord(
            claim_digest=self.fixture.claim.claim_digest,
            logical_scope=self.fixture.claim.logical_scope,
            acceptance_policy_digest=self.fixture.policy.digest,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=self.fixture.edge.edge_digest,
            dependency_closure_digest=self.fixture.dependency.digest,
            closure_validator_digest=self.fixture.closure.closure_validator_digest,
            validation_record_digests=(),
            coverage_validation_record_digests=(),
            audit_record_digests=(),
            reproduction_record_digests=(),
            timestamp="2026-01-05T00:00:00Z",
        ).with_digest()
        changed_dependency = replace(
            self.fixture.dependency,
            digest="",
            child_closure_digests=(v1_child.digest,),
        ).with_digest()
        route = ClosureRouteSubjectV2.create(
            problem_manifest_digest=self.fixture.manifest_digest,
            claim_digest=self.fixture.claim.claim_digest,
            logical_scope=self.fixture.claim.logical_scope,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=self.fixture.edge.edge_digest,
            dependency_closure_digest=changed_dependency.digest,
            acceptance_policy_digest=self.fixture.policy.digest,
            closure_validator_digest=self.fixture.closure.closure_validator_digest,
        )
        changed = replace(
            self.fixture.closure,
            digest="",
            route_subject_digest=route.digest,
            dependency_closure_digest=changed_dependency.digest,
        ).with_digest()
        repository = self.fixture.repository(
            closures=(changed,),
            dependencies=(changed_dependency,),
            routes=(route,),
            semantic_routes=(route.semantic_carrier(),),
        )
        with self.assertRaisesRegex(ClosureError, "unknown closure V2"):
            repository.require_eligible(changed)

    def test_route_and_semantic_carrier_substitution_fail(self) -> None:
        other = ClosureRouteSubjectV2.create(
            problem_manifest_digest=self.fixture.manifest_digest,
            claim_digest=self.fixture.claim.claim_digest,
            logical_scope=self.fixture.claim.logical_scope,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=self.fixture.edge.edge_digest,
            dependency_closure_digest=self.fixture.dependency.digest,
            acceptance_policy_digest=self.fixture.policy.digest,
            closure_validator_digest=self.fixture.closure.closure_validator_digest,
        )
        with self.assertRaises(ClosureError):
            self.fixture.repository(
                routes=(other,),
                semantic_routes=(self.fixture.semantic_route,),
            )
        with self.assertRaises(ClosureError):
            self.fixture.repository(
                semantic_routes=(other.semantic_carrier(),),
            )

    def test_v1_and_v2_closure_authority_never_cross_generations(self) -> None:
        with self.assertRaises(ClosureError):
            self.fixture.repository(closures=(
                ClosureRecord(
                    claim_digest=self.fixture.claim.claim_digest,
                    logical_scope=self.fixture.claim.logical_scope,
                    acceptance_policy_digest=self.fixture.policy.digest,
                    derived_status=ClaimStatus.PROVED,
                    supporting_edge_digest=self.fixture.edge.edge_digest,
                    dependency_closure_digest=self.fixture.dependency.digest,
                    closure_validator_digest=self.fixture.closure.closure_validator_digest,
                    validation_record_digests=(),
                    coverage_validation_record_digests=(),
                    audit_record_digests=(),
                    reproduction_record_digests=(),
                    timestamp="2026-01-06T00:00:00Z",
                ).with_digest(),
            ))

        # Retaining the exact semantic carrier for reproduction/3 does not
        # create a V1 closure or status.  V1 accepts the carrier as inert data
        # and still reports unresolved with no exact V1 ClosureRecord.
        v1_repository = ClosureRepository(
            claims=(self.fixture.claim,),
            edges=(self.fixture.edge,),
            artifacts=self.fixture.artifacts,
            dependency_closures=(self.fixture.dependency,),
            validations=(),
            audits=(),
            reproductions=(),
            closures=(),
            route_subjects=(self.fixture.semantic_route,),
            reproduction_bundles=(),
            problem_manifest=self.fixture.manifest,
            problem_manifest_digest=self.fixture.manifest_digest,
            validation_execution_resolver=object.__new__(ValidationExecutionSnapshot),
            reproduction_execution_resolver=ReproductionExecutionSnapshot.from_issuances(()),
            policy=self.fixture.policy,
            registry=self.fixture.registry,
        )
        self.assertIs(
            v1_repository.claim_status(
                self.fixture.claim,
                self.fixture.claim.logical_scope,
                self.fixture.policy,
            ),
            ClaimStatus.UNRESOLVED,
        )
        with self.assertRaises(ClosureError):
            ClosureRepository(
                claims=(self.fixture.claim,),
                edges=(self.fixture.edge,),
                artifacts=self.fixture.artifacts,
                dependency_closures=(self.fixture.dependency,),
                validations=(),
                audits=(),
                reproductions=(),
                closures=(self.fixture.closure,),
                route_subjects=(self.fixture.semantic_route,),
                reproduction_bundles=(),
                problem_manifest=self.fixture.manifest,
                problem_manifest_digest=self.fixture.manifest_digest,
                validation_execution_resolver=object.__new__(ValidationExecutionSnapshot),
                reproduction_execution_resolver=ReproductionExecutionSnapshot.from_issuances(()),
                policy=self.fixture.policy,
                registry=self.fixture.registry,
            )

    def test_historical_evidence_survives_later_nonretroactive_revocation(self) -> None:
        approval = self.fixture.approvals[0]
        retirement = (
            datetime.fromisoformat(
                self.fixture.closure.timestamp.removesuffix("Z") + "+00:00"
            )
            + timedelta(days=1)
        ).isoformat(timespec="microseconds").removesuffix("+00:00") + "Z"
        nonretroactive = VerifierRevocationV2(
            approval_digest=approval.approval_digest,
            reason="retire future use",
            revoked_by="test-security-owner",
            revoked_at=retirement,
            effective_at=retirement,
            retroactive=False,
        ).with_digest()
        resolver = VerifierAuthorityResolverV2(
            profiles=self.fixture.profiles,
            deployment_reviews=self.fixture.deployment_reviews,
            qualifications=self.fixture.qualifications,
            approvals=self.fixture.approvals,
            activations=self.fixture.activations,
            revocations=(nonretroactive,),
            authority_state_store=make_authority_state_store_v2(
                approvals=tuple(
                    item.approval_digest for item in self.fixture.approvals
                ),
                enabled=tuple(
                    item.activation_digest for item in self.fixture.activations
                ),
                revocations=(nonretroactive.revocation_digest,),
                label=(
                    "closure-v2-nonretroactive:"
                    f"{nonretroactive.revocation_digest}"
                ),
            ),
        )
        self.assertEqual(
            self.fixture.repository(authority_resolver=resolver).require_eligible(
                self.fixture.closure
            ),
            self.fixture.closure,
        )

    def test_trusted_retroactive_revocation_invalidates_historical_status(self) -> None:
        approval = self.fixture.approvals[0]
        retroactive = VerifierRevocationV2(
            approval_digest=approval.approval_digest,
            reason="qualification invalid from inception",
            revoked_by="test-security-owner",
            revoked_at="2026-02-01T00:00:00Z",
            effective_at="2026-01-01T00:00:00Z",
            retroactive=True,
        ).with_digest()
        resolver = VerifierAuthorityResolverV2(
            profiles=self.fixture.profiles,
            deployment_reviews=self.fixture.deployment_reviews,
            qualifications=self.fixture.qualifications,
            approvals=self.fixture.approvals,
            activations=self.fixture.activations,
            revocations=(retroactive,),
            authority_state_store=make_authority_state_store_v2(
                approvals=tuple(
                    item.approval_digest for item in self.fixture.approvals
                ),
                enabled=tuple(
                    item.activation_digest for item in self.fixture.activations
                ),
                revocations=(retroactive.revocation_digest,),
                label=(
                    "closure-v2-retroactive:"
                    f"{retroactive.revocation_digest}"
                ),
            ),
        )
        repository = self.fixture.repository(authority_resolver=resolver)
        with self.assertRaises(ClosureError):
            repository.require_eligible(self.fixture.closure)
        self.assertIs(
            repository.claim_status(
                self.fixture.claim,
                self.fixture.claim.logical_scope,
                self.fixture.policy,
            ),
            ClaimStatus.UNRESOLVED,
        )

    def test_approval_expiry_does_not_rewrite_timely_historical_evidence(self) -> None:
        later = replace(
            self.fixture.closure,
            digest="",
            timestamp="2028-01-01T00:00:00Z",
        ).with_digest()
        self.assertEqual(
            self.fixture.repository(closures=(later,)).require_eligible(later),
            later,
        )


class ClosureV2ReproductionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(root, 0o700)
        self.platform_patch = patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "x86_64", "6.12.0-qualified"),
        )
        self.platform_patch.start()
        self.fixture = make_fixture(root, require_reproduction=True)

    def tearDown(self) -> None:
        self.platform_patch.stop()
        self.temporary.cleanup()

    def test_policy_required_reproduction_resolves_only_from_v3_snapshot(self) -> None:
        repository = self.fixture.repository()
        self.assertEqual(
            repository.require_eligible(self.fixture.closure),
            self.fixture.closure,
        )
        binding = self.fixture.closure.reproduction_evidence[0]
        receipt = self.fixture.reproduction_snapshot.lookup(
            binding.semantic_record_digest
        )
        self.assertEqual(receipt.generation, "proofgraph.reproduction/3")
        self.assertEqual(
            receipt.route_subject_digest,
            self.fixture.route.semantic_route_subject_digest,
        )

    def test_v3_record_and_legacy_carrier_do_not_authorize_v1_status(self) -> None:
        # Reproduction/3 deliberately retains the legacy-shaped route carrier
        # as semantic input.  Keeping both that carrier and its semantic
        # ReproductionRecord in a historical repository must not create V1
        # closure authority without an exact V1 factory-issued closure path.
        repository = ClosureRepository(
            claims=(self.fixture.claim,),
            edges=(self.fixture.edge,),
            artifacts=self.fixture.artifacts,
            dependency_closures=(self.fixture.dependency,),
            validations=(),
            audits=(),
            reproductions=self.fixture.reproductions,
            closures=(),
            route_subjects=(self.fixture.semantic_route,),
            reproduction_bundles=(),
            problem_manifest=self.fixture.manifest,
            problem_manifest_digest=self.fixture.manifest_digest,
            validation_execution_resolver=object.__new__(
                ValidationExecutionSnapshot
            ),
            reproduction_execution_resolver=(
                ReproductionExecutionSnapshot.from_issuances(())
            ),
            policy=self.fixture.policy,
            registry=self.fixture.registry,
        )
        self.assertIs(
            repository.claim_status(
                self.fixture.claim,
                self.fixture.claim.logical_scope,
                self.fixture.policy,
            ),
            ClaimStatus.UNRESOLVED,
        )

    def test_reproduction_execution_or_carrier_substitution_fails_closed(self) -> None:
        original = self.fixture.closure.reproduction_evidence[0]
        authority = replace(
            original.executions[0],
            activation_digest=digest("wrong-reproduction-activation"),
        )
        changed_binding = replace(
            original,
            digest="",
            executions=(authority,),
        ).with_digest()
        changed = replace(
            self.fixture.closure,
            digest="",
            reproduction_evidence=(changed_binding,),
        ).with_digest()
        with self.assertRaises(ClosureError):
            self.fixture.repository(closures=(changed,)).require_eligible(changed)

        wrong_carrier = replace(
            self.fixture.semantic_route,
            digest="",
            closure_validator_digest=digest("wrong-closure-validator"),
        ).with_digest()
        with self.assertRaises(ClosureError):
            self.fixture.repository(semantic_routes=(wrong_carrier,))


class ClosureV2CoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(root, 0o700)
        self.platform_patch = patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "x86_64", "6.12.0-qualified"),
        )
        self.platform_patch.start()
        self.fixture = make_fixture(root, include_coverage=True)

    def tearDown(self) -> None:
        self.platform_patch.stop()
        self.temporary.cleanup()

    def test_coverage_obligation_uses_distinct_exact_evidence_route(self) -> None:
        self.assertEqual(
            self.fixture.repository().require_eligible(self.fixture.closure),
            self.fixture.closure,
        )
        self.assertEqual(len(self.fixture.closure.coverage_validation_evidence), 1)
        coverage = self.fixture.closure.coverage_validation_evidence[0]
        record = self.fixture.repository().validation(coverage.semantic_record_digest)
        self.assertEqual(record.artifact_digest, self.fixture.edge.coverage_obligation_digest)

    def test_coverage_validation_cannot_be_relabelled_as_ordinary(self) -> None:
        coverage = self.fixture.closure.coverage_validation_evidence[0]
        relabelled = replace(
            coverage,
            digest="",
            kind=ClosureEvidenceKindV2.VALIDATION,
        ).with_digest()
        changed = replace(
            self.fixture.closure,
            digest="",
            validation_evidence=(
                *self.fixture.closure.validation_evidence,
                relabelled,
            ),
            coverage_validation_evidence=(),
        ).with_digest()
        with self.assertRaisesRegex(ClosureError, "coverage validation"):
            self.fixture.repository(closures=(changed,)).require_eligible(changed)


class ClosureV2LeanGateTests(unittest.TestCase):
    def test_exact_inner_lean_result_closes_through_v2_execution(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=("linux", "x86_64", "6.12.0-qualified"),
        ):
            root = Path(directory).resolve(strict=True)
            os.chmod(root, 0o700)
            fixture = make_fixture(root, lean_validation=True)
            repository = fixture.repository()
            self.assertEqual(
                repository.require_eligible(fixture.closure),
                fixture.closure,
            )
            self.assertIs(
                repository.claim_status(
                    fixture.claim,
                    fixture.claim.logical_scope,
                    fixture.policy,
                ),
                ClaimStatus.PROVED,
            )


if __name__ == "__main__":
    unittest.main()
