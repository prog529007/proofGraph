from __future__ import annotations

from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.campaign import (
    BoundedLocalCampaignExecutor,
    AttemptOutputBinding,
    CandidateProvenanceRequest,
    CampaignCandidateAction,
    CampaignExecutionReceipt,
    CampaignRunPolicy,
    CampaignRunner,
    CampaignRunnerError,
    CampaignSchedulingDecision,
    CampaignTelemetryRequest,
    DeclaredProblemInputSpec,
    LeafRouteEvaluation,
    LeafRouteRequest,
    NodeCommandSpec,
    NodeCommandSpecV2,
    NodeOutputSpec,
    ProducerIsolationReceipt,
    ProducerIsolationReceiptV2,
    campaign_records,
    persist_campaign_record,
    _canonical_candidate_provenance,
)
from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.closure import ClosureRepository
from proofgraph.domain_registry import (
    ArtifactKindRegistration,
    DomainPackRegistration,
    DomainPackRegistry,
)
from proofgraph.errors import IsolationError, SchemaError
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.manifest import (
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
    compute_semantic_fingerprint,
)
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    AttemptEvent,
    AuditRecord,
    AuditStatus,
    CampaignActivationRecord,
    CampaignSpec,
    Claim,
    ClaimStatus,
    ClosureRecord,
    ClosureRouteSubject,
    NativeDecidePolicy,
    NodeSpec,
    ProblemManifest,
    ScopeRef,
    TrustClassification,
    ValidatorEntry,
    ValidatorRegistry,
)
from proofgraph.policy import compare_acceptance_policies
from proofgraph.onboarding import (
    CampaignActivationRecordV2,
    CampaignBudget,
    CampaignExecutionPolicy,
    CampaignPreflightReceipt,
    CampaignStopPolicy,
    PreflightCheck,
    ProblemProfile,
    ProblemProfileRegistry,
    ProfileInput,
    SemanticReviewApproval,
    StrategyCommandBinding,
    build_campaign_package,
    load_campaign_package,
    publish_campaign_package,
)
from proofgraph.reproduction import ReproductionExecutionSnapshot
from proofgraph.runtime import RuntimeWorkspace, TelemetryContext
from proofgraph.sandbox import sandbox_capabilities


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


STATEMENT_BYTES = b"Generic discovery target.\n"
EXECUTABLE_BYTES = b"print('model')\n"
LEAN_BYTES = b"def target : Prop := True\n"
COUNTEREXAMPLE_BYTES = canonical_json_bytes(
    {"exact_negation": "not target", "schema_version": 1}
)
SANITY_BYTES = canonical_json_bytes(
    {
        "negative": [{"value": 0}],
        "positive": [{"value": 1}],
        "schema_version": 1,
    }
)
PROBLEM_PARAMETERS = {
    "target_region": {"value": 1},
    "variables": [{"name": "n", "type": "Nat"}],
}


@dataclass(frozen=True)
class CandidatePayload:
    witness: int

    def to_bytes(self) -> bytes:
        return canonical_json_bytes({"witness": self.witness})


def decode_candidate(payload: bytes) -> CandidatePayload:
    value = json.loads(payload.decode("utf-8"))
    if type(value) is not dict or set(value) != {"witness"}:
        raise ValueError("invalid candidate")
    if type(value["witness"]) is not int:
        raise ValueError("invalid witness")
    return CandidatePayload(value["witness"])


class TestDomainPack:
    interface_version = "proofgraph.domain-pack/1"
    domain_pack_id = "tests.discovery"
    domain_pack_version = "1"
    domain_pack_and_version = "tests.discovery@1"

    def normalize_scope(self, payload):
        return canonical_json_bytes(payload)

    def conformance_metadata(self):
        return {
            "artifact_kinds": [
                {
                    "kind": "tests.discovery/Candidate@1",
                    "logical_scope_required": True,
                    "schema_name": "CandidatePayload",
                }
            ],
            "domain_pack_and_version": self.domain_pack_and_version,
            "domain_pack_id": self.domain_pack_id,
            "domain_pack_version": self.domain_pack_version,
            "interface_version": self.interface_version,
            "schema_version": 1,
        }


@dataclass
class CandidateExecutor:
    payload: bytes
    relative_path: str = "candidate.json"
    calls: int = 0
    exit_code: int | None = 0
    exit_status: str = "succeeded"
    timed_out: bool = False

    interface_version = "tests.candidate-executor/1"
    isolation_backend = "tests/1"
    unverified_test_executor = True

    @classmethod
    def authority_digest(cls):
        return digest("tests.candidate-executor authority")

    def resolved_executable_identity(self, executable: str):
        if executable != "candidate-generator":
            raise ValueError("unknown executable")
        return Path("/tests/candidate-generator"), digest("candidate-generator")

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.calls += 1
        output = request.output_directory / self.relative_path
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(self.payload)
        return ExecutionResult(
            exit_code=self.exit_code,
            exit_status=self.exit_status,
            stdout=b"",
            stderr=b"",
            wall_time_seconds=0.25,
            timed_out=self.timed_out,
            peak_memory_bytes=1024,
            isolation_backend="tests/1",
            output_paths=(output,),
        )


class GenericCampaignRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-runner-")
        self.addCleanup(temporary.cleanup)
        self.workspace = RuntimeWorkspace(
            Path(temporary.name) / "workspace",
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        self.addCleanup(self.workspace.close)

        self.registry_record = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="core.audit.dependency",
                    validator_digest=digest("dependency-auditor"),
                    implementation_digest=digest("dependency-auditor-implementation"),
                    toolchain_digest=digest("audit-toolchain"),
                    supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
                ),
                ValidatorEntry(
                    capability="core.closure.validate",
                    validator_digest=digest("closure-validator"),
                    implementation_digest=digest("closure-validator-implementation"),
                    toolchain_digest=digest("closure-toolchain"),
                    supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
                ),
            ),
            reproducer_entries=(),
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="generic-runner-test-v1",
            validator_registry_digest=self.registry_record.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(
                ArtifactValidationRequirement(
                    artifact_kind="tests.discovery/Statement@1",
                    required_capabilities=(),
                ),
                ArtifactValidationRequirement(
                    artifact_kind="tests.discovery/Candidate@1",
                    required_capabilities=(),
                ),
            ),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.32.2",
            mathlib_revision="not-used",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        self.semantic_fingerprint = compute_semantic_fingerprint(
            source_snapshot_bytes=STATEMENT_BYTES,
            executable_model_bytes=EXECUTABLE_BYTES,
            lean_spec_bytes=LEAN_BYTES,
            parameters=PROBLEM_PARAMETERS,
            formal_module="Tests",
            formal_theorem="Tests.target",
            executable_model_path="model.py",
            lean_model_path="Spec.lean",
            symmetries=(),
            counterexample_schema_bytes=COUNTEREXAMPLE_BYTES,
            sanity_suite_bytes=SANITY_BYTES,
        )
        self.manifest = ProblemManifest(
            id="tests.discovery.problem",
            version="problem@1",
            source={
                "citation": "test",
                "open_status_checked_at": "2026-08-10",
                "statement_snapshot": "statement.md",
            },
            parameters=PROBLEM_PARAMETERS,
            formal_target={
                "module": "Tests",
                "theorem": "Tests.target",
                "specification_hash": self.semantic_fingerprint,
            },
            acceptance_policy_digest=self.policy.digest,
            models={"executable": "model.py", "lean": "Spec.lean"},
            symmetries=(),
        )
        approval = SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id=self.manifest.id,
            problem_version=self.manifest.version,
            semantic_fingerprint=self.semantic_fingerprint,
            acceptance_policy_digest=self.policy.digest,
            validator_registry_digest=self.registry_record.digest,
            approved_by="test fixture",
            approved_at="2026-08-10T00:00:00Z",
        ).with_digest()

        scope_payload = {"scope": "singleton", "value": 1}
        self.scope = ScopeRef(
            domain_pack_and_version="tests.discovery@1",
            normalized_scope_digest=sha256_digest(
                canonical_json_bytes(scope_payload)
            ),
            scope_payload=scope_payload,
        )
        statement_payload = canonical_json_bytes({"statement": "target"})
        statement_payload_digest = self.workspace.storage.put_bytes(statement_payload)
        self.statement = Artifact(
            payload_digest=statement_payload_digest,
            kind="tests.discovery/Statement@1",
            problem_version=self.manifest.version,
            domain_pack_and_version="tests.discovery@1",
            logical_scope=self.scope,
            producer_attempt="semantic-lock",
            parent_artifact_digests=(),
            declared_trust_requirements={"locked": True},
            provenance={"source": "test fixture"},
            media_type="application/json",
        ).with_digest()
        self.root_claim = Claim(
            problem_version=self.manifest.version,
            kind="conjecture",
            statement_artifact_digest=self.statement.artifact_digest,
            logical_scope=self.scope,
        ).with_digest()
        self.campaign = CampaignSpec(
            campaign_id="generic-campaign",
            version="generic-v1",
            problem_version=self.manifest.version,
            root_claim={"claim_digest": self.root_claim.claim_digest},
            knowledge_snapshot={"semantic_fingerprint": self.semantic_fingerprint},
            budget={"attempts": 2},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=self.policy.digest,
            tool_and_model_policy={"models": []},
            network_policy={"mode": "forbidden"},
            human_approval_policy={"approval_digest": approval.digest},
            publication_policy={"release": False},
        ).with_digest()
        comparison = compare_acceptance_policies(self.policy, self.policy)
        self.legacy_approval = approval
        self.policy_comparison = comparison

        self.workspace.persist_typed_record(self.registry_record)
        self.workspace.persist_typed_record(self.policy)
        manifest_digest = self.workspace.persist_typed_record(self.manifest)
        self.workspace.persist_typed_record(approval)
        self.workspace.persist_typed_record(self.statement)
        self.workspace.persist_typed_record(self.root_claim)
        self.workspace.persist_typed_record(self.campaign)
        self.workspace.persist_typed_record(comparison)
        self.activation = self.workspace.activate_campaign(
            campaign_spec_digest=self.campaign.digest,
            problem_manifest_digest=manifest_digest,
            semantic_approval_digest=approval.digest,
            policy_comparison_digest=comparison.digest,
            activated_at="2026-08-10T00:00:01Z",
        )
        domain_registration = DomainPackRegistration(
            pack=TestDomainPack(),
            implementation_digest=digest("tests-discovery-domain-pack"),
            artifact_kinds=(
                ArtifactKindRegistration(
                    kind="tests.discovery/Candidate@1",
                    schema_name="CandidatePayload",
                    decode=decode_candidate,
                    encode=lambda value: value.to_bytes(),
                ),
            ),
        )
        self.domain_registry = DomainPackRegistry((domain_registration,))
        self.domain_registration_digest = domain_registration.registration_digest
        self.profile_registry = ProblemProfileRegistry().freeze()
        self._package_directories: list[tempfile.TemporaryDirectory[str]] = []

    def _loaded_campaign_package(
        self,
        *,
        commands: tuple[NodeCommandSpec, ...],
        max_attempts: int,
        max_retries: int,
        execution_policy: CampaignExecutionPolicy | None = None,
        package_container: Path | None = None,
    ):
        if package_container is None:
            temporary = tempfile.TemporaryDirectory(prefix="proofgraph-package-")
            self.addCleanup(temporary.cleanup)
            self._package_directories.append(temporary)
            container = Path(temporary.name)
        else:
            container = package_container.resolve(strict=True)
            if not container.is_dir():
                raise ValueError("package_container must be a directory")
        source = container / "source"
        source.mkdir()

        semantic_fingerprint = self.semantic_fingerprint
        manifest = self.manifest
        files = {
            "Spec.lean": LEAN_BYTES,
            "acceptance_policy.yaml": canonical_json_bytes(self.policy.to_dict()),
            "counterexample.schema.json": COUNTEREXAMPLE_BYTES,
            "literature.md": b"No literature required for test.\n",
            "model.py": EXECUTABLE_BYTES,
            "problem.yaml": canonical_json_bytes(manifest.to_dict()),
            "sanity/examples.json": SANITY_BYTES,
            "statement.md": STATEMENT_BYTES,
            "validator_registry.yaml": canonical_json_bytes(
                self.registry_record.to_dict()
            ),
        }
        for relative, payload in files.items():
            destination = source / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)

        selected_execution_policy = execution_policy or CampaignExecutionPolicy(
            mode="unverified_test",
            executor_authority_digest=CandidateExecutor.authority_digest(),
            executor_interface_version=CandidateExecutor.interface_version,
            isolation_backend=CandidateExecutor.isolation_backend,
            max_stdout_bytes=1024,
            max_stderr_bytes=1024,
            max_output_file_bytes=1024 * 1024,
            max_aggregate_output_bytes=1024 * 1024,
            max_output_entries=16,
        ).with_digest()
        profile = ProblemProfile(
            profile_id="tests.discovery",
            profile_version="1",
            domain_pack_and_version="tests.discovery@1",
            domain_pack_registration_digest=self.domain_registration_digest,
            required_inputs=tuple(
                ProfileInput(
                    path=path,
                    role="package_input",
                    media_type="application/octet-stream",
                )
                for path in sorted(files)
            ),
            accepted_artifact_kinds=(
                "tests.discovery/Candidate@1",
                "tests.discovery/Statement@1",
            ),
            required_validation_capabilities=(),
            strategy_ids=tuple(item.strategy_id for item in commands),
            strategy_command_bindings=tuple(
                StrategyCommandBinding(
                    strategy_id=item.strategy_id,
                    command_spec_digest=item.digest,
                    expected_edge_kind="refutes",
                )
                for item in commands
            ),
            execution_policy=selected_execution_policy,
            root_claim_kind="conjecture",
            route_template="leaf-evidence-route-v1",
            implementation_lock_paths=(),
            reproduction_lock_paths=(),
        ).with_digest()
        profile_registry = ProblemProfileRegistry((profile,)).freeze()
        build = build_campaign_package(
            source,
            profile=profile,
            campaign_id=self.campaign.campaign_id,
            campaign_version=self.campaign.version,
            root_claim={"claim_digest": self.root_claim.claim_digest},
            budget=CampaignBudget(
                max_attempts=max_attempts,
                max_wall_time_seconds=10,
                max_retries_per_action=max_retries,
            ),
            stop_policy=CampaignStopPolicy(stop_on_first_eligible_route=True),
            requested_by="test",
            requested_at="2026-08-10T00:00:00Z",
        )
        published = publish_campaign_package(
            build, container / "published"
        )
        approval = SemanticReviewApproval(
            semantic_review_request_digest=build.semantic_review_request.digest,
            problem_id=build.campaign_plan.problem_id,
            problem_version=build.campaign_plan.problem_version,
            campaign_plan_digest=build.campaign_plan.digest,
            problem_profile_digest=profile.digest,
            package_lock_root_digest=build.package_lock_root.digest,
            execution_policy_digest=profile.execution_policy.digest,
            executor_authority_digest=(
                profile.execution_policy.executor_authority_digest
            ),
            approved_by="test",
            approved_at="2026-08-10T00:00:00Z",
        ).with_digest()
        checks = tuple(
            PreflightCheck(name=name, subject_digest=subject, passed=True)
            for name, subject in sorted(
                {
                    "acceptance_policy": self.policy.digest,
                    "campaign_plan": build.campaign_plan.digest,
                    "execution_policy": profile.execution_policy.digest,
                    "executor_authority": (
                        profile.execution_policy.executor_authority_digest
                    ),
                    "package_lock_root": build.package_lock_root.digest,
                    "problem_profile": profile.digest,
                    "semantic_fingerprint": semantic_fingerprint,
                    "validator_registry": self.registry_record.digest,
                }.items()
            )
        )
        preflight = CampaignPreflightReceipt(
            campaign_id=build.campaign_plan.campaign_id,
            campaign_plan_digest=build.campaign_plan.digest,
            problem_profile_digest=profile.digest,
            package_lock_root_digest=build.package_lock_root.digest,
            semantic_review_approval_digest=approval.digest,
            execution_policy_digest=profile.execution_policy.digest,
            executor_authority_digest=(
                profile.execution_policy.executor_authority_digest
            ),
            checks=checks,
            passed=True,
            checked_at="2026-08-10T00:00:00Z",
        ).with_digest()
        activation = CampaignActivationRecordV2(
            campaign_id=build.campaign_plan.campaign_id,
            campaign_plan_digest=build.campaign_plan.digest,
            problem_profile_digest=profile.digest,
            package_lock_root_digest=build.package_lock_root.digest,
            semantic_review_request_digest=build.semantic_review_request.digest,
            semantic_review_approval_digest=approval.digest,
            semantic_fingerprint=semantic_fingerprint,
            problem_manifest_digest=build.campaign_plan.problem_manifest_digest,
            acceptance_policy_digest=self.policy.digest,
            validator_registry_digest=self.registry_record.digest,
            preflight_receipt_digest=preflight.digest,
            execution_policy_digest=profile.execution_policy.digest,
            executor_authority_digest=(
                profile.execution_policy.executor_authority_digest
            ),
            activated_at="2026-08-10T00:00:01Z",
        ).with_digest()
        loaded = load_campaign_package(
            published,
            registry=profile_registry,
            approval=approval,
            preflight=preflight,
            activation=activation,
        )
        return loaded, profile_registry

    def definitions(
        self, *, strategies=("discover",), max_attempts=1, max_retries=0
    ):
        commands = []
        for strategy in strategies:
            node = NodeSpec(
                id=f"{strategy}-node",
                version="1",
                implementation_digest=digest(f"implementation:{strategy}"),
                domain_pack_and_version="tests.discovery@1",
                input_types=(),
                output_types=("tests.discovery/Candidate@1",),
                deterministic=True,
                resource_limits={
                    "wall_seconds": 2,
                    "memory_bytes": 128 * 1024 * 1024,
                    "process_limit": 1,
                },
                network_policy={"mode": "disabled"},
                required_validation_capabilities=(),
                retry_policy={"max_attempts": max_retries + 1},
                toolchain_digest=digest("toolchain"),
            )
            commands.append(
                NodeCommandSpec(
                    strategy_id=strategy,
                    node_spec=node,
                    executable_digest=digest("candidate-generator"),
                    argv=("candidate-generator",),
                    environment={},
                    outputs=(
                        NodeOutputSpec(
                            role="candidate",
                            artifact_kind="tests.discovery/Candidate@1",
                            relative_path="candidate.json",
                            media_type="application/json",
                        ),
                    ),
                ).with_digest()
            )
        commands = sorted(commands, key=lambda item: item.strategy_id)
        loaded, profile_registry = self._loaded_campaign_package(
            commands=tuple(commands),
            max_attempts=max_attempts,
            max_retries=max_retries,
        )
        self.profile_registry = profile_registry
        plan = loaded.campaign_plan
        policy = CampaignRunPolicy.from_campaign_plan(
            plan,
            allowed_edge_kinds=("refutes",),
        )
        actions = []
        for index, command in enumerate(commands):
            actions.append(
                CampaignCandidateAction(
                    campaign_plan_digest=plan.digest,
                    campaign_spec_digest=self.campaign.digest,
                    root_claim_digest=self.root_claim.claim_digest,
                    command_spec_digest=command.digest,
                    node_spec_digest=command.node_spec_digest,
                    strategy_id=command.strategy_id,
                    expected_edge_kind="refutes",
                    root_leverage=1,
                    probability_of_progress=1,
                    checkability=1,
                    information_gain=float(len(commands) - index),
                    reuse_value=0,
                    diversity_bonus=0,
                    expected_cost=1,
                    correlation_penalty=0,
                ).with_digest()
            )
        return loaded, policy, tuple(commands), tuple(
            sorted(actions, key=lambda action: action.action_digest)
        )

    def telemetry(self, request: CampaignTelemetryRequest) -> TelemetryContext:
        return TelemetryContext(
            problem_version=self.manifest.version,
            claim_digest=self.root_claim.claim_digest,
            problem_features={"family": "test"},
            problem_feature_extractor_digest=digest("problem-features"),
            claim_features={"root": True},
            claim_feature_extractor_digest=digest("claim-features"),
            representation_ids=("tests.discovery/Candidate@1",),
            strategy_id=request.action.strategy_id,
            scheduler_policy_digest=request.prepared.run_policy.digest,
            candidate_action_digests=request.decision.candidate_action_digests,
            selected_action_digest=request.action.action_digest,
            selection_probability=request.decision.selection_probability,
            budget_state_before={"attempts_used": request.attempts_used_before},
            budget_state_after={
                "attempts_remaining": request.attempts_remaining_after
            },
            tool_and_model_versions={"executor": "tests/1"},
            validator_digest=digest("validator"),
            random_seed=0,
            diagnostic_class="none",
            diagnostic_classifier_digest=digest("diagnostic"),
            coverage_delta={"new": 1},
            reused_artifacts=(),
            human_interventions=(),
            token_cost=0,
            compute_cost=0,
            peak_memory_bytes=0,
        )

    def close_route(self, request: LeafRouteRequest) -> LeafRouteEvaluation:
        self.assertEqual(request.decoded_payload, CandidatePayload(7))
        route = ClosureRouteSubject(
            problem_manifest_digest=self.activation.problem_manifest_digest,
            claim_digest=self.root_claim.claim_digest,
            logical_scope=self.scope,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            acceptance_policy_digest=self.policy.digest,
            closure_validator_digest=digest("closure-validator"),
        ).with_digest()
        audit = AuditRecord(
            subject_digest=request.dependency_closure.digest,
            acceptance_policy_digest=self.policy.digest,
            check_results=({"check": "dependency", "passed": True},),
            findings=(),
            result=AuditStatus.AUDITED,
            auditor_digest=digest("dependency-auditor"),
            toolchain_digest=digest("audit-toolchain"),
            environment_digest=digest("audit-environment"),
            timestamp="2026-08-10T00:00:02Z",
        ).with_digest()
        closure = ClosureRecord(
            claim_digest=self.root_claim.claim_digest,
            logical_scope=self.scope,
            acceptance_policy_digest=self.policy.digest,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            closure_validator_digest=route.closure_validator_digest,
            validation_record_digests=(),
            coverage_validation_record_digests=(),
            audit_record_digests=(audit.digest,),
            reproduction_record_digests=(),
            timestamp="2026-08-10T00:00:02Z",
        ).with_digest()
        self.workspace.persist_typed_record(route)
        self.workspace.persist_typed_record(audit)
        self.workspace.persist_typed_record(closure)
        repository = ClosureRepository(
            claims=(self.root_claim,),
            edges=(request.edge,),
            artifacts=(
                self.statement,
                request.imported_candidate.artifact,
            ),
            dependency_closures=(request.dependency_closure,),
            validations=(),
            audits=(audit,),
            reproductions=(),
            closures=(closure,),
            route_subjects=(route,),
            reproduction_bundles=(),
            problem_manifest=self.manifest,
            problem_manifest_digest=self.activation.problem_manifest_digest,
            validation_execution_resolver=(
                self.workspace.validation_execution_snapshot()
            ),
            reproduction_execution_resolver=(
                ReproductionExecutionSnapshot.from_issuances(())
            ),
            policy=self.policy,
            registry=self.registry_record,
        )
        repository.require_eligible(closure)
        return LeafRouteEvaluation(closure=closure, repository=repository)

    def fabricated_closure_only(self, request: LeafRouteRequest) -> ClosureRecord:
        """Persisting a well-shaped record is deliberately not closure authority."""

        closure = ClosureRecord(
            claim_digest=self.root_claim.claim_digest,
            logical_scope=self.scope,
            acceptance_policy_digest=self.policy.digest,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            closure_validator_digest=digest("closure-validator"),
            validation_record_digests=(),
            coverage_validation_record_digests=(),
            audit_record_digests=(),
            reproduction_record_digests=(),
            timestamp="2026-08-10T00:00:02Z",
        ).with_digest()
        self.workspace.persist_typed_record(closure)
        return closure

    def prepare(self, runner, plan, policy, commands, actions):
        return runner.prepare(
            loaded_package=plan,
            campaign_activation_digest=self.activation.digest,
            root_claim_digest=self.root_claim.claim_digest,
            run_policy=policy,
            command_specs=commands,
            actions=actions,
        )

    def test_registered_problem_runs_without_a_campaign_specific_runner(self) -> None:
        plan, policy, commands, actions = self.definitions()
        executor = CandidateExecutor(CandidatePayload(7).to_bytes())
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            leaf_route_evaluator=self.close_route,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, plan, policy, commands, actions)
        result = runner.run(prepared)
        self.assertIs(result.status, ClaimStatus.DISPROVED)
        self.assertEqual(result.stop_reason, "eligible_route")
        self.assertEqual(executor.calls, 1)
        self.assertEqual(len(result.output_bindings), 1)
        binding = result.output_bindings[0]
        self.assertEqual(binding.disposition, "imported")
        self.assertEqual(binding.closure_record_digest, result.closure.digest)
        dependency = self.workspace.load_typed_record(
            binding.dependency_closure_digest
        )
        self.assertEqual(
            dependency.artifact_digests,
            tuple(
                sorted(
                    (
                        self.statement.artifact_digest,
                        binding.artifact_digest,
                    )
                )
            ),
        )

        receipts = campaign_records(self.workspace, CampaignExecutionReceipt)
        self.assertEqual(len(receipts), 1)
        self.assertEqual(binding.execution_receipt_digest, receipts[0].digest)
        self.assertEqual(receipts[0].attempt_id, result.attempt_ids[0])
        self.assertEqual(receipts[0].aggregate_output_bytes, len(executor.payload))
        mutable_output = next(
            (self.workspace.layout.runs / result.attempt_ids[0]).glob(
                "execution-*/output/candidate.json"
            )
        )
        mutable_output.unlink()

        # Replay trusts the immutable receipt/quarantine, not the mutable run tree.
        replay = runner.resume(prepared)
        self.assertEqual(replay, result)
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            len(campaign_records(self.workspace, CampaignSchedulingDecision)), 1
        )
        self.assertEqual(len(campaign_records(self.workspace, AttemptOutputBinding)), 1)

    def test_budget_exhaustion_is_unresolved_and_scheduler_is_deterministic(self) -> None:
        plan, policy, commands, actions = self.definitions(
            strategies=("alpha", "beta"), max_attempts=1
        )
        executor = CandidateExecutor(CandidatePayload(7).to_bytes())
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, plan, policy, commands, actions)
        result = runner.run(prepared)
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.stop_reason, "attempt_budget_exhausted")
        decision = campaign_records(
            self.workspace, CampaignSchedulingDecision
        )[0]
        expected = max(actions, key=lambda action: action.information_gain)
        self.assertEqual(decision.selected_action_digest, expected.action_digest)
        self.assertEqual(result.output_bindings[0].disposition, "imported")
        self.assertIsNone(result.output_bindings[0].closure_record_digest)

    def test_resume_rejects_a_second_forged_execution_receipt(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        runner.run(prepared)
        receipt = campaign_records(self.workspace, CampaignExecutionReceipt)[0]
        forged = replace(
            receipt,
            stdout_byte_length=receipt.stdout_byte_length + 1,
        ).with_digest()
        persist_campaign_record(self.workspace, forged)
        with self.assertRaisesRegex(
            CampaignRunnerError, "durable execution receipt"
        ):
            runner.resume(prepared)

    def test_wrong_output_role_is_quarantined_and_rejected(self) -> None:
        plan, policy, commands, actions = self.definitions()
        executor = CandidateExecutor(
            CandidatePayload(7).to_bytes(), relative_path="wrong.json"
        )
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            leaf_route_evaluator=self.close_route,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        result = runner.run(self.prepare(runner, plan, policy, commands, actions))
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertEqual(result.output_bindings[0].diagnostic_class, "output_role")
        self.workspace.storage.get_quarantined(
            result.output_bindings[0].quarantined_payload_digest
        )
        self.assertEqual(self.workspace.typed_records(Artifact), (self.statement,))

    def test_bounded_executor_pipe_capture_stops_before_unbounded_allocation(self) -> None:
        process = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import os; os.write(1, b'x' * 1048576)",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        stdout, stderr, timed_out, exceeded = (
            BoundedLocalCampaignExecutor._bounded_pipe_capture(
                process,
                stdout_limit=1024,
                stderr_limit=1024,
                timeout_seconds=5,
            )
        )
        self.assertEqual(len(stdout), 1024)
        self.assertEqual(stderr, b"")
        self.assertFalse(timed_out)
        self.assertTrue(exceeded)

    def production_definitions(
        self,
        *,
        campaign: CampaignSpec | None = None,
        node_network_policy: dict[str, object] | None = None,
        node_resource_limits: dict[str, object] | None = None,
        node_retry_policy: dict[str, object] | None = None,
        max_attempts: int = 1,
        max_retries: int = 0,
        package_container: Path | None = None,
        command_argv: tuple[str, ...] | None = None,
        command_executable_digest: str | None = None,
    ):
        execution_policy = CampaignExecutionPolicy.production_local(
            max_stdout_bytes=64,
            max_stderr_bytes=64,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=1024,
            max_output_entries=4,
        )
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=64,
            max_stderr_bytes=64,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=1024,
            max_output_entries=4,
        )
        producer = (
            "import os,pathlib; "
            "pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], "
            "'candidate.json').write_bytes(b'{\"witness\":7}')"
        )
        if command_argv is None:
            _python, executable_digest = executor.resolved_executable_identity(
                "python3"
            )
            argv = ("python3", "-c", producer)
        else:
            if command_executable_digest is None:
                raise ValueError(
                    "command_executable_digest is required with command_argv"
                )
            executable_digest = command_executable_digest
            argv = command_argv
        node = NodeSpec(
            id="production-discovery-node",
            version="1",
            implementation_digest=digest("production-discovery-implementation"),
            domain_pack_and_version="tests.discovery@1",
            input_types=(),
            output_types=("tests.discovery/Candidate@1",),
            deterministic=True,
            resource_limits=(
                {
                    "wall_seconds": 2,
                    "memory_bytes": 256 * 1024 * 1024,
                    "process_limit": 1,
                }
                if node_resource_limits is None
                else node_resource_limits
            ),
            network_policy=(
                {"mode": "disabled"}
                if node_network_policy is None
                else node_network_policy
            ),
            required_validation_capabilities=(),
            retry_policy=(
                {"max_attempts": max_retries + 1}
                if node_retry_policy is None
                else node_retry_policy
            ),
            toolchain_digest=digest("production-toolchain"),
        )
        command = NodeCommandSpec(
            strategy_id="discover",
            node_spec=node,
            executable_digest=executable_digest,
            argv=argv,
            environment={},
            outputs=(
                NodeOutputSpec(
                    role="candidate",
                    artifact_kind="tests.discovery/Candidate@1",
                    relative_path="candidate.json",
                    media_type="application/json",
                ),
            ),
        ).with_digest()
        loaded, profile_registry = self._loaded_campaign_package(
            commands=(command,),
            max_attempts=max_attempts,
            max_retries=max_retries,
            execution_policy=execution_policy,
            package_container=package_container,
        )
        self.profile_registry = profile_registry
        run_policy = CampaignRunPolicy.from_campaign_plan(
            loaded.campaign_plan, allowed_edge_kinds=("refutes",)
        )
        selected_campaign = self.campaign if campaign is None else campaign
        action = CampaignCandidateAction(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=selected_campaign.digest,
            root_claim_digest=self.root_claim.claim_digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=command.strategy_id,
            expected_edge_kind="refutes",
            root_leverage=1,
            probability_of_progress=1,
            checkability=1,
            information_gain=1,
            reuse_value=0,
            diversity_bonus=0,
            expected_cost=1,
            correlation_penalty=0,
        ).with_digest()
        return (
            execution_policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        )

    def production_v2_definitions(
        self,
        *,
        expected_exit_code: int = 20,
        actual_exit_code: int = 20,
        executable_path: Path | None = None,
        extra_external_executables: dict[str, Path] | None = None,
        producer_override: str | None = None,
    ):
        execution_policy = CampaignExecutionPolicy.production_local(
            max_stdout_bytes=256,
            max_stderr_bytes=256,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=1024,
            max_output_entries=4,
        )
        selected_executable = (
            Path(sys.executable).resolve(strict=True)
            if executable_path is None
            else executable_path
        )
        external_executables = {"sealed-python": selected_executable}
        external_executables.update(extra_external_executables or {})
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=256,
            max_stderr_bytes=256,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=1024,
            max_output_entries=4,
            external_executables=external_executables,
        )
        input_relative_path = (
            f"../inputs/0000-{self.statement.payload_digest[7:]}.bin"
        )
        producer = producer_override or (
            "import os,pathlib,sys; "
            "payload=pathlib.Path(sys.argv[1]).read_bytes(); "
            f"assert payload == {self.workspace.storage.get(self.statement.payload_digest)!r}; "
            "pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], "
            "'candidate.json').write_bytes(b'{\"witness\":7}'); "
            f"raise SystemExit({actual_exit_code})"
        )
        node = NodeSpec(
            id="production-input-bound-node",
            version="2",
            implementation_digest=digest("production-input-bound-implementation"),
            domain_pack_and_version="tests.discovery@1",
            input_types=("tests.discovery/Statement@1",),
            output_types=("tests.discovery/Candidate@1",),
            deterministic=True,
            resource_limits={
                "wall_seconds": 2,
                "memory_bytes": 256 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
            required_validation_capabilities=(),
            retry_policy={"max_attempts": 1},
            toolchain_digest=digest("production-input-bound-toolchain"),
        )
        command = NodeCommandSpecV2(
            strategy_id="discover",
            node_spec=node,
            executable_alias="sealed-python",
            executable_source="sealed_external",
            executable_digest=sha256_digest(selected_executable.read_bytes()),
            argv_template=(
                "sealed-python",
                "-c",
                producer,
                "{problem}",
            ),
            environment={},
            declared_problem_inputs=(
                DeclaredProblemInputSpec(
                    role="problem",
                    artifact_kind=self.statement.kind,
                    artifact_digest=self.statement.artifact_digest,
                    relative_path=input_relative_path,
                ),
            ),
            outputs=(
                NodeOutputSpec(
                    role="candidate",
                    artifact_kind="tests.discovery/Candidate@1",
                    relative_path="candidate.json",
                    media_type="application/json",
                ),
            ),
            expected_exit_code=expected_exit_code,
        ).with_digest()
        loaded, profile_registry = self._loaded_campaign_package(
            commands=(command,),
            max_attempts=1,
            max_retries=0,
            execution_policy=execution_policy,
        )
        self.profile_registry = profile_registry
        run_policy = CampaignRunPolicy.from_campaign_plan(
            loaded.campaign_plan, allowed_edge_kinds=("refutes",)
        )
        action = CampaignCandidateAction(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            root_claim_digest=self.root_claim.claim_digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=command.strategy_id,
            expected_edge_kind="refutes",
            root_leverage=1,
            probability_of_progress=1,
            checkability=1,
            information_gain=1,
            reuse_value=0,
            diversity_bonus=0,
            expected_cost=1,
            correlation_penalty=0,
        ).with_digest()
        return (
            execution_policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        )

    def unverified_v2_definitions(self, *, expected_exit_code: int = 20):
        node = NodeSpec(
            id="unverified-input-bound-node",
            version="2",
            implementation_digest=digest("unverified-input-bound-implementation"),
            domain_pack_and_version="tests.discovery@1",
            input_types=("tests.discovery/Statement@1",),
            output_types=("tests.discovery/Candidate@1",),
            deterministic=True,
            resource_limits={
                "wall_seconds": 2,
                "memory_bytes": 128 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
            required_validation_capabilities=(),
            retry_policy={"max_attempts": 1},
            toolchain_digest=digest("unverified-input-bound-toolchain"),
        )
        command = NodeCommandSpecV2(
            strategy_id="discover",
            node_spec=node,
            executable_alias="candidate-generator",
            executable_source="ambient_path",
            executable_digest=digest("candidate-generator"),
            argv_template=("candidate-generator", "{problem}"),
            environment={},
            declared_problem_inputs=(
                DeclaredProblemInputSpec(
                    role="problem",
                    artifact_kind=self.statement.kind,
                    artifact_digest=self.statement.artifact_digest,
                    relative_path=(
                        f"../inputs/0000-{self.statement.payload_digest[7:]}.bin"
                    ),
                ),
            ),
            outputs=(
                NodeOutputSpec(
                    role="candidate",
                    artifact_kind="tests.discovery/Candidate@1",
                    relative_path="candidate.json",
                    media_type="application/json",
                ),
            ),
            expected_exit_code=expected_exit_code,
        ).with_digest()
        loaded, profile_registry = self._loaded_campaign_package(
            commands=(command,), max_attempts=1, max_retries=0
        )
        self.profile_registry = profile_registry
        run_policy = CampaignRunPolicy.from_campaign_plan(
            loaded.campaign_plan, allowed_edge_kinds=("refutes",)
        )
        action = CampaignCandidateAction(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            root_claim_digest=self.root_claim.claim_digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=command.strategy_id,
            expected_edge_kind="refutes",
            root_leverage=1,
            probability_of_progress=1,
            checkability=1,
            information_gain=1,
            reuse_value=0,
            diversity_bonus=0,
            expected_cost=1,
            correlation_penalty=0,
        ).with_digest()
        return loaded, profile_registry, run_policy, command, action

    def activate_campaign_variant(
        self, campaign: CampaignSpec
    ) -> CampaignActivationRecord:
        self.workspace.persist_typed_record(campaign)
        return self.workspace.activate_campaign(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=self.activation.problem_manifest_digest,
            semantic_approval_digest=self.legacy_approval.digest,
            policy_comparison_digest=self.policy_comparison.digest,
            activated_at="2026-08-10T00:00:01Z",
        )

    def test_production_bounded_executor_run_emits_exact_receipt(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            execution_policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_definitions()
        substituted_runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
        )
        with self.assertRaisesRegex(
            CampaignRunnerError, "exact BoundedLocalCampaignExecutor"
        ):
            self.prepare(
                substituted_runner,
                loaded,
                run_policy,
                (command,),
                (action,),
            )
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        result = runner.run(prepared)
        receipt = campaign_records(self.workspace, CampaignExecutionReceipt)[0]
        self.assertEqual(receipt.output_relative_paths, ("candidate.json",))
        self.assertEqual(
            receipt.output_digests, (sha256_digest(CandidatePayload(7).to_bytes()),)
        )
        self.assertEqual(
            receipt.output_byte_lengths,
            (len(CandidatePayload(7).to_bytes()),),
        )
        self.assertEqual(
            receipt.executor_authority_digest,
            execution_policy.executor_authority_digest,
        )
        self.assertEqual(
            result.output_bindings[0].execution_receipt_digest, receipt.digest
        )
        isolation = campaign_records(self.workspace, ProducerIsolationReceipt)
        self.assertEqual(len(isolation), 1)
        isolation_receipt = isolation[0]
        self.assertEqual(isolation_receipt.classification, "repository_withheld")
        self.assertEqual(isolation_receipt.command_spec_digest, command.digest)
        self.assertEqual(
            isolation_receipt.execution_receipt_digest, receipt.digest
        )
        self.assertEqual(isolation_receipt.input_artifact_digests, ())
        self.assertEqual(isolation_receipt.network_policy, "disabled")
        self.assertTrue(isolation_receipt.repository_package_withheld)
        self.assertFalse(isolation_receipt.ambient_runtime_content_frozen)
        self.assertFalse(isolation_receipt.originality_claimed)
        execution_root = (
            self.workspace.layout.runs / result.attempt_ids[0] / "execution-0"
        )
        self.assertEqual(tuple((execution_root / "inputs").iterdir()), ())
        self.assertEqual(tuple((execution_root / "work").iterdir()), ())
        self.assertEqual(runner.resume(prepared), result)
        decision = campaign_records(
            self.workspace, CampaignSchedulingDecision
        )[0]
        completion = runner._completion(
            result.attempt_ids[0], None, existing_receipt=receipt
        )
        unsafe_root = next(
            path.resolve(strict=True)
            for path in executor._system_read_paths
            if path.resolve(strict=True).is_dir()
        )
        unsafe_prepared = replace(
            prepared,
            loaded_package=replace(
                prepared.loaded_package,
                package_root=unsafe_root,
            ),
        )
        for derive_or_replay in (
            runner._producer_isolation_receipt,
            runner._require_producer_isolation_receipt,
        ):
            with self.subTest(
                path_gate=derive_or_replay.__name__
            ), self.assertRaisesRegex(
                CampaignRunnerError,
                "repository-withheld path separation failed",
            ):
                derive_or_replay(
                    unsafe_prepared,
                    decision,
                    action,
                    command,
                    completion,
                    receipt,
                )
        cached_completion = replace(
            completion,
            cache_hit=True,
            output_relative_paths=(),
        )
        cached_execution_receipt = replace(
            receipt,
            digest="",
            cache_hit=True,
            isolation_backend="proofgraph-cache/1",
            output_relative_paths=(),
        ).with_digest()
        with self.assertRaisesRegex(CampaignRunnerError, "cache hit"):
            runner._producer_isolation_receipt(
                prepared,
                decision,
                action,
                command,
                cached_completion,
                cached_execution_receipt,
            )

    def test_v2_expected_nonzero_exit_imports_with_raw_status_preserved(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _execution_policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_v2_definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        result = runner.run(prepared)
        self.assertEqual(result.output_bindings[0].disposition, "imported")
        state = self.workspace.derive_attempt_state(result.attempt_ids[0])
        self.assertEqual(state.status, "failed")
        terminal = next(
            event
            for event in self.workspace.ledger.events(result.attempt_ids[0])
            if event.event_type == "failed"
        )
        terminal_model = AttemptEvent.from_dict(
            json.loads(terminal.canonical_bytes.decode("utf-8"))
        )
        self.assertEqual(terminal_model.exit_status, "failed")
        self.assertEqual(terminal_model.resource_usage["exit_code"], 20)
        receipts = campaign_records(
            self.workspace, ProducerIsolationReceiptV2
        )
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        self.assertEqual(receipt.raw_exit_status, "failed")
        self.assertEqual(receipt.raw_exit_code, 20)
        self.assertEqual(receipt.expected_exit_code, 20)
        self.assertFalse(receipt.timed_out)
        self.assertEqual(
            receipt.input_artifact_digests,
            (self.statement.artifact_digest,),
        )
        declared = receipt.declared_problem_inputs[0]
        indexed_statement = self.workspace.ledger.get_record(
            self.statement.artifact_digest
        )
        self.assertEqual(
            declared.artifact_envelope_digest,
            indexed_statement.envelope_digest,
        )
        self.assertEqual(declared.payload_digest, self.statement.payload_digest)
        execution_root = (
            self.workspace.layout.runs / result.attempt_ids[0] / "execution-0"
        )
        expected_input = (
            execution_root
            / "inputs"
            / f"0000-{self.statement.payload_digest[7:]}.bin"
        )
        self.assertEqual(
            expected_input.read_bytes(),
            self.workspace.storage.get(self.statement.payload_digest),
        )
        self.assertEqual(tuple((execution_root / "work").iterdir()), ())
        produced = self.workspace.load_typed_record(
            result.output_bindings[0].artifact_digest,
            expected_type=Artifact,
        )
        self.assertEqual(
            produced.parent_artifact_digests,
            (self.statement.artifact_digest,),
        )
        self.assertNotIn(
            Path(sys.executable).resolve(strict=True).parent,
            executor._system_read_paths,
        )
        self.assertEqual(runner.resume(prepared), result)

    def test_v2_wrong_nonzero_exit_remains_unresolved(self) -> None:
        loaded, profile_registry, run_policy, command, action = (
            self.unverified_v2_definitions()
        )
        executor = CandidateExecutor(
            CandidatePayload(7).to_bytes(),
            exit_code=10,
            exit_status="failed",
        )
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        result = runner.run(
            self.prepare(
                runner, loaded, run_policy, (command,), (action,)
            )
        )
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertEqual(
            result.output_bindings[0].diagnostic_class,
            "unexpected_exit_code",
        )
        self.assertEqual(
            self.workspace.derive_attempt_state(
                result.attempt_ids[0]
            ).imported_artifact_digests,
            (),
        )

    def test_v2_production_wrong_exit_receipt_replays_but_is_not_success(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_v2_definitions(actual_exit_code=10)
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        result = runner.run(prepared)
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertEqual(
            result.output_bindings[0].diagnostic_class,
            "unexpected_exit_code",
        )
        receipt = campaign_records(
            self.workspace, ProducerIsolationReceiptV2
        )[0]
        self.assertEqual(receipt.raw_exit_status, "failed")
        self.assertEqual(receipt.raw_exit_code, 10)
        self.assertEqual(receipt.expected_exit_code, 20)
        for changes in (
            {"raw_exit_status": "invented"},
            {"timed_out": True},
            {"raw_exit_code": 0},
        ):
            with self.assertRaises(SchemaValidationError):
                replace(receipt, digest="", **changes)
        self.assertEqual(runner.resume(prepared), result)

    def test_v2_timeout_remains_unresolved(self) -> None:
        loaded, profile_registry, run_policy, command, action = (
            self.unverified_v2_definitions()
        )
        executor = CandidateExecutor(
            CandidatePayload(7).to_bytes(),
            exit_code=-9,
            exit_status="timed_out",
            timed_out=True,
        )
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        result = runner.run(
            self.prepare(
                runner, loaded, run_policy, (command,), (action,)
            )
        )
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertEqual(result.output_bindings[0].diagnostic_class, "timed_out")
        self.assertEqual(
            self.workspace.derive_attempt_state(
                result.attempt_ids[0]
            ).imported_artifact_digests,
            (),
        )

    def test_v2_production_timeout_receipt_replays_but_is_not_success(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_v2_definitions(
            producer_override="import time; time.sleep(5)"
        )
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        result = runner.run(prepared)
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertEqual(result.output_bindings[0].diagnostic_class, "timed_out")
        receipt = campaign_records(
            self.workspace, ProducerIsolationReceiptV2
        )[0]
        self.assertEqual(receipt.raw_exit_status, "timed_out")
        self.assertLess(receipt.raw_exit_code, 0)
        self.assertTrue(receipt.timed_out)
        self.assertEqual(receipt.expected_exit_code, 20)
        self.assertEqual(runner.resume(prepared), result)

    def test_v2_executor_tool_error_remains_unresolved(self) -> None:
        loaded, profile_registry, run_policy, command, action = (
            self.unverified_v2_definitions()
        )
        executor = CandidateExecutor(CandidatePayload(7).to_bytes())
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        with patch.object(
            executor, "execute", side_effect=OSError("tool staging failed")
        ):
            result = runner.run(prepared)
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertEqual(
            result.output_bindings[0].diagnostic_class, "unexpected_exit_code"
        )
        self.assertEqual(
            self.workspace.derive_attempt_state(
                result.attempt_ids[0]
            ).imported_artifact_digests,
            (),
        )

    def test_v2_command_schema_rejects_ambiguous_inputs_and_exits(self) -> None:
        loaded, _registry, _policy, command, _action = (
            self.unverified_v2_definitions()
        )
        self.assertIsNotNone(loaded)
        for label, changes in (
            ("boolean-exit", {"expected_exit_code": True}),
            ("large-exit", {"expected_exit_code": 256}),
            ("missing-placeholder", {"argv_template": ("candidate-generator",)}),
            (
                "embedded-placeholder",
                {
                    "argv_template": (
                        "candidate-generator",
                        "--input={problem}",
                    )
                },
            ),
        ):
            with self.subTest(label=label), self.assertRaises(
                SchemaValidationError
            ):
                replace(command, digest="", **changes)
        declared = command.declared_problem_inputs[0]
        for label, changes in (
            ("traversal", {"relative_path": "../problem.json"}),
            ("absolute", {"relative_path": "/problem.json"}),
            (
                "overclaim",
                {"classification": "public_problem_input"},
            ),
        ):
            with self.subTest(label=label), self.assertRaises(
                SchemaValidationError
            ):
                replace(declared, **changes)
        with self.assertRaises(SchemaValidationError):
            NodeCommandSpec.from_dict(command.to_dict())
        v1 = self.definitions()[2][0]
        with self.assertRaises(SchemaValidationError):
            NodeCommandSpecV2.from_dict(v1.to_dict())
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
        )
        wrong_layout_input = replace(
            declared,
            relative_path="../inputs/0000-" + "0" * 64 + ".bin",
        )
        wrong_layout_command = replace(
            command,
            digest="",
            declared_problem_inputs=(wrong_layout_input,),
        ).with_digest()
        with self.assertRaisesRegex(
            CampaignRunnerError, "command/problem scope"
        ):
            runner._declared_problem_input_bindings(
                wrong_layout_command, root=self.root_claim
            )

    def test_v2_prepare_rejects_missing_or_unused_external_bindings(self) -> None:
        (
            _execution_policy,
            _executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_v2_definitions(
            extra_external_executables={
                "unused-tool": Path(sys.executable).resolve(strict=True)
            }
        )
        extra_runner = CampaignRunner(
            self.workspace,
            executor=_executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
        )
        with self.assertRaisesRegex(
            CampaignRunnerError, "external executable bindings differ"
        ):
            self.prepare(
                extra_runner, loaded, run_policy, (command,), (action,)
            )
        missing_executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=256,
            max_stderr_bytes=256,
            max_output_file_bytes=1024,
            max_aggregate_output_bytes=1024,
            max_output_entries=4,
        )
        missing_runner = CampaignRunner(
            self.workspace,
            executor=missing_executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
        )
        with self.assertRaisesRegex(
            CampaignRunnerError, "external executable bindings differ"
        ):
            self.prepare(
                missing_runner, loaded, run_policy, (command,), (action,)
            )

    def test_sealed_external_constructor_rejects_unresolved_paths(self) -> None:
        limits = {
            "max_stdout_bytes": 64,
            "max_stderr_bytes": 64,
            "max_output_file_bytes": 64,
            "max_aggregate_output_bytes": 64,
            "max_output_entries": 2,
        }
        with tempfile.TemporaryDirectory(prefix="sealed-tool-paths-") as raw:
            root = Path(raw).resolve(strict=True)
            regular = root / "tool"
            regular.write_bytes(b"#!/bin/sh\nexit 0\n")
            regular.chmod(0o755)
            symlink = root / "tool-link"
            symlink.symlink_to(regular)
            directory = root / "tool-dir"
            directory.mkdir()
            nonexec = root / "nonexec"
            nonexec.write_bytes(b"not executable")
            for label, path in (
                ("relative", Path("relative-tool")),
                ("missing", root / "missing"),
                ("symlink", symlink),
                ("directory", directory),
                ("nonexec", nonexec),
            ):
                with self.subTest(label=label), self.assertRaises(
                    (SchemaError, OSError)
                ):
                    BoundedLocalCampaignExecutor(
                        **limits,
                        external_executables={"tool": path},
                    )

    def test_sealed_external_tool_does_not_broaden_read_roots(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        executable = Path(sys.executable).resolve(strict=True)
        sibling = next(
            path.resolve(strict=True)
            for path in executable.parent.iterdir()
            if path.is_file() and path.resolve(strict=True) != executable
        )
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=256,
            max_stderr_bytes=1024,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=64,
            max_output_entries=2,
            external_executables={"sealed-python": executable},
        )
        self.assertNotIn(executable.parent, executor._system_read_paths)
        repository_secret = (
            Path(__file__).resolve(strict=True).parents[1]
            / "problems/graph_c5_calibration/reproduction/Verification.lean"
        )
        with tempfile.TemporaryDirectory(
            prefix="sealed-external-isolation-"
        ) as raw:
            root = Path(raw).resolve(strict=True)
            working = root / "work"
            output = root / "output"
            working.mkdir()
            output.mkdir()
            declared = working / "declared.txt"
            declared.write_bytes(b"declared")
            undeclared = root / "undeclared.txt"
            undeclared.write_bytes(b"secret")
            producer = (
                "import os,pathlib; "
                "assert pathlib.Path('declared.txt').read_bytes()==b'declared'; "
                f"blocked={(str(undeclared), str(sibling), str(repository_secret))!r}; "
                "leaked=False; "
                "\nfor raw in blocked:\n"
                " try: pathlib.Path(raw).read_bytes(); leaked=True\n"
                " except (FileNotFoundError,PermissionError): pass\n"
                "if leaked: raise SystemExit(71)\n"
                "pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'],"
                "'isolated').write_bytes(b'ok')"
            )
            result = executor.execute(
                ExecutionRequest(
                    attempt_id="sealed-external-isolation",
                    node_spec_digest=digest("sealed-external-node"),
                    command=("sealed-python", "-c", producer),
                    input_paths=(declared,),
                    output_directory=output,
                    working_directory=working,
                    timeout_seconds=5,
                    memory_bytes=256 * 1024 * 1024,
                    process_limit=1,
                    network_policy="disabled",
                )
            )
            observed = result.output_paths[0].read_bytes()
        self.assertEqual(result.exit_status, "succeeded", result.stderr)
        self.assertEqual(observed, b"ok")

    def test_v2_external_digest_drift_before_execution_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sealed-tool-drift-") as raw:
            executable = Path(raw).resolve(strict=True) / "python"
            shutil.copy2(Path(sys.executable).resolve(strict=True), executable)
            (
                _policy,
                executor,
                command,
                loaded,
                profile_registry,
                run_policy,
                action,
            ) = self.production_v2_definitions(executable_path=executable)
            runner = CampaignRunner(
                self.workspace,
                executor=executor,
                domain_registry=self.domain_registry,
                profile_registry=profile_registry,
                telemetry_factory=self.telemetry,
            )
            prepared = self.prepare(
                runner, loaded, run_policy, (command,), (action,)
            )
            original = executable.read_bytes()
            executable.write_bytes(original + b"drift")
            executable.chmod(0o755)
            with self.assertRaisesRegex(
                CampaignRunnerError, "executor instance authority drifted"
            ):
                runner.run(prepared)
            self.assertEqual(
                campaign_records(self.workspace, CampaignSchedulingDecision), ()
            )

    def test_v2_external_digest_drift_at_completion_fails_closed(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        with tempfile.TemporaryDirectory(prefix="sealed-tool-completion-") as raw:
            executable = Path(raw).resolve(strict=True) / "python"
            shutil.copy2(Path(sys.executable).resolve(strict=True), executable)
            (
                _policy,
                executor,
                command,
                loaded,
                profile_registry,
                run_policy,
                action,
            ) = self.production_v2_definitions(executable_path=executable)
            runner = CampaignRunner(
                self.workspace,
                executor=executor,
                domain_registry=self.domain_registry,
                profile_registry=profile_registry,
                telemetry_factory=self.telemetry,
                timestamp_factory=lambda: "2026-08-10T00:00:02Z",
            )
            prepared = self.prepare(
                runner, loaded, run_policy, (command,), (action,)
            )
            original = executable.read_bytes()
            original_execute = BoundedLocalCampaignExecutor.execute

            def execute_and_drift(bound_executor, request):
                result = original_execute(bound_executor, request)
                executable.write_bytes(original + b"drift")
                executable.chmod(0o755)
                return result

            with patch.object(
                BoundedLocalCampaignExecutor,
                "execute",
                autospec=True,
                side_effect=execute_and_drift,
            ), self.assertRaisesRegex(
                CampaignRunnerError, "command executable differs"
            ):
                runner.run(prepared)
            self.assertEqual(
                campaign_records(self.workspace, CampaignExecutionReceipt), ()
            )
            self.assertEqual(
                campaign_records(self.workspace, ProducerIsolationReceiptV2), ()
            )

    def test_v2_external_digest_drift_on_replay_fails_then_recovers(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        with tempfile.TemporaryDirectory(prefix="sealed-tool-replay-") as raw:
            executable = Path(raw).resolve(strict=True) / "python"
            shutil.copy2(Path(sys.executable).resolve(strict=True), executable)
            (
                _policy,
                executor,
                command,
                loaded,
                profile_registry,
                run_policy,
                action,
            ) = self.production_v2_definitions(executable_path=executable)
            runner = CampaignRunner(
                self.workspace,
                executor=executor,
                domain_registry=self.domain_registry,
                profile_registry=profile_registry,
                telemetry_factory=self.telemetry,
                timestamp_factory=lambda: "2026-08-10T00:00:02Z",
            )
            prepared = self.prepare(
                runner, loaded, run_policy, (command,), (action,)
            )
            result = runner.run(prepared)
            original = executable.read_bytes()
            executable.write_bytes(original + b"drift")
            executable.chmod(0o755)
            with self.assertRaisesRegex(
                CampaignRunnerError, "executor instance authority drifted"
            ):
                runner.resume(prepared)
            executable.write_bytes(original)
            executable.chmod(0o755)
            self.assertEqual(runner.resume(prepared), result)

    def test_v2_replay_treats_tool_path_as_provenance_and_digest_as_authority(
        self,
    ) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_v2_definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        result = runner.run(prepared)
        original_receipt = campaign_records(
            self.workspace, ProducerIsolationReceiptV2
        )[0]
        with tempfile.TemporaryDirectory(prefix="sealed-tool-new-host-") as raw:
            relocated = Path(raw).resolve(strict=True) / "python"
            shutil.copy2(Path(sys.executable).resolve(strict=True), relocated)
            relocated_executor = BoundedLocalCampaignExecutor(
                max_stdout_bytes=256,
                max_stderr_bytes=256,
                max_output_file_bytes=1024,
                max_aggregate_output_bytes=1024,
                max_output_entries=4,
                external_executables={"sealed-python": relocated},
            )
            relocated_runner = CampaignRunner(
                self.workspace,
                executor=relocated_executor,
                domain_registry=self.domain_registry,
                profile_registry=profile_registry,
                telemetry_factory=self.telemetry,
                timestamp_factory=lambda: "2026-08-10T00:00:02Z",
            )
            self.assertEqual(relocated_runner.resume(prepared), result)
        replayed_receipt = campaign_records(
            self.workspace, ProducerIsolationReceiptV2
        )[0]
        self.assertEqual(replayed_receipt, original_receipt)
        self.assertNotEqual(
            replayed_receipt.resolved_executable_path,
            str(relocated),
        )
        self.assertEqual(replayed_receipt.executable_digest, command.executable_digest)

    def test_v2_replay_rejects_cross_version_isolation_receipt(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_v2_definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        result = runner.run(prepared)
        receipt_v2 = campaign_records(
            self.workspace, ProducerIsolationReceiptV2
        )[0]
        forged_v1 = ProducerIsolationReceipt(
            campaign_plan_digest=receipt_v2.campaign_plan_digest,
            campaign_spec_digest=receipt_v2.campaign_spec_digest,
            command_spec_digest=receipt_v2.command_spec_digest,
            node_spec_digest=receipt_v2.node_spec_digest,
            attempt_id=receipt_v2.attempt_id,
            execution_receipt_digest=receipt_v2.execution_receipt_digest,
            execution_policy_digest=receipt_v2.execution_policy_digest,
            executor_authority_digest=receipt_v2.executor_authority_digest,
            tool_and_model_policy_digest=receipt_v2.tool_and_model_policy_digest,
            input_artifact_digests=(),
            issued_at=receipt_v2.issued_at,
        ).with_digest()
        persist_campaign_record(self.workspace, forged_v1)
        with self.assertRaisesRegex(
            CampaignRunnerError, "multiple repository-withheld receipt"
        ):
            runner.resume(prepared)
        self.assertEqual(result.output_bindings[0].disposition, "imported")

    def test_v2_replay_rejects_input_payload_receipt_substitution(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_v2_definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        runner.run(prepared)
        receipt = campaign_records(
            self.workspace, ProducerIsolationReceiptV2
        )[0]
        substituted_input = replace(
            receipt.declared_problem_inputs[0],
            payload_digest=digest("substituted-problem-payload"),
        )
        forged = replace(
            receipt,
            digest="",
            declared_problem_inputs=(substituted_input,),
        ).with_digest()
        persist_campaign_record(self.workspace, forged)
        with self.assertRaisesRegex(
            CampaignRunnerError, "multiple repository-withheld receipt"
        ):
            runner.resume(prepared)

    def test_production_prepare_rejects_campaign_policy_split_views(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        mutations = (
            (
                "network-enabled",
                {"network_policy": {"mode": "enabled"}},
                "network_policy must be exactly forbidden",
            ),
            (
                "network-extra-key",
                {
                    "network_policy": {
                        "mode": "forbidden",
                        "reported_only": True,
                    }
                },
                "network_policy must be exactly forbidden",
            ),
            (
                "model-added",
                {"tool_and_model_policy": {"models": ["external-model"]}},
                "tool_and_model_policy must forbid external models",
            ),
            (
                "tool-key-added",
                {"tool_and_model_policy": {"models": [], "tools": []}},
                "tool_and_model_policy must forbid external models",
            ),
        )
        for label, changes, pattern in mutations:
            with self.subTest(label=label):
                campaign = replace(
                    self.campaign,
                    digest="",
                    **changes,
                ).with_digest()
                activation = self.activate_campaign_variant(campaign)
                (
                    _execution_policy,
                    executor,
                    command,
                    loaded,
                    profile_registry,
                    run_policy,
                    action,
                ) = self.production_definitions(campaign=campaign)
                runner = CampaignRunner(
                    self.workspace,
                    executor=executor,
                    domain_registry=self.domain_registry,
                    profile_registry=profile_registry,
                    telemetry_factory=self.telemetry,
                )
                with self.assertRaisesRegex(CampaignRunnerError, pattern):
                    runner.prepare(
                        loaded_package=loaded,
                        campaign_activation_digest=activation.digest,
                        root_claim_digest=self.root_claim.claim_digest,
                        run_policy=run_policy,
                        command_specs=(command,),
                        actions=(action,),
                    )

    def test_production_prepare_rejects_inexact_node_policy_schemas(self) -> None:
        cases = (
            (
                "network-extra",
                {"node_network_policy": {"mode": "disabled", "hosts": []}},
                "network policy must be exactly disabled",
            ),
            (
                "resource-missing",
                {
                    "node_resource_limits": {
                        "wall_seconds": 2,
                        "memory_bytes": 256 * 1024 * 1024,
                    }
                },
                "resource limits must use the exact bounded schema",
            ),
            (
                "resource-extra",
                {
                    "node_resource_limits": {
                        "wall_seconds": 2,
                        "memory_bytes": 256 * 1024 * 1024,
                        "process_limit": 1,
                        "gpu_count": 0,
                    }
                },
                "resource limits must use the exact bounded schema",
            ),
            (
                "retry-extra",
                {
                    "node_retry_policy": {
                        "max_attempts": 1,
                        "backoff_seconds": 0,
                    }
                },
                "retry policy differs",
            ),
        )
        for label, options, pattern in cases:
            with self.subTest(label=label):
                (
                    _execution_policy,
                    executor,
                    command,
                    loaded,
                    profile_registry,
                    run_policy,
                    action,
                ) = self.production_definitions(**options)
                runner = CampaignRunner(
                    self.workspace,
                    executor=executor,
                    domain_registry=self.domain_registry,
                    profile_registry=profile_registry,
                    telemetry_factory=self.telemetry,
                )
                with self.assertRaisesRegex(CampaignRunnerError, pattern):
                    self.prepare(
                        runner, loaded, run_policy, (command,), (action,)
                    )

    def test_production_prepare_rejects_package_beneath_system_read_root(
        self,
    ) -> None:
        with patch.object(
            BoundedLocalCampaignExecutor,
            "_production_system_paths",
            return_value=(Path("/tmp").resolve(strict=True),),
        ):
            (
                _execution_policy,
                executor,
                command,
                loaded,
                profile_registry,
                run_policy,
                action,
            ) = self.production_definitions()
            self.assertIn(
                Path("/tmp").resolve(strict=True), loaded.package_root.parents
            )
            runner = CampaignRunner(
                self.workspace,
                executor=executor,
                domain_registry=self.domain_registry,
                profile_registry=profile_registry,
                telemetry_factory=self.telemetry,
            )
            with self.assertRaisesRegex(
                CampaignRunnerError, "repository-withheld path separation failed"
            ):
                self.prepare(runner, loaded, run_policy, (command,), (action,))
        self.assertEqual(
            campaign_records(self.workspace, ProducerIsolationReceipt), ()
        )

    def test_production_prepare_rejects_system_read_root_beneath_package(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-reverse-nesting-"
        ) as temporary:
            container = Path(temporary).resolve(strict=True)
            system_root = (
                container
                / "published"
                / self.manifest.id
                / self.manifest.version
                / "sanity"
            )
            with patch.object(
                BoundedLocalCampaignExecutor,
                "_production_system_paths",
                return_value=(system_root,),
            ):
                (
                    _execution_policy,
                    executor,
                    command,
                    loaded,
                    profile_registry,
                    run_policy,
                    action,
                ) = self.production_definitions(package_container=container)
                self.assertTrue(system_root.is_dir())
                self.assertIn(loaded.package_root, system_root.parents)
                runner = CampaignRunner(
                    self.workspace,
                    executor=executor,
                    domain_registry=self.domain_registry,
                    profile_registry=profile_registry,
                    telemetry_factory=self.telemetry,
                )
                with self.assertRaisesRegex(
                    CampaignRunnerError,
                    "repository-withheld path separation failed",
                ):
                    self.prepare(
                        runner, loaded, run_policy, (command,), (action,)
                    )
        self.assertEqual(
            campaign_records(self.workspace, ProducerIsolationReceipt), ()
        )

    def test_production_prepare_rejects_package_local_executable(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-package-executable-"
        ) as temporary:
            container = Path(temporary).resolve(strict=True)
            executable = (
                container
                / "published"
                / self.manifest.id
                / self.manifest.version
                / "model.py"
            )
            (
                _execution_policy,
                executor,
                command,
                loaded,
                profile_registry,
                run_policy,
                action,
            ) = self.production_definitions(
                package_container=container,
                command_argv=(str(executable),),
                command_executable_digest=sha256_digest(EXECUTABLE_BYTES),
            )
            executable.chmod(0o755)
            runner = CampaignRunner(
                self.workspace,
                executor=executor,
                domain_registry=self.domain_registry,
                profile_registry=profile_registry,
                telemetry_factory=self.telemetry,
            )
            with self.assertRaisesRegex(
                CampaignRunnerError, "repository-withheld path separation failed"
            ):
                self.prepare(runner, loaded, run_policy, (command,), (action,))
        self.assertEqual(
            campaign_records(self.workspace, ProducerIsolationReceipt), ()
        )

    def test_production_prepare_accepts_safe_sibling_system_read_root(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-safe-siblings-"
        ) as temporary:
            container = Path(temporary).resolve(strict=True)
            system_root = container / "ambient-runtime"
            system_root.mkdir()
            with patch.object(
                BoundedLocalCampaignExecutor,
                "_production_system_paths",
                return_value=(system_root,),
            ):
                (
                    _execution_policy,
                    executor,
                    command,
                    loaded,
                    profile_registry,
                    run_policy,
                    action,
                ) = self.production_definitions(package_container=container)
                runner = CampaignRunner(
                    self.workspace,
                    executor=executor,
                    domain_registry=self.domain_registry,
                    profile_registry=profile_registry,
                    telemetry_factory=self.telemetry,
                )
                prepared = self.prepare(
                    runner, loaded, run_policy, (command,), (action,)
                )
                self.assertEqual(prepared.loaded_package, loaded)
        self.assertEqual(
            campaign_records(self.workspace, ProducerIsolationReceipt), ()
        )

    def test_production_prepare_rejects_proofgraph_tree_read_roots(self) -> None:
        source_root = Path(__file__).resolve(strict=True).parents[1] / "src"
        repository_root = source_root.parent
        for label, system_root in (
            ("source", source_root),
            ("repository", repository_root),
        ):
            with self.subTest(label=label), patch.object(
                BoundedLocalCampaignExecutor,
                "_production_system_paths",
                return_value=(system_root,),
            ):
                (
                    _execution_policy,
                    executor,
                    command,
                    loaded,
                    profile_registry,
                    run_policy,
                    action,
                ) = self.production_definitions()
                runner = CampaignRunner(
                    self.workspace,
                    executor=executor,
                    domain_registry=self.domain_registry,
                    profile_registry=profile_registry,
                    telemetry_factory=self.telemetry,
                )
                with self.assertRaisesRegex(
                    CampaignRunnerError,
                    "repository-withheld path separation failed",
                ):
                    self.prepare(
                        runner, loaded, run_policy, (command,), (action,)
                    )
                self.assertEqual(
                    campaign_records(self.workspace, ProducerIsolationReceipt), ()
                )

    def test_repository_withheld_schema_refuses_overclaiming(self) -> None:
        base = {
            "campaign_plan_digest": digest("plan"),
            "campaign_spec_digest": digest("campaign"),
            "command_spec_digest": digest("command"),
            "node_spec_digest": digest("node"),
            "attempt_id": "attempt",
            "execution_receipt_digest": digest("execution"),
            "execution_policy_digest": digest("execution-policy"),
            "executor_authority_digest": digest("executor-authority"),
            "tool_and_model_policy_digest": digest("tool-policy"),
            "input_artifact_digests": (),
            "issued_at": "2026-08-10T00:00:02Z",
        }
        receipt = ProducerIsolationReceipt(**base).with_digest()
        self.assertFalse(receipt.ambient_runtime_content_frozen)
        self.assertFalse(receipt.originality_claimed)
        for field in (
            "ambient_runtime_content_frozen",
            "originality_claimed",
        ):
            with self.subTest(field=field), self.assertRaises(
                SchemaValidationError
            ):
                ProducerIsolationReceipt(**{**base, field: True})
        with self.assertRaises(SchemaValidationError):
            ProducerIsolationReceipt(
                **{
                    **base,
                    "input_artifact_digests": (digest("undeclared-input"),),
                }
            )

    def test_repository_withheld_receipt_substitution_fails_replay(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _execution_policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        runner.run(prepared)
        receipt = campaign_records(self.workspace, ProducerIsolationReceipt)[0]
        forged = replace(
            receipt,
            digest="",
            execution_policy_digest=digest("substituted-execution-policy"),
            executor_authority_digest=digest("substituted-executor"),
            tool_and_model_policy_digest=digest("substituted-tool-policy"),
        ).with_digest()
        persist_campaign_record(self.workspace, forged)
        with self.assertRaisesRegex(
            CampaignRunnerError, "multiple repository-withheld receipt"
        ):
            runner.resume(prepared)

    def test_repository_withheld_attempt_substitution_fails_replay(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        (
            _execution_policy,
            executor,
            command,
            loaded,
            profile_registry,
            run_policy,
            action,
        ) = self.production_definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(
            runner, loaded, run_policy, (command,), (action,)
        )
        runner.run(prepared)
        receipt = campaign_records(self.workspace, ProducerIsolationReceipt)[0]
        persist_campaign_record(
            self.workspace,
            replace(
                receipt,
                digest="",
                attempt_id="substituted-attempt",
            ).with_digest(),
        )
        with self.assertRaisesRegex(
            CampaignRunnerError,
            "repository-withheld receipt belongs to another attempt or policy",
        ):
            runner.resume(prepared)

    def test_production_executor_rejects_every_cap_plus_one(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")

        def execute(
            code: str,
            *,
            stdout: int = 64,
            stderr: int = 64,
            per_file: int = 64,
            aggregate: int = 64,
            entries: int = 8,
        ) -> ExecutionResult:
            temporary = tempfile.TemporaryDirectory(prefix="bounded-executor-")
            self.addCleanup(temporary.cleanup)
            root = Path(temporary.name)
            working = root / "work"
            output = root / "output"
            working.mkdir()
            output.mkdir()
            request = ExecutionRequest(
                attempt_id="bounded-cap-test",
                node_spec_digest=digest("bounded-cap-node"),
                command=("python3", "-c", code),
                input_paths=(),
                output_directory=output,
                working_directory=working,
                timeout_seconds=5,
                memory_bytes=256 * 1024 * 1024,
                process_limit=1,
                network_policy="disabled",
            )
            return BoundedLocalCampaignExecutor(
                max_stdout_bytes=stdout,
                max_stderr_bytes=stderr,
                max_output_file_bytes=per_file,
                max_aggregate_output_bytes=aggregate,
                max_output_entries=entries,
            ).execute(request)

        cases = (
            (
                "stdout",
                "import os; os.write(1, b'x' * 9)",
                {"stdout": 8},
                "invalid_output",
            ),
            (
                "stderr",
                "import os; os.write(2, b'x' * 9)",
                {"stderr": 8},
                "invalid_output",
            ),
            (
                "file",
                "import os,pathlib; pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], "
                "'x').write_bytes(b'x' * 9)",
                {"per_file": 8, "aggregate": 8},
                None,
            ),
            (
                "aggregate",
                "import os,pathlib; p=pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR']); "
                "(p/'a').write_bytes(b'x'*6); (p/'b').write_bytes(b'x'*6)",
                {"per_file": 10, "aggregate": 11},
                "invalid_output",
            ),
            (
                "entries",
                "import os,pathlib; p=pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR']); "
                "(p/'a').mkdir(); (p/'b').mkdir(); (p/'c').mkdir()",
                {"entries": 2},
                "invalid_output",
            ),
        )
        for name, code, limits, expected_status in cases:
            with self.subTest(name=name):
                result = execute(code, **limits)
                self.assertNotEqual(result.exit_status, "succeeded")
                if expected_status is not None:
                    self.assertEqual(result.exit_status, expected_status)
                self.assertLessEqual(len(result.stdout), limits.get("stdout", 64))
                self.assertLessEqual(len(result.stderr), limits.get("stderr", 64))
                self.assertLessEqual(
                    sum(path.stat().st_size for path in result.output_paths),
                    limits.get("aggregate", 64),
                )

    def test_production_executor_rejects_instance_authority_mutation(self) -> None:
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=64,
            max_stderr_bytes=64,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=64,
            max_output_entries=4,
        )
        executor._system_read_paths = (*executor._system_read_paths, Path("/tmp"))
        with self.assertRaisesRegex(IsolationError, "authority drifted"):
            executor.require_sealed_configuration()

    def test_production_executor_withholds_framework_witness_sources(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=256,
            max_stderr_bytes=256,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=64,
            max_output_entries=2,
        )
        framework_source = Path(__file__).resolve().parents[1] / "src"
        witness_source = framework_source / "proofgraph_spiders" / "calibration.py"
        package_proof = (
            Path(__file__).resolve().parents[1]
            / "problems/graph_c5_calibration/reproduction/Verification.lean"
        )
        withheld_paths = (witness_source, package_proof)
        self.assertTrue(all(path.is_file() for path in withheld_paths))
        self.assertNotIn(framework_source.resolve(), executor._system_read_paths)
        producer = (
            "import importlib,os,pathlib; leaked=False; "
            f"paths={tuple(str(path) for path in withheld_paths)!r}; "
            "\nfor raw in paths:\n"
            " try: pathlib.Path(raw).read_bytes(); leaked=True\n"
            " except (FileNotFoundError,PermissionError): pass\n"
            "try:\n importlib.import_module('proofgraph_spiders.calibration'); leaked=True\n"
            "except (ImportError,PermissionError): pass\n"
            "if leaked: raise SystemExit(71)\n"
            "pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'],'isolated').write_bytes(b'ok')"
        )
        with tempfile.TemporaryDirectory(prefix="bounded-witness-isolation-") as root:
            working = Path(root) / "work"
            output = Path(root) / "output"
            working.mkdir()
            output.mkdir()
            result = executor.execute(
                ExecutionRequest(
                    attempt_id="witness-isolation",
                    node_spec_digest=digest("witness-isolation-node"),
                    command=("python3", "-c", producer),
                    input_paths=(),
                    output_directory=output,
                    working_directory=working,
                    timeout_seconds=5,
                    memory_bytes=256 * 1024 * 1024,
                    process_limit=1,
                    network_policy="disabled",
                )
            )
        self.assertEqual(result.exit_status, "succeeded", result.stderr)
        self.assertEqual(tuple(path.name for path in result.output_paths), ("isolated",))

    def test_production_executor_denies_network_and_process_creation(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=256,
            max_stderr_bytes=4096,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=64,
            max_output_entries=2,
        )
        for label, producer in (
            ("network", "import socket; socket.socket()"),
            (
                "process",
                "import subprocess; subprocess.run(['/bin/true'], check=True)",
            ),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory(
                prefix=f"bounded-{label}-isolation-"
            ) as root:
                working = Path(root) / "work"
                output = Path(root) / "output"
                working.mkdir()
                output.mkdir()
                result = executor.execute(
                    ExecutionRequest(
                        attempt_id=f"{label}-isolation",
                        node_spec_digest=digest(f"{label}-isolation-node"),
                        command=("python3", "-c", producer),
                        input_paths=(),
                        output_directory=output,
                        working_directory=working,
                        timeout_seconds=5,
                        memory_bytes=256 * 1024 * 1024,
                        process_limit=1,
                        network_policy="disabled",
                    )
                )
                self.assertEqual(result.exit_status, "failed")
                self.assertNotEqual(result.exit_code, 0)
                self.assertEqual(result.output_paths, ())

    def test_production_executor_ambient_runtime_is_not_content_frozen(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")
        executor = BoundedLocalCampaignExecutor(
            max_stdout_bytes=256,
            max_stderr_bytes=256,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=64,
            max_output_entries=2,
        )
        runtime_file = Path(json.__file__).resolve(strict=True)
        self.assertTrue(
            any(
                runtime_file == root or root in runtime_file.parents
                for root in executor._system_read_paths
            )
        )
        producer = (
            "import os,pathlib; "
            f"payload=pathlib.Path({str(runtime_file)!r}).read_bytes(); "
            "pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], "
            "'runtime-readable').write_bytes(str(len(payload)).encode())"
        )
        with tempfile.TemporaryDirectory(prefix="bounded-runtime-read-") as root:
            working = Path(root) / "work"
            output = Path(root) / "output"
            working.mkdir()
            output.mkdir()
            result = executor.execute(
                ExecutionRequest(
                    attempt_id="runtime-read",
                    node_spec_digest=digest("runtime-read-node"),
                    command=("python3", "-c", producer),
                    input_paths=(),
                    output_directory=output,
                    working_directory=working,
                    timeout_seconds=5,
                    memory_bytes=256 * 1024 * 1024,
                    process_limit=1,
                    network_policy="disabled",
                )
            )
            observed_payload = result.output_paths[0].read_bytes()
        self.assertEqual(result.exit_status, "succeeded", result.stderr)
        self.assertEqual(
            observed_payload,
            str(runtime_file.stat().st_size).encode(),
        )

    def test_bounded_output_walker_rejects_empty_symlink_and_special_entries(self) -> None:
        policy = CampaignExecutionPolicy.production_local(
            max_stdout_bytes=64,
            max_stderr_bytes=64,
            max_output_file_bytes=64,
            max_aggregate_output_bytes=64,
            max_output_entries=8,
        )
        for kind in ("empty_directory", "symlink", "fifo"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                if kind == "empty_directory":
                    (output / "empty").mkdir()
                elif kind == "symlink":
                    (output / "target").write_bytes(b"x")
                    (output / "link").symlink_to("target")
                else:
                    os.mkfifo(output / "pipe")
                with self.assertRaises((IsolationError, OSError)):
                    BoundedLocalCampaignExecutor._bounded_output_paths(output, policy)

    def test_noncanonical_candidate_is_rejected_before_import(self) -> None:
        plan, policy, commands, actions = self.definitions()
        executor = CandidateExecutor(b'{"witness": 7}')
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            leaf_route_evaluator=self.close_route,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        result = runner.run(self.prepare(runner, plan, policy, commands, actions))
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertEqual(
            result.output_bindings[0].diagnostic_class, "artifact_schema"
        )
        self.assertEqual(self.workspace.typed_records(Artifact), (self.statement,))

    def test_candidate_provenance_factory_adds_bounded_lean_metadata(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        calls: list[CandidateProvenanceRequest] = []

        def provenance(request: CandidateProvenanceRequest):
            calls.append(request)
            self.assertEqual(request.payload_digest, sha256_digest(request.payload))
            self.assertEqual(request.decoded_payload, CandidatePayload(7))
            return {
                "lean_validation": {
                    "build_digest": digest("candidate-build"),
                    "specification_hash": digest("candidate-specification"),
                    "theorem": "Tests.candidate_7",
                }
            }

        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            candidate_provenance_factory=provenance,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        result = runner.run(prepared)
        artifact = self.workspace.load_typed_record(
            result.output_bindings[0].artifact_digest, expected_type=Artifact
        )
        self.assertEqual(
            artifact.provenance["lean_validation"]["theorem"],
            "Tests.candidate_7",
        )
        self.assertEqual(
            artifact.provenance["campaign_plan_digest"],
            loaded.campaign_plan.digest,
        )
        runner.resume(prepared)
        self.assertGreaterEqual(len(calls), 3)

    def test_candidate_provenance_rejects_reserved_key_and_raw_exception(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        for name, factory, pattern in (
            (
                "reserved",
                lambda _request: {"campaign_plan_digest": digest("override")},
                "cannot override",
            ),
            (
                "exception",
                lambda _request: (_ for _ in ()).throw(RuntimeError("boom")),
                "factory failed: RuntimeError: boom",
            ),
        ):
            with self.subTest(name=name):
                # A separate workspace fixture is required after the first
                # terminal attempt, so exercise the factory boundary directly
                # for the collision and reserve the runner path for exceptions.
                if name == "reserved":
                    with self.assertRaisesRegex(CampaignRunnerError, pattern):
                        _canonical_candidate_provenance(factory(None))
                    continue
                runner = CampaignRunner(
                    self.workspace,
                    executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
                    domain_registry=self.domain_registry,
                    profile_registry=self.profile_registry,
                    telemetry_factory=self.telemetry,
                    candidate_provenance_factory=factory,
                    timestamp_factory=lambda: "2026-08-10T00:00:02Z",
                )
                with self.assertRaisesRegex(CampaignRunnerError, pattern):
                    runner.run(
                        self.prepare(runner, loaded, policy, commands, actions)
                    )

    def test_candidate_provenance_caps_depth_and_type_fail_closed(self) -> None:
        with self.assertRaisesRegex(CampaignRunnerError, "node cap"):
            _canonical_candidate_provenance(
                {"values": tuple(range(1025))}
            )
        nested: object = "leaf"
        for _ in range(14):
            nested = {"child": nested}
        with self.assertRaisesRegex(CampaignRunnerError, "depth cap"):
            _canonical_candidate_provenance({"nested": nested})
        with self.assertRaisesRegex(CampaignRunnerError, "non-JSON"):
            _canonical_candidate_provenance({"bad": object()})

    def test_candidate_provenance_nondeterminism_fails_before_reimport(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        calls = 0

        def provenance(_request: CandidateProvenanceRequest):
            nonlocal calls
            calls += 1
            return {"candidate_round": 1 if calls <= 2 else 2}

        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            candidate_provenance_factory=provenance,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        result = runner.run(prepared)
        original_imports = self.workspace.derive_attempt_state(
            result.attempt_ids[0]
        ).imported_artifact_digests
        with self.assertRaisesRegex(CampaignRunnerError, "rederive identically"):
            runner.resume(prepared)
        self.assertEqual(
            self.workspace.derive_attempt_state(
                result.attempt_ids[0]
            ).imported_artifact_digests,
            original_imports,
        )

    def test_candidate_provenance_context_mutation_fails_closed(self) -> None:
        loaded, policy, commands, actions = self.definitions()

        def mutate_prepared(request: CandidateProvenanceRequest):
            object.__setattr__(
                request.prepared, "campaign_plan_digest", digest("mutated-plan")
            )
            return {"metadata": "mutated"}

        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            candidate_provenance_factory=mutate_prepared,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        with self.assertRaisesRegex(CampaignRunnerError, "plan binding differs"):
            runner.run(prepared)

    def test_persisted_fabricated_closure_cannot_confer_authority(self) -> None:
        plan, policy, commands, actions = self.definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            leaf_route_evaluator=self.fabricated_closure_only,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        with self.assertRaisesRegex(CampaignRunnerError, "LeafRouteEvaluation"):
            runner.run(self.prepare(runner, plan, policy, commands, actions))
        self.assertEqual(
            campaign_records(self.workspace, AttemptOutputBinding), ()
        )

    def test_resume_finishes_an_interrupted_durable_decision(self) -> None:
        plan, policy, commands, actions = self.definitions()
        executor = CandidateExecutor(CandidatePayload(7).to_bytes())
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            leaf_route_evaluator=self.close_route,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, plan, policy, commands, actions)
        action = actions[0]
        command = commands[0]
        attempt_id = (
            f"campaign-{self.campaign.digest[7:19]}-"
            f"0000-{action.action_digest[7:19]}"
        )
        decision = CampaignSchedulingDecision(
            campaign_plan_digest=plan.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            run_policy_digest=policy.digest,
            attempt_ordinal=0,
            attempt_id=attempt_id,
            candidate_action_digests=(action.action_digest,),
            selected_action_digest=action.action_digest,
            selection_probability=1,
            scheduled_at="2026-08-10T00:00:02Z",
        ).with_digest()
        persist_campaign_record(self.workspace, decision)
        self.workspace.schedule_attempt(
            attempt_id=attempt_id,
            campaign_id=self.campaign.campaign_id,
            campaign_activation_digest=self.activation.digest,
            node_spec=command.node_spec,
            configuration={
                "campaign_plan_digest": plan.campaign_plan.digest,
                "command": list(command.argv),
                "command_spec_digest": command.digest,
                "selected_action_digest": action.action_digest,
            },
            environment={},
            scheduled_at=decision.scheduled_at,
        )
        self.workspace.begin_attempt(attempt_id)

        result = runner.resume(prepared)
        self.assertIs(result.status, ClaimStatus.DISPROVED)
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            self.workspace.derive_attempt_state(attempt_id).recovery_count, 1
        )

    def test_ambient_runtime_cache_cannot_bypass_output_role_binding(self) -> None:
        plan, policy, commands, actions = self.definitions(
            max_attempts=2, max_retries=1
        )
        executor = CandidateExecutor(CandidatePayload(7).to_bytes())
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, plan, policy, commands, actions)
        result = runner.run(prepared)
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.stop_reason, "attempt_budget_exhausted")
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            tuple(binding.diagnostic_class for binding in result.output_bindings),
            ("unresolved", "cache_output_role"),
        )

    def test_terminal_attempt_without_receipt_is_not_role_recoverable(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        executor = CandidateExecutor(CandidatePayload(7).to_bytes())
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        action = actions[0]
        command = commands[0]
        attempt_id = (
            f"campaign-{self.campaign.digest[7:19]}-"
            f"0000-{action.action_digest[7:19]}"
        )
        decision = CampaignSchedulingDecision(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            run_policy_digest=policy.digest,
            attempt_ordinal=0,
            attempt_id=attempt_id,
            candidate_action_digests=(action.action_digest,),
            selected_action_digest=action.action_digest,
            selection_probability=1,
            scheduled_at="2026-08-10T00:00:02Z",
        ).with_digest()
        persist_campaign_record(self.workspace, decision)
        self.workspace.schedule_attempt(
            attempt_id=attempt_id,
            campaign_id=self.campaign.campaign_id,
            campaign_activation_digest=self.activation.digest,
            node_spec=command.node_spec,
            configuration={
                "campaign_plan_digest": loaded.campaign_plan.digest,
                "command": list(command.argv),
                "command_spec_digest": command.digest,
                "selected_action_digest": action.action_digest,
            },
            environment={},
            scheduled_at=decision.scheduled_at,
        )
        telemetry = self.telemetry(
            CampaignTelemetryRequest(
                prepared=prepared,
                action=action,
                decision=decision,
                attempts_used_before=0,
                attempts_remaining_after=0,
            )
        )
        self.workspace.run_attempt(attempt_id, executor, telemetry)
        self.assertEqual(
            campaign_records(self.workspace, CampaignExecutionReceipt), ()
        )
        with self.assertRaisesRegex(
            CampaignRunnerError, "without one durable execution receipt"
        ):
            runner.resume(prepared)

    def test_prepare_requires_exact_execution_ready_loaded_package(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
        )

        with self.assertRaisesRegex(CampaignRunnerError, "LoadedCampaignPackage"):
            self.prepare(
                runner,
                loaded.campaign_plan,  # type: ignore[arg-type]
                policy,
                commands,
                actions,
            )

        unapproved = replace(
            loaded,
            approval=None,
            preflight=None,
            activation=None,
            approved=False,
            execution_ready=False,
        )
        with self.assertRaisesRegex(CampaignRunnerError, "lacks approval"):
            self.prepare(runner, unapproved, policy, commands, actions)

        no_preflight = replace(
            loaded,
            preflight=None,
            activation=None,
            execution_ready=False,
        )
        with self.assertRaisesRegex(CampaignRunnerError, "lacks approval"):
            self.prepare(runner, no_preflight, policy, commands, actions)

    def test_prepare_reverifies_exact_plan_and_v2_activation(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
        )
        assert loaded.activation is not None

        wrong_activation = replace(
            loaded.activation,
            digest="",
            campaign_plan_digest=digest("different-plan"),
        ).with_digest()
        with self.assertRaisesRegex(CampaignRunnerError, "reverification"):
            self.prepare(
                runner,
                replace(loaded, activation=wrong_activation),
                policy,
                commands,
                actions,
            )

        wrong_plan = replace(
            loaded.campaign_plan,
            digest="",
            campaign_id="different-campaign",
        ).with_digest()
        with self.assertRaisesRegex(CampaignRunnerError, "reverification"):
            self.prepare(
                runner,
                replace(loaded, campaign_plan=wrong_plan),
                policy,
                commands,
                actions,
            )

    def test_prepare_rejects_a_different_legacy_activation_bridge(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        other_campaign = replace(
            self.campaign,
            digest="",
            campaign_id="other-campaign",
        ).with_digest()
        self.workspace.persist_typed_record(other_campaign)
        other_activation = self.workspace.activate_campaign(
            campaign_spec_digest=other_campaign.digest,
            problem_manifest_digest=self.activation.problem_manifest_digest,
            semantic_approval_digest=self.legacy_approval.digest,
            policy_comparison_digest=self.policy_comparison.digest,
            activated_at="2026-08-10T00:00:01Z",
        )
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
        )

        with self.assertRaisesRegex(CampaignRunnerError, "CampaignPlan.campaign_id"):
            runner.prepare(
                loaded_package=loaded,
                campaign_activation_digest=other_activation.digest,
                root_claim_digest=self.root_claim.claim_digest,
                run_policy=policy,
                command_specs=commands,
                actions=actions,
            )

    def test_resume_rejects_forged_binding_without_decision_or_attempt(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            leaf_route_evaluator=self.close_route,
            timestamp_factory=lambda: "2026-08-10T00:00:02Z",
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        fabricated = ClosureRecord(
            claim_digest=self.root_claim.claim_digest,
            logical_scope=self.scope,
            acceptance_policy_digest=self.policy.digest,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=digest("forged-edge"),
            dependency_closure_digest=digest("forged-dependency"),
            closure_validator_digest=digest("closure-validator"),
            validation_record_digests=(),
            coverage_validation_record_digests=(),
            audit_record_digests=(),
            reproduction_record_digests=(),
            timestamp="2026-08-10T00:00:02Z",
        ).with_digest()
        self.workspace.persist_typed_record(fabricated)
        forged = AttemptOutputBinding(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            attempt_id="forged-attempt",
            action_digest=actions[0].action_digest,
            execution_receipt_digest=digest("forged-execution-receipt"),
            output_role=commands[0].outputs[0].role,
            source_path=commands[0].outputs[0].relative_path,
            artifact_kind=commands[0].outputs[0].artifact_kind,
            disposition="imported",
            diagnostic_class="eligible",
            quarantined_payload_digest=digest("forged-payload"),
            artifact_digest=digest("forged-artifact"),
            edge_digest=digest("forged-edge"),
            dependency_closure_digest=digest("forged-dependency"),
            closure_record_digest=fabricated.digest,
            bound_at="2026-08-10T00:00:02Z",
        ).with_digest()
        persist_campaign_record(self.workspace, forged)

        with self.assertRaisesRegex(CampaignRunnerError, "scheduling decision"):
            runner.resume(prepared)

    def test_run_reverifies_prepared_package_gate(self) -> None:
        loaded, policy, commands, actions = self.definitions()
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        weakened = replace(
            prepared,
            loaded_package=replace(
                prepared.loaded_package,
                unverified_test_ready=False,
            ),
        )
        with self.assertRaisesRegex(CampaignRunnerError, "test-only runner opt-in"):
            runner.run(weakened)

    def test_resume_replays_seeded_decision_deterministically(self) -> None:
        loaded, policy, commands, actions = self.definitions(
            strategies=("alpha", "beta")
        )
        runner = CampaignRunner(
            self.workspace,
            executor=CandidateExecutor(CandidatePayload(7).to_bytes()),
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        selected = min(actions, key=lambda item: item.information_gain)
        forged = CampaignSchedulingDecision(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            run_policy_digest=policy.digest,
            attempt_ordinal=0,
            attempt_id=(
                f"campaign-{self.campaign.digest[7:19]}-"
                f"0000-{selected.action_digest[7:19]}"
            ),
            candidate_action_digests=tuple(
                item.action_digest for item in actions
            ),
            selected_action_digest=selected.action_digest,
            selection_probability=1,
            scheduled_at="2026-08-10T00:00:02Z",
        ).with_digest()
        persist_campaign_record(self.workspace, forged)

        with self.assertRaisesRegex(CampaignRunnerError, "deterministic replay"):
            runner.resume(prepared)

    def test_resume_rejects_preseeded_decisions_beyond_attempt_budget(self) -> None:
        loaded, policy, commands, actions = self.definitions(
            strategies=("alpha", "beta"), max_attempts=1
        )
        executor = CandidateExecutor(CandidatePayload(7).to_bytes())
        runner = CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
        )
        prepared = self.prepare(runner, loaded, policy, commands, actions)
        ordered = tuple(
            sorted(
                actions,
                key=lambda item: (-item.scheduler_action().priority, item.action_digest),
            )
        )
        first = ordered[0]
        second = ordered[1]
        first_decision = CampaignSchedulingDecision(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            run_policy_digest=policy.digest,
            attempt_ordinal=0,
            attempt_id=(
                f"campaign-{self.campaign.digest[7:19]}-"
                f"0000-{first.action_digest[7:19]}"
            ),
            candidate_action_digests=tuple(
                item.action_digest for item in ordered
            ),
            selected_action_digest=first.action_digest,
            selection_probability=1,
            scheduled_at="2026-08-10T00:00:02Z",
        ).with_digest()
        second_decision = CampaignSchedulingDecision(
            campaign_plan_digest=loaded.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            run_policy_digest=policy.digest,
            attempt_ordinal=1,
            attempt_id=(
                f"campaign-{self.campaign.digest[7:19]}-"
                f"0001-{second.action_digest[7:19]}"
            ),
            candidate_action_digests=(second.action_digest,),
            selected_action_digest=second.action_digest,
            selection_probability=1,
            scheduled_at="2026-08-10T00:00:02Z",
        ).with_digest()
        persist_campaign_record(self.workspace, first_decision)
        persist_campaign_record(self.workspace, second_decision)

        with self.assertRaisesRegex(CampaignRunnerError, "attempt budget"):
            runner.resume(prepared)
        self.assertEqual(executor.calls, 0)


if __name__ == "__main__":
    unittest.main()
