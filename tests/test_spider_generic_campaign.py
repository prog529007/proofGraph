from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tempfile
import unittest

from proofgraph.campaign import (
    CampaignCandidateAction,
    CampaignRunPolicy,
    CampaignRunner,
    CampaignTelemetryRequest,
    LeafRouteEvaluation,
    LeafRouteRequest,
    NodeCommandSpec,
    NodeOutputSpec,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.closure import ClosureRepository
from proofgraph.domain_registry import DomainPackRegistry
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
    AuditRecord,
    AuditStatus,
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
from proofgraph.observation import CampaignObserver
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
from proofgraph.policy import compare_acceptance_policies
from proofgraph.reproduction import ReproductionExecutionSnapshot
from proofgraph.runtime import RuntimeWorkspace, TelemetryContext
from proofgraph_spiders.discovery_domain import (
    DOMAIN_PACK_AND_VERSION,
    GRACEFUL_LABELING_ARTIFACT_KIND,
    canonical_instance_scope,
    spider_discovery_domain_registration,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate, SixArmSpiderInstance
from proofgraph_spiders.search import SpiderSearchStatus, search_graceful_spider


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


@dataclass
class SpiderSearchExecutor:
    """Untrusted test producer that receives no witness from the harness."""

    instance: SixArmSpiderInstance
    node_limit: int
    calls: int = 0

    interface_version = "tests.spider-search-executor/1"
    isolation_backend = "tests/untrusted-in-process/1"
    unverified_test_executor = True

    @classmethod
    def authority_digest(cls):
        return digest("tests.spider-search-executor authority")

    def resolved_executable_identity(self, executable: str):
        if executable != "spider-search-generator":
            raise ValueError("unknown executable")
        return Path("/tests/spider-search-generator"), digest(
            "spider-search-generator"
        )

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.calls += 1
        found = search_graceful_spider(self.instance, node_limit=self.node_limit)
        if found.status is not SpiderSearchStatus.FOUND:
            return ExecutionResult(
                exit_code=2,
                exit_status="failed",
                stdout=b"",
                stderr=canonical_json_bytes(
                    {
                        "nodes_visited": found.nodes_visited,
                        "schema_version": 1,
                        "status": found.status.value,
                    }
                ),
                wall_time_seconds=0.01,
                timed_out=False,
                peak_memory_bytes=1024,
                isolation_backend="tests/untrusted-in-process/1",
                output_paths=(),
            )
        assert found.certificate is not None
        output = request.output_directory / "candidate.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(found.certificate.to_bytes())
        return ExecutionResult(
            exit_code=0,
            exit_status="succeeded",
            stdout=b"",
            stderr=b"",
            wall_time_seconds=0.01,
            timed_out=False,
            peak_memory_bytes=1024,
            isolation_backend="tests/untrusted-in-process/1",
            output_paths=(output,),
        )


class SpiderGenericCampaignTests(unittest.TestCase):
    timestamp = "2026-08-13T00:00:04Z"

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-spider-pilot-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace = RuntimeWorkspace(
            self.root / "workspace", timestamp_factory=lambda: self.timestamp
        )
        self.addCleanup(self.workspace.close)
        self.instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))

        self.registry_record = ValidatorRegistry(
            validator_entries=(
                ValidatorEntry(
                    capability="core.audit.dependency",
                    validator_digest=digest("spider-dependency-auditor"),
                    implementation_digest=digest("spider-auditor-implementation"),
                    toolchain_digest=digest("spider-audit-toolchain"),
                    supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
                ),
                ValidatorEntry(
                    capability="core.closure.validate",
                    validator_digest=digest("spider-closure-validator"),
                    implementation_digest=digest("spider-closure-implementation"),
                    toolchain_digest=digest("spider-closure-toolchain"),
                    supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
                ),
            ),
            reproducer_entries=(),
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="spider-discovery-calibration-v1",
            validator_registry_digest=self.registry_record.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(
                ArtifactValidationRequirement(
                    artifact_kind="core/FormalStatement@1",
                    required_capabilities=(),
                ),
                ArtifactValidationRequirement(
                    artifact_kind=GRACEFUL_LABELING_ARTIFACT_KIND,
                    required_capabilities=(),
                ),
            ),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.32.2",
            mathlib_revision="calibration-only",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        domain_registration = spider_discovery_domain_registration()
        self.domain_registry = DomainPackRegistry((domain_registration,))
        self.domain_registration_digest = domain_registration.registration_digest
        self.reviewed_command = self._command_spec()
        self._build_semantic_package()
        self._build_runtime_graph()

    @staticmethod
    def _command_spec() -> NodeCommandSpec:
        node = NodeSpec(
            id="spider-dfs",
            version="1",
            implementation_digest=digest("spider-search-implementation"),
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            input_types=(),
            output_types=(GRACEFUL_LABELING_ARTIFACT_KIND,),
            deterministic=True,
            resource_limits={
                "wall_seconds": 5,
                "memory_bytes": 128 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
            required_validation_capabilities=(),
            retry_policy={"max_attempts": 1},
            toolchain_digest=digest("spider-search-toolchain"),
        )
        return NodeCommandSpec(
            strategy_id="spider.dfs",
            node_spec=node,
            executable_digest=digest("spider-search-generator"),
            argv=("spider-search-generator",),
            environment={},
            outputs=(
                NodeOutputSpec(
                    role="graceful_labeling",
                    artifact_kind=GRACEFUL_LABELING_ARTIFACT_KIND,
                    relative_path="candidate.json",
                    media_type="application/json",
                ),
            ),
        ).with_digest()

    def _build_semantic_package(self) -> None:
        source = self.root / "source"
        source.mkdir()
        statement = b"The six-arm spider S(2,2,2,2,2,2) is graceful.\n"
        executable = b"# Semantics are exercised by the registered spider pack.\n"
        lean = b"def s2x6GracefulTarget : Prop := True\n"
        counterexample = canonical_json_bytes(
            {"exact_negation": "not graceful", "schema_version": 1}
        )
        sanity = canonical_json_bytes(
            {
                "negative": [{"labels": []}],
                "positive": [{"arm_lengths": [2, 2, 2, 2, 2, 2]}],
                "schema_version": 1,
            }
        )
        parameters = {
            "target_region": {"arm_lengths": [2, 2, 2, 2, 2, 2]},
            "variables": [{"name": "labeling", "type": "Permutation"}],
        }
        self.semantic_fingerprint = compute_semantic_fingerprint(
            source_snapshot_bytes=statement,
            executable_model_bytes=executable,
            lean_spec_bytes=lean,
            parameters=parameters,
            formal_module="ProofGraphSpiderPilot",
            formal_theorem="s2x6GracefulTarget",
            executable_model_path="model.py",
            lean_model_path="Spec.lean",
            symmetries=(),
            counterexample_schema_bytes=counterexample,
            sanity_suite_bytes=sanity,
        )
        self.manifest = ProblemManifest(
            id="proofgraph.spiders.calibration.s2x6-discovery",
            version="1.0.0",
            source={
                "citation": "controlled witness-withheld calibration",
                "open_status_checked_at": "2026-08-13",
                "statement_snapshot": "statement.md",
            },
            parameters=parameters,
            formal_target={
                "module": "ProofGraphSpiderPilot",
                "theorem": "s2x6GracefulTarget",
                "specification_hash": self.semantic_fingerprint,
            },
            acceptance_policy_digest=self.policy.digest,
            models={"executable": "model.py", "lean": "Spec.lean"},
            symmetries=(),
        )
        files = {
            "Spec.lean": lean,
            "acceptance_policy.yaml": canonical_json_bytes(self.policy.to_dict()),
            "counterexample.schema.json": counterexample,
            "literature.md": b"Controlled calibration; no discovery claim.\n",
            "model.py": executable,
            "problem.yaml": canonical_json_bytes(self.manifest.to_dict()),
            "sanity/examples.json": sanity,
            "statement.md": statement,
            "validator_registry.yaml": canonical_json_bytes(
                self.registry_record.to_dict()
            ),
        }
        for relative, payload in files.items():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)

        self.profile = ProblemProfile(
            profile_id="spiders.s2x6-discovery",
            profile_version="1",
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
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
                "core/FormalStatement@1",
                GRACEFUL_LABELING_ARTIFACT_KIND,
            ),
            required_validation_capabilities=(),
            strategy_ids=("spider.dfs",),
            strategy_command_bindings=(
                StrategyCommandBinding(
                    strategy_id="spider.dfs",
                    command_spec_digest=self.reviewed_command.digest,
                    expected_edge_kind="verified_by",
                ),
            ),
            execution_policy=CampaignExecutionPolicy.unverified_test(
                executor_authority_digest=SpiderSearchExecutor.authority_digest(),
                executor_interface_version=SpiderSearchExecutor.interface_version,
                isolation_backend=SpiderSearchExecutor.isolation_backend,
                max_stdout_bytes=64 * 1024,
                max_stderr_bytes=64 * 1024,
                max_output_file_bytes=1024 * 1024,
                max_aggregate_output_bytes=1024 * 1024,
                max_output_entries=16,
            ),
            root_claim_kind="existence",
            route_template="leaf-evidence-route-v1",
            implementation_lock_paths=(),
            reproduction_lock_paths=(),
        ).with_digest()

        scope_payload = canonical_instance_scope(self.instance)
        self.scope = ScopeRef(
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            normalized_scope_digest=sha256_digest(self.instance.to_bytes()),
            scope_payload=scope_payload,
        )
        self.statement_payload = statement
        self.statement = Artifact(
            payload_digest=sha256_digest(statement),
            kind="core/FormalStatement@1",
            problem_version=self.manifest.version,
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            logical_scope=self.scope,
            producer_attempt="semantic-lock",
            parent_artifact_digests=(),
            declared_trust_requirements={"calibration_only": True},
            provenance={"source": "witness-withheld pilot"},
            media_type="text/plain",
        ).with_digest()
        self.root_claim = Claim(
            problem_version=self.manifest.version,
            kind="existence",
            statement_artifact_digest=self.statement.artifact_digest,
            logical_scope=self.scope,
        ).with_digest()
        build = build_campaign_package(
            source,
            profile=self.profile,
            campaign_id="spider-s2x6-witness-withheld",
            campaign_version="1.0.0",
            root_claim={"claim_digest": self.root_claim.claim_digest},
            budget=CampaignBudget(
                max_attempts=1,
                max_wall_time_seconds=30,
                max_retries_per_action=0,
            ),
            stop_policy=CampaignStopPolicy(stop_on_first_eligible_route=True),
            requested_by="test-only calibration coordinator",
            requested_at="2026-08-13T00:00:00Z",
        )
        published = publish_campaign_package(build, self.root / "published")
        approval = SemanticReviewApproval(
            semantic_review_request_digest=build.semantic_review_request.digest,
            problem_id=build.campaign_plan.problem_id,
            problem_version=build.campaign_plan.problem_version,
            campaign_plan_digest=build.campaign_plan.digest,
            problem_profile_digest=self.profile.digest,
            package_lock_root_digest=build.package_lock_root.digest,
            execution_policy_digest=self.profile.execution_policy.digest,
            executor_authority_digest=(
                self.profile.execution_policy.executor_authority_digest
            ),
            approved_by="test-only external reviewer",
            approved_at="2026-08-13T00:00:01Z",
        ).with_digest()
        checks = {
            "acceptance_policy": self.policy.digest,
            "campaign_plan": build.campaign_plan.digest,
            "execution_policy": self.profile.execution_policy.digest,
            "executor_authority": (
                self.profile.execution_policy.executor_authority_digest
            ),
            "package_lock_root": build.package_lock_root.digest,
            "problem_profile": self.profile.digest,
            "semantic_fingerprint": self.semantic_fingerprint,
            "validator_registry": self.registry_record.digest,
        }
        preflight = CampaignPreflightReceipt(
            campaign_id=build.campaign_plan.campaign_id,
            campaign_plan_digest=build.campaign_plan.digest,
            problem_profile_digest=self.profile.digest,
            package_lock_root_digest=build.package_lock_root.digest,
            semantic_review_approval_digest=approval.digest,
            execution_policy_digest=self.profile.execution_policy.digest,
            executor_authority_digest=(
                self.profile.execution_policy.executor_authority_digest
            ),
            checks=tuple(
                PreflightCheck(name=name, subject_digest=value, passed=True)
                for name, value in sorted(checks.items())
            ),
            passed=True,
            checked_at="2026-08-13T00:00:02Z",
        ).with_digest()
        activation_v2 = CampaignActivationRecordV2(
            campaign_id=build.campaign_plan.campaign_id,
            campaign_plan_digest=build.campaign_plan.digest,
            problem_profile_digest=self.profile.digest,
            package_lock_root_digest=build.package_lock_root.digest,
            semantic_review_request_digest=build.semantic_review_request.digest,
            semantic_review_approval_digest=approval.digest,
            semantic_fingerprint=self.semantic_fingerprint,
            problem_manifest_digest=build.campaign_plan.problem_manifest_digest,
            acceptance_policy_digest=self.policy.digest,
            validator_registry_digest=self.registry_record.digest,
            preflight_receipt_digest=preflight.digest,
            execution_policy_digest=self.profile.execution_policy.digest,
            executor_authority_digest=(
                self.profile.execution_policy.executor_authority_digest
            ),
            activated_at="2026-08-13T00:00:03Z",
        ).with_digest()
        self.profile_registry = ProblemProfileRegistry((self.profile,)).freeze()
        self.loaded_package = load_campaign_package(
            published,
            registry=self.profile_registry,
            approval=approval,
            preflight=preflight,
            activation=activation_v2,
        )

    def _build_runtime_graph(self) -> None:
        legacy_approval = SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id=self.manifest.id,
            problem_version=self.manifest.version,
            semantic_fingerprint=self.semantic_fingerprint,
            acceptance_policy_digest=self.policy.digest,
            validator_registry_digest=self.registry_record.digest,
            approved_by="test-only compatibility bridge",
            approved_at="2026-08-13T00:00:01Z",
        ).with_digest()
        self.campaign = CampaignSpec(
            campaign_id=self.loaded_package.campaign_plan.campaign_id,
            version=self.loaded_package.campaign_plan.version,
            problem_version=self.manifest.version,
            root_claim={"claim_digest": self.root_claim.claim_digest},
            knowledge_snapshot={"semantic_fingerprint": self.semantic_fingerprint},
            budget={"attempts": 1},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=self.policy.digest,
            tool_and_model_policy={"models": []},
            network_policy={"mode": "forbidden"},
            human_approval_policy={"approval_digest": legacy_approval.digest},
            publication_policy={"release": False},
        ).with_digest()
        comparison = compare_acceptance_policies(self.policy, self.policy)
        self.workspace.persist_typed_record(self.registry_record)
        self.workspace.persist_typed_record(self.policy)
        manifest_digest = self.workspace.persist_typed_record(self.manifest)
        self.workspace.persist_typed_record(legacy_approval)
        self.workspace.storage.put_bytes(self.statement_payload)
        self.workspace.persist_typed_record(self.statement)
        self.workspace.persist_typed_record(self.root_claim)
        self.workspace.persist_typed_record(self.campaign)
        self.workspace.persist_typed_record(comparison)
        self.activation = self.workspace.activate_campaign(
            campaign_spec_digest=self.campaign.digest,
            problem_manifest_digest=manifest_digest,
            semantic_approval_digest=legacy_approval.digest,
            policy_comparison_digest=comparison.digest,
            activated_at="2026-08-13T00:00:03Z",
        )

    def definitions(self):
        run_policy = CampaignRunPolicy(
            max_attempts=1,
            max_wall_seconds=30,
            max_retries_per_action=0,
            stop_on_eligible_route=True,
            allowed_edge_kinds=("verified_by",),
        ).with_digest()
        command = self.reviewed_command
        action = CampaignCandidateAction(
            campaign_plan_digest=self.loaded_package.campaign_plan.digest,
            campaign_spec_digest=self.campaign.digest,
            root_claim_digest=self.root_claim.claim_digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=command.strategy_id,
            expected_edge_kind="verified_by",
            root_leverage=1,
            probability_of_progress=1,
            checkability=1,
            information_gain=1,
            reuse_value=0,
            diversity_bonus=0,
            expected_cost=1,
            correlation_penalty=0,
        ).with_digest()
        return run_policy, (command,), (action,)

    def telemetry(self, request: CampaignTelemetryRequest) -> TelemetryContext:
        return TelemetryContext(
            problem_version=self.manifest.version,
            claim_digest=self.root_claim.claim_digest,
            problem_features={"arm_lengths": list(self.instance.arm_lengths)},
            problem_feature_extractor_digest=digest("spider-problem-features"),
            claim_features={"kind": "existence"},
            claim_feature_extractor_digest=digest("spider-claim-features"),
            representation_ids=(GRACEFUL_LABELING_ARTIFACT_KIND,),
            strategy_id=request.action.strategy_id,
            scheduler_policy_digest=request.prepared.run_policy.digest,
            candidate_action_digests=request.decision.candidate_action_digests,
            selected_action_digest=request.action.action_digest,
            selection_probability=request.decision.selection_probability,
            budget_state_before={"attempts_used": request.attempts_used_before},
            budget_state_after={
                "attempts_remaining": request.attempts_remaining_after
            },
            tool_and_model_versions={"search": "bounded-dfs-v1"},
            validator_digest=digest("spider-local-checkers"),
            random_seed=0,
            diagnostic_class="none",
            diagnostic_classifier_digest=digest("spider-diagnostic"),
            coverage_delta={"candidate": 1},
            reused_artifacts=(),
            human_interventions=(),
            token_cost=0,
            compute_cost=0,
            peak_memory_bytes=1024,
        )

    def close_route(self, request: LeafRouteRequest) -> LeafRouteEvaluation:
        certificate = request.decoded_payload
        self.assertIs(type(certificate), GracefulLabelingCertificate)
        assert isinstance(certificate, GracefulLabelingCertificate)
        primary = verify_graceful_labeling(self.instance, certificate)
        independent = verify_graceful_labeling_independent(
            self.instance, certificate
        )
        self.assertTrue(primary)
        self.assertTrue(independent)
        route = ClosureRouteSubject(
            problem_manifest_digest=self.activation.problem_manifest_digest,
            claim_digest=self.root_claim.claim_digest,
            logical_scope=self.scope,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            acceptance_policy_digest=self.policy.digest,
            closure_validator_digest=digest("spider-closure-validator"),
        ).with_digest()
        audit = AuditRecord(
            subject_digest=request.dependency_closure.digest,
            acceptance_policy_digest=self.policy.digest,
            check_results=(
                {"check": "primary_graceful_labeling", "passed": primary},
                {"check": "independent_graceful_labeling", "passed": independent},
            ),
            findings=(),
            result=AuditStatus.AUDITED,
            auditor_digest=digest("spider-dependency-auditor"),
            toolchain_digest=digest("spider-audit-toolchain"),
            environment_digest=digest("spider-audit-environment"),
            timestamp=self.timestamp,
        ).with_digest()
        closure = ClosureRecord(
            claim_digest=self.root_claim.claim_digest,
            logical_scope=self.scope,
            acceptance_policy_digest=self.policy.digest,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            closure_validator_digest=route.closure_validator_digest,
            validation_record_digests=(),
            coverage_validation_record_digests=(),
            audit_record_digests=(audit.digest,),
            reproduction_record_digests=(),
            timestamp=self.timestamp,
        ).with_digest()
        for value in (route, audit, closure):
            self.workspace.persist_typed_record(value)
        repository = ClosureRepository(
            claims=(self.root_claim,),
            edges=(request.edge,),
            artifacts=(self.statement, request.imported_candidate.artifact),
            dependency_closures=(request.dependency_closure,),
            validations=(),
            audits=(audit,),
            reproductions=(),
            closures=(closure,),
            route_subjects=(route,),
            reproduction_bundles=(),
            problem_manifest=self.manifest,
            problem_manifest_digest=self.activation.problem_manifest_digest,
            validation_execution_resolver=self.workspace.validation_execution_snapshot(),
            reproduction_execution_resolver=ReproductionExecutionSnapshot.from_issuances(
                ()
            ),
            policy=self.policy,
            registry=self.registry_record,
        )
        repository.require_eligible(closure)
        self.authoritative_repository = repository
        return LeafRouteEvaluation(closure=closure, repository=repository)

    def runner(self, executor: SpiderSearchExecutor, *, evaluator=True):
        return CampaignRunner(
            self.workspace,
            executor=executor,
            domain_registry=self.domain_registry,
            profile_registry=self.profile_registry,
            telemetry_factory=self.telemetry,
            leaf_route_evaluator=self.close_route if evaluator else None,
            timestamp_factory=lambda: self.timestamp,
            allow_unverified_test_executor=True,
        )

    def prepare(self, runner: CampaignRunner):
        policy, commands, actions = self.definitions()
        return runner.prepare(
            loaded_package=self.loaded_package,
            campaign_activation_digest=self.activation.digest,
            root_claim_digest=self.root_claim.claim_digest,
            run_policy=policy,
            command_specs=commands,
            actions=actions,
        )

    def test_witness_withheld_discovery_reaches_policy_relative_proved_route(self) -> None:
        executor = SpiderSearchExecutor(self.instance, node_limit=1_000)
        runner = self.runner(executor)
        prepared = self.prepare(runner)
        result = runner.run(prepared)
        self.assertIs(result.status, ClaimStatus.PROVED)
        self.assertEqual(result.stop_reason, "eligible_route")
        self.assertEqual(executor.calls, 1)
        self.assertEqual(result.output_bindings[0].disposition, "imported")
        imported_artifact = self.workspace.load_typed_record(
            result.output_bindings[0].artifact_digest,
            expected_type=Artifact,
        )
        payload = self.workspace.storage.get(imported_artifact.payload_digest)
        discovered = GracefulLabelingCertificate.from_bytes(payload)
        self.assertTrue(verify_graceful_labeling(self.instance, discovered))
        self.assertTrue(
            verify_graceful_labeling_independent(self.instance, discovered)
        )

        # A stored closure alone remains observationally unresolved.  Supplying
        # the exact eligible repository derives the policy-relative truth.
        untrusted_view = CampaignObserver(self.workspace.ledger).snapshot()
        self.assertIs(untrusted_view.claims[0].truth_status, ClaimStatus.UNRESOLVED)
        trusted_view = CampaignObserver(
            self.workspace.ledger,
            closure_repository=self.authoritative_repository,
        ).snapshot()
        self.assertIs(trusted_view.claims[0].truth_status, ClaimStatus.PROVED)
        self.assertEqual(runner.resume(prepared), result)
        self.assertEqual(executor.calls, 1)

    def test_node_limit_is_inconclusive_and_never_becomes_negative_evidence(self) -> None:
        executor = SpiderSearchExecutor(self.instance, node_limit=0)
        runner = self.runner(executor, evaluator=False)
        result = runner.run(self.prepare(runner))
        self.assertIs(result.status, ClaimStatus.UNRESOLVED)
        self.assertEqual(result.output_bindings[0].disposition, "rejected")
        self.assertIsNone(result.closure)
        self.assertEqual(
            tuple(
                artifact
                for artifact in self.workspace.typed_records(Artifact)
                if artifact.kind == GRACEFUL_LABELING_ARTIFACT_KIND
            ),
            (),
        )


if __name__ == "__main__":
    unittest.main()
