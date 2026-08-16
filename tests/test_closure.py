from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.bundle import (  # noqa: E402
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_reproduction_bundle,
    current_platform_constraints,
    verify_bundle,
)
from proofgraph.closure import (  # noqa: E402
    ClosureRepository,
    claim_status,
    require_closure_eligible,
)
from proofgraph.errors import ClosureError  # noqa: E402
from proofgraph.executor import LocalExecutor  # noqa: E402
from proofgraph.graph import ClaimGraph, DependencyClosure  # noqa: E402
from proofgraph.manifest import (  # noqa: E402
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
)
from proofgraph.models import (  # noqa: E402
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
    ValidatorInputBinding,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorStorageClass,
    ValidatorWorkflowSpec,
)
from proofgraph.result_identity import (  # noqa: E402
    ClaimResultIdentity,
    derive_claim_result,
)
from proofgraph.policy import compare_acceptance_policies  # noqa: E402
from proofgraph.reproduction import (  # noqa: E402
    ReproductionExecutionSnapshot,
    ReproductionIssuance,
    run_and_issue_reproduction,
)
from proofgraph.runtime import (  # noqa: E402
    RuntimeWorkspace,
    TelemetryContext,
    ValidationExecutionSnapshot,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode())


ARTIFACT_KINDS = (
    "core/FormalStatement@1",
    "core/ExecutableCertificate@1",
    "core/FormalSoundnessBridge@1",
    "core/CoverageCertificate@1",
)


RESULT_COMMAND = BundleCommand.create(
    level=ReproductionLevel.RESULT_VERIFICATION,
    argv=("python3", "verify.py"),
    executable_digest=LocalExecutor().resolved_executable_identity("python3")[1],
    expected_exit_code=0,
    timeout_seconds=10,
    memory_bytes=268_435_456,
    process_limit=1,
)

ARTIFACT_VALIDATOR_SCRIPT = b"""\
from pathlib import Path
import hashlib
import json
import sys

artifact_bytes = Path(sys.argv[1]).read_bytes()
payload = Path(sys.argv[2]).read_bytes()
artifact = json.loads(artifact_bytes.decode("utf-8"))
actual = "sha256:" + hashlib.sha256(payload).hexdigest()
assert artifact["payload_digest"] == actual
print('{"accepted":true,"schema_version":1}')
"""

RESULT_VERIFIER_SCRIPT = b"print('verified')\n"


def artifact_validator_command_spec() -> ValidatorCommandSpec:
    _python, executable_digest = LocalExecutor().resolved_executable_identity(
        "python3"
    )
    return ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=digest("artifact-validator-stage"),
        stage_toolchain_digest=digest("artifact-toolchain"),
        executable_alias="python3",
        executable_digest=executable_digest,
        argv_template=(
            "python3",
            "{validator_script}",
            "{artifact_envelope}",
            "{artifact_payload}",
        ),
        input_layout={
            "artifact_envelope": "inputs/artifact.json",
            "artifact_payload": "inputs/artifact.payload",
            "validator_script": "bin/validate.py",
        },
        fixed_input_digests={
            "validator_script": sha256_digest(ARTIFACT_VALIDATOR_SCRIPT)
        },
        dynamic_input_roles=("artifact_envelope", "artifact_payload"),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
        expected_exit_code=0,
        environment={},
        resource_limits={
            "timeout_seconds": 5,
            "memory_bytes": 268_435_456,
            "process_limit": 1,
        },
        network_policy={"mode": "disabled"},
    ).with_digest()


def artifact_validator_workflow() -> ValidatorWorkflowSpec:
    command = artifact_validator_command_spec()
    return ValidatorWorkflowSpec(
        validator_digest=digest("artifact-validator"),
        toolchain_digest=digest("artifact-toolchain"),
        command_spec_digests=(command.digest,),
    ).with_digest()


def scope(label: str) -> ScopeRef:
    return ScopeRef(
        domain_pack_and_version="synthetic@1",
        normalized_scope_digest=digest(f"scope:{label}"),
        scope_payload={"name": label},
    )


def policy_and_registry() -> tuple[AcceptancePolicy, ValidatorRegistry]:
    workflow = artifact_validator_workflow()
    registry = ValidatorRegistry(
        validator_entries=(
            ValidatorEntry(
                capability="artifact.validate",
                validator_digest=digest("artifact-validator"),
                implementation_digest=workflow.digest,
                toolchain_digest=digest("artifact-toolchain"),
                supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            ),
            ValidatorEntry(
                capability="core.closure.validate",
                validator_digest=digest("closure-validator"),
                implementation_digest=digest("closure-validator-implementation"),
                toolchain_digest=digest("closure-toolchain"),
                supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            ),
            ValidatorEntry(
                capability="core.audit.dependency",
                validator_digest=digest("dependency-auditor"),
                implementation_digest=digest("dependency-auditor-implementation"),
                toolchain_digest=digest("audit-toolchain"),
                supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            ),
        ),
        reproducer_entries=(
            ReproducerEntry(
                level=ReproductionLevel.RESULT_VERIFICATION,
                runner_digest=digest("result-runner"),
                allowed_command_digests=(RESULT_COMMAND.command_digest,),
                implementation_digest=digest("result-runner-implementation"),
                toolchain_digest=digest("result-toolchain"),
            ),
        ),
    ).with_digest()
    policy = AcceptancePolicy(
        version="1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=("artifact.validate",),
        artifact_validation_requirements=tuple(
            ArtifactValidationRequirement(
                artifact_kind=kind,
                required_capabilities=(),
            )
            for kind in ARTIFACT_KINDS
        ),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="v4.32.2",
        result_verification_required=True,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()
    return policy, registry


def manifest(policy: AcceptancePolicy) -> ProblemManifest:
    return ProblemManifest(
        id="proofgraph.synthetic.closure-test",
        version="synthetic@1",
        source={"statement_snapshot": "statement.md"},
        parameters={"variables": []},
        formal_target={
            "module": "Synthetic",
            "theorem": "Synthetic.target",
            "specification_hash": digest("synthetic-specification"),
        },
        acceptance_policy_digest=policy.digest,
        models={"executable": "model.py", "lean": "Spec.lean"},
        symmetries=(),
    )


def artifact(label: str, kind: str, logical_scope: ScopeRef) -> Artifact:
    return Artifact(
        payload_digest=digest(f"payload:{label}"),
        kind=kind,
        problem_version="synthetic@1",
        domain_pack_and_version="synthetic@1",
        logical_scope=logical_scope,
        producer_attempt=f"attempt:{label}",
        parent_artifact_digests=(),
        declared_trust_requirements={"minimum": "external_checked"},
        provenance={"label": label},
        media_type="application/json",
    ).with_digest()


class ClosureValidationRuntime:
    """Real local execution fixture for all artifact ValidationRecords."""

    def __init__(
        self,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        problem_manifest: ProblemManifest,
    ) -> None:
        self.policy = policy
        self.registry = registry
        self.problem_manifest = problem_manifest
        self._temporary = tempfile.TemporaryDirectory()
        self._attempt = 0
        self._reproduction_attempt = 0
        self._validations: dict[str, ValidationRecord] = {}
        self._reproduction_issuances: list[ReproductionIssuance] = []
        self.executor = LocalExecutor()
        clock = [0]

        def timestamp() -> str:
            clock[0] += 1
            minute, second = divmod(clock[0], 60)
            return f"2026-08-11T00:{minute:02d}:{second:02d}Z"

        self.workspace = RuntimeWorkspace(
            Path(self._temporary.name) / "workspace",
            timestamp_factory=timestamp,
        )

        self.command_spec = artifact_validator_command_spec()
        self.workflow = artifact_validator_workflow()
        artifact_entry = next(
            entry
            for entry in registry.validator_entries
            if entry.capability == "artifact.validate"
        )
        if (
            artifact_entry.implementation_digest != self.workflow.digest
            or artifact_entry.validator_digest != self.workflow.validator_digest
        ):
            raise AssertionError("fixture registry does not bind validator workflow")
        self.workspace.storage.put(
            ARTIFACT_VALIDATOR_SCRIPT,
            expected_id=self.command_spec.fixed_input_digests["validator_script"],
        )
        self.workspace.persist_typed_record(self.command_spec)
        self.workspace.persist_typed_record(self.workflow)
        self.workspace.persist_typed_record(registry)
        self.workspace.persist_typed_record(policy)
        self.problem_manifest_digest = self.workspace.persist_typed_record(
            problem_manifest
        )

        semantic_fingerprint = str(
            problem_manifest.formal_target["specification_hash"]
        )
        approval = SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id=problem_manifest.id,
            problem_version=problem_manifest.version,
            semantic_fingerprint=semantic_fingerprint,
            acceptance_policy_digest=policy.digest,
            validator_registry_digest=registry.digest,
            approved_by="closure-test-runtime",
            approved_at="2026-08-11T00:00:00Z",
        ).with_digest()
        campaign = CampaignSpec(
            campaign_id="closure-test-campaign",
            version="1",
            problem_version=problem_manifest.version,
            root_claim={"claim_digest": digest("closure-test-root")},
            knowledge_snapshot={"semantic_fingerprint": semantic_fingerprint},
            budget={"attempts": 100},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=policy.digest,
            tool_and_model_policy={},
            network_policy={"mode": "forbidden"},
            human_approval_policy={"approval_digest": approval.digest},
            publication_policy={"release": False},
        ).with_digest()
        comparison = compare_acceptance_policies(policy, policy)
        self.workspace.persist_typed_record(approval)
        self.workspace.persist_typed_record(campaign)
        self.workspace.persist_typed_record(comparison)
        self.activation = self.workspace.activate_campaign(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=self.problem_manifest_digest,
            semantic_approval_digest=approval.digest,
            policy_comparison_digest=comparison.digest,
            activated_at="2026-08-11T00:00:01Z",
        )

    def _telemetry(self, entry: ValidatorEntry) -> TelemetryContext:
        action = digest(f"closure-validator-action:{self._attempt}")
        return TelemetryContext(
            problem_version=self.problem_manifest.version,
            claim_digest=digest("closure-test-root"),
            problem_features={"fixture": "closure"},
            problem_feature_extractor_digest=digest("problem-features"),
            claim_features={"kind": "root"},
            claim_feature_extractor_digest=digest("claim-features"),
            representation_ids=("canonical-artifact",),
            strategy_id="artifact-validation",
            scheduler_policy_digest=digest("scheduler"),
            candidate_action_digests=(action,),
            selected_action_digest=action,
            selection_probability=1.0,
            budget_state_before={"attempts": 1},
            budget_state_after={"attempts": 0},
            tool_and_model_versions={"python": "executable-digest-bound"},
            validator_digest=entry.validator_digest,
            random_seed=0,
            diagnostic_class="none",
            diagnostic_classifier_digest=digest("diagnostic-classifier"),
            coverage_delta={},
            reused_artifacts=(),
            human_interventions=(),
            token_cost=0,
            compute_cost=0.0,
            peak_memory_bytes=4096,
        )

    def validate(self, item: Artifact) -> ValidationRecord:
        cached = self._validations.get(item.artifact_digest)
        if cached is not None:
            return cached
        label = item.provenance.get("label")
        if not isinstance(label, str):
            raise AssertionError("closure fixture artifact lacks its payload label")
        payload = f"payload:{label}".encode()
        self.workspace.storage.put(payload, expected_id=item.payload_digest)
        self.workspace.persist_typed_record(item)
        envelope_digest = self.workspace.ledger.get_record(
            item.artifact_digest
        ).envelope_digest
        entry = next(
            candidate
            for candidate in self.registry.validator_entries
            if candidate.capability == "artifact.validate"
        )
        self._attempt += 1
        stage = self.workspace.run_validator_stage(
            attempt_id=f"closure-validator-{self._attempt:03d}",
            campaign_activation_digest=self.activation.digest,
            artifact_digest=item.artifact_digest,
            capability=entry.capability,
            command_spec_digest=self.command_spec.digest,
            input_bindings=(
                ValidatorInputBinding(
                    role="artifact_envelope",
                    relative_path="inputs/artifact.json",
                    blob_digest=envelope_digest,
                    storage_class=ValidatorStorageClass.ORDINARY,
                ),
                ValidatorInputBinding(
                    role="artifact_payload",
                    relative_path="inputs/artifact.payload",
                    blob_digest=item.payload_digest,
                    storage_class=ValidatorStorageClass.ORDINARY,
                ),
                ValidatorInputBinding(
                    role="validator_script",
                    relative_path="bin/validate.py",
                    blob_digest=self.command_spec.fixed_input_digests[
                        "validator_script"
                    ],
                    storage_class=ValidatorStorageClass.ORDINARY,
                ),
            ),
            executor=self.executor,
            telemetry=self._telemetry(entry),
        )
        assert item.logical_scope is not None
        validation, _receipts = self.workspace.execute_validation(
            stage_runs=(stage,),
            logical_scope=item.logical_scope,
        )
        self._validations[item.artifact_digest] = validation
        return validation

    def snapshot(self) -> ValidationExecutionSnapshot:
        return self.workspace.validation_execution_snapshot()

    def reproduce(
        self,
        bundle: VerifiedReproductionBundle,
        route: ClosureRouteSubject,
    ) -> ReproductionIssuance:
        self._reproduction_attempt += 1
        entry = next(
            candidate
            for candidate in self.registry.reproducer_entries
            if candidate.level is ReproductionLevel.RESULT_VERIFICATION
        )
        issuance = run_and_issue_reproduction(
            bundle=bundle,
            route_subject=route,
            problem_manifest_digest=self.problem_manifest_digest,
            policy=self.policy,
            registry=self.registry,
            entry=entry,
            output_directory=(
                Path(self._temporary.name)
                / f"reproduction-{self._reproduction_attempt:03d}"
            ),
            timestamp="2026-08-11T00:02:00Z",
            executor=self.executor,
        )
        self._reproduction_issuances.append(issuance)
        return issuance

    def reproduction_snapshot(self) -> ReproductionExecutionSnapshot:
        return ReproductionExecutionSnapshot.from_issuances(
            tuple(self._reproduction_issuances)
        )

    def close(self) -> None:
        self.workspace.close()
        self._temporary.cleanup()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def dependency_audit(
    dependency: DependencyClosure,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    *,
    label: str,
) -> AuditRecord:
    entry = next(
        entry
        for entry in registry.validator_entries
        if entry.capability == "core.audit.dependency"
    )
    return AuditRecord(
        subject_digest=dependency.digest,
        acceptance_policy_digest=policy.digest,
        check_results=({"check": "dependency_exact", "passed": True},),
        findings=(),
        result=AuditStatus.AUDITED,
        auditor_digest=entry.validator_digest,
        toolchain_digest=entry.toolchain_digest,
        environment_digest=digest(f"audit-environment:{label}"),
        timestamp="2026-08-11T00:01:00Z",
    ).with_digest()


def verified_bundle(
    route: ClosureRouteSubject,
    claim: Claim,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    problem_manifest: ProblemManifest,
    *,
    label: str,
) -> VerifiedReproductionBundle:
    reproducer = next(
        entry
        for entry in registry.reproducer_entries
        if entry.level is ReproductionLevel.RESULT_VERIFICATION
    )
    manifest = ReproductionBundleManifest(
        subject_digest=route.digest,
        problem_id=problem_manifest.id,
        problem_version=problem_manifest.version,
        problem_manifest_digest=route.problem_manifest_digest,
        problem_specification_hash=str(
            problem_manifest.formal_target["specification_hash"]
        ),
        acceptance_policy_digest=policy.digest,
        toolchain_digest=reproducer.toolchain_digest,
        required_platform=current_platform_constraints(),
        files=(
            BundleFile.from_bytes(
                path="verify.py",
                payload=RESULT_VERIFIER_SCRIPT,
                media_type="text/x-python",
            ),
        ),
        commands=(RESULT_COMMAND,),
        provenance={"fixture": label},
        citation={"title": "Synthetic closure test"},
        license={"spdx": "CC0-1.0"},
    ).with_digest()
    return verify_bundle(
        build_reproduction_bundle(
            manifest, {"verify.py": RESULT_VERIFIER_SCRIPT}
        )
    )


@dataclass(frozen=True)
class LeafFixture:
    validation_runtime: ClosureValidationRuntime
    manifest: ProblemManifest
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    claim: Claim
    edge: EvidenceEdge
    artifacts: tuple[Artifact, ...]
    dependency: DependencyClosure
    validations: tuple[ValidationRecord, ...]
    audit: AuditRecord
    route: ClosureRouteSubject
    reproduction: ReproductionRecord
    closure: ClosureRecord
    bundle: VerifiedReproductionBundle
    bundle_digest: str

    def repository(
        self,
        *,
        closures: tuple[ClosureRecord, ...] | None = None,
        dependencies: tuple[DependencyClosure, ...] | None = None,
        validations: tuple[ValidationRecord, ...] | None = None,
        audits: tuple[AuditRecord, ...] | None = None,
        reproductions: tuple[ReproductionRecord, ...] | None = None,
        route_subjects: tuple[ClosureRouteSubject, ...] | None = None,
        bundles: tuple[VerifiedReproductionBundle, ...] | None = None,
    ) -> ClosureRepository:
        return ClosureRepository(
            claims=(self.claim,),
            edges=(self.edge,),
            artifacts=self.artifacts,
            dependency_closures=(self.dependency,) if dependencies is None else dependencies,
            validations=self.validations if validations is None else validations,
            audits=(self.audit,) if audits is None else audits,
            reproductions=(self.reproduction,) if reproductions is None else reproductions,
            closures=(self.closure,) if closures is None else closures,
            route_subjects=(self.route,) if route_subjects is None else route_subjects,
            reproduction_bundles=(self.bundle,) if bundles is None else bundles,
            problem_manifest=self.manifest,
            problem_manifest_digest=self.validation_runtime.problem_manifest_digest,
            validation_execution_resolver=self.validation_runtime.snapshot(),
            reproduction_execution_resolver=(
                self.validation_runtime.reproduction_snapshot()
            ),
            policy=self.policy,
            registry=self.registry,
        )


def make_leaf(
    label: str,
    *,
    edge_kind: str = "verified_by",
    status: ClaimStatus = ClaimStatus.PROVED,
    policy: AcceptancePolicy | None = None,
    registry: ValidatorRegistry | None = None,
    validation_runtime: ClosureValidationRuntime | None = None,
) -> LeafFixture:
    if policy is None or registry is None:
        policy, registry = policy_and_registry()
    if validation_runtime is None:
        problem_manifest = manifest(policy)
        validation_runtime = ClosureValidationRuntime(
            policy, registry, problem_manifest
        )
    else:
        if (
            validation_runtime.policy != policy
            or validation_runtime.registry != registry
        ):
            raise AssertionError("shared validation runtime policy/registry drift")
        problem_manifest = validation_runtime.problem_manifest
    logical_scope = scope(label)
    statement = artifact(label + ":statement", "core/FormalStatement@1", logical_scope)
    claim = Claim(
        problem_version="synthetic@1",
        kind="Goal",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=logical_scope,
    ).with_digest()
    evidence_kind = "core/ExecutableCertificate@1"
    evidence = artifact(label + ":evidence", evidence_kind, logical_scope)
    edge = EvidenceEdge(
        kind=edge_kind,
        parent_claim_digest=claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(evidence.artifact_digest,),
    ).with_digest()
    dependency = ClaimGraph((claim,), (edge,)).dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    artifacts = (statement, evidence)
    by_digest = {item.artifact_digest: item for item in artifacts}
    validations = tuple(
        validation_runtime.validate(by_digest[item])
        for item in dependency.artifact_digests
    )
    audit = dependency_audit(dependency, policy, registry, label=label)
    closure_validator = next(
        entry
        for entry in registry.validator_entries
        if entry.capability == "core.closure.validate"
    )
    route = ClosureRouteSubject(
        problem_manifest_digest=validation_runtime.problem_manifest_digest,
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        derived_status=status,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        acceptance_policy_digest=policy.digest,
        closure_validator_digest=closure_validator.validator_digest,
    ).with_digest()
    bundle = verified_bundle(
        route,
        claim,
        policy,
        registry,
        problem_manifest,
        label=label,
    )
    bundle_digest = bundle.bundle_digest
    reproduction_record = validation_runtime.reproduce(
        bundle, route
    ).reproduction_record
    closure = ClosureRecord(
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        acceptance_policy_digest=policy.digest,
        derived_status=status,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        closure_validator_digest=closure_validator.validator_digest,
        validation_record_digests=tuple(item.digest for item in validations),
        coverage_validation_record_digests=(),
        audit_record_digests=(audit.digest,),
        reproduction_record_digests=(reproduction_record.digest,),
        timestamp="2026-08-11T00:03:00Z",
    ).with_digest()
    return LeafFixture(
        validation_runtime=validation_runtime,
        manifest=problem_manifest,
        policy=policy,
        registry=registry,
        claim=claim,
        edge=edge,
        artifacts=artifacts,
        dependency=dependency,
        validations=validations,
        audit=audit,
        route=route,
        reproduction=reproduction_record,
        closure=closure,
        bundle=bundle,
        bundle_digest=bundle_digest,
    )


class LeafClosureTests(unittest.TestCase):
    def test_claim_result_is_stable_but_never_substitutes_for_closure(self) -> None:
        fixture = make_leaf("semantic-result")
        repository = fixture.repository()
        observed = derive_claim_result(fixture.closure, repository)
        self.assertEqual(
            observed,
            derive_claim_result(fixture.closure.digest, repository),
        )
        self.assertEqual(
            observed,
            ClaimResultIdentity(
                problem_manifest_digest=(
                    fixture.validation_runtime.problem_manifest_digest
                ),
                claim_digest=fixture.claim.claim_digest,
                logical_scope=fixture.claim.logical_scope,
                derived_status=ClaimStatus.PROVED,
            ).with_digest(),
        )

        later_closure = replace(
            fixture.closure,
            digest="",
            timestamp="2026-08-12T00:03:00Z",
        ).with_digest()
        later_repository = fixture.repository(closures=(later_closure,))
        self.assertNotEqual(later_closure.digest, fixture.closure.digest)
        self.assertEqual(
            derive_claim_result(later_closure, later_repository).digest,
            observed.digest,
        )

        with self.assertRaises(ClosureError):
            repository.require_eligible(observed)  # type: ignore[arg-type]

        incomplete = replace(
            fixture.closure,
            digest="",
            reproduction_record_digests=(),
        ).with_digest()
        with self.assertRaises(ClosureError):
            derive_claim_result(
                incomplete,
                fixture.repository(closures=(incomplete,)),
            )

    def test_verified_bundle_subclass_cannot_override_authority(self) -> None:
        fixture = make_leaf("evil-bundle")

        class EvilBundle(VerifiedReproductionBundle):
            def reverify(self) -> "VerifiedReproductionBundle":
                return self

        evil = EvilBundle(
            manifest=fixture.bundle.manifest,
            bundle_digest=fixture.bundle.bundle_digest,
            archive_bytes=b"not a verified archive",
            _payload_items=(),
        )
        with self.assertRaisesRegex(ClosureError, "wrong type"):
            fixture.repository(bundles=(evil,))

    def test_leaf_proof_and_refutation_derive_policy_relative_status(self) -> None:
        proof = make_leaf("proof")
        proof_repository = proof.repository()
        self.assertEqual(
            require_closure_eligible(proof.closure, proof_repository),
            proof.closure,
        )
        self.assertIs(
            claim_status(
                proof.claim,
                proof.claim.logical_scope,
                proof.policy,
                proof_repository,
            ),
            ClaimStatus.PROVED,
        )

        refutation = make_leaf(
            "refutation",
            edge_kind="refutes",
            status=ClaimStatus.DISPROVED,
        )
        refutation_repository = refutation.repository()
        self.assertEqual(
            require_closure_eligible(refutation.closure, refutation_repository),
            refutation.closure,
        )
        self.assertIs(
            refutation_repository.claim_status(
                refutation.claim,
                refutation.claim.logical_scope,
                refutation.policy,
            ),
            ClaimStatus.DISPROVED,
        )

    def test_no_eligible_closure_is_unresolved(self) -> None:
        fixture = make_leaf("unresolved")
        repository = fixture.repository(closures=())
        self.assertIs(
            repository.claim_status(
                fixture.claim,
                fixture.claim.logical_scope,
                fixture.policy,
            ),
            ClaimStatus.UNRESOLVED,
        )

    def test_missing_validation_audit_or_reproduction_fails_closed(self) -> None:
        fixture = make_leaf("missing-evidence")
        mutations = (
            replace(
                fixture.closure,
                digest="",
                validation_record_digests=fixture.closure.validation_record_digests[:-1],
            ).with_digest(),
            replace(
                fixture.closure,
                digest="",
                audit_record_digests=(),
            ).with_digest(),
            replace(
                fixture.closure,
                digest="",
                reproduction_record_digests=(),
            ).with_digest(),
        )
        for changed in mutations:
            with self.subTest(changed=changed.digest):
                repository = fixture.repository(closures=(changed,))
                with self.assertRaises(ClosureError):
                    repository.require_eligible(changed)

    def test_wrong_scope_policy_validator_and_record_digest_fail_closed(self) -> None:
        fixture = make_leaf("bindings")
        other_scope = scope("other")
        mutations = (
            replace(
                fixture.closure,
                digest="",
                logical_scope=other_scope,
            ).with_digest(),
            replace(
                fixture.closure,
                digest="",
                acceptance_policy_digest=digest("other-policy"),
            ).with_digest(),
            replace(
                fixture.closure,
                digest="",
                closure_validator_digest=digest("other-validator"),
            ).with_digest(),
        )
        for changed in mutations:
            with self.subTest(changed=changed.digest):
                repository = fixture.repository(closures=(changed,))
                with self.assertRaises(ClosureError):
                    repository.require_eligible(changed)

        tampered = replace(fixture.closure, timestamp="2026-08-11T00:00:01Z")
        with self.assertRaisesRegex(ClosureError, "identity"):
            fixture.repository(closures=(tampered,))

    def test_corrupt_dependency_closure_is_recomputed_and_rejected(self) -> None:
        fixture = make_leaf("corrupt-dependency")
        corrupt = replace(
            fixture.dependency,
            digest="",
            artifact_digests=tuple(
                sorted((*fixture.dependency.artifact_digests, digest("extra-artifact")))
            ),
        ).with_digest()
        closure = replace(
            fixture.closure,
            digest="",
            dependency_closure_digest=corrupt.digest,
        ).with_digest()
        repository = fixture.repository(
            closures=(closure,), dependencies=(corrupt,)
        )
        with self.assertRaisesRegex(ClosureError, "exactly match"):
            repository.require_eligible(closure)

    def test_stale_or_extraneous_named_records_are_rejected(self) -> None:
        fixture = make_leaf("extraneous")
        duplicated = replace(
            fixture.closure,
            digest="",
            validation_record_digests=(
                *fixture.closure.validation_record_digests,
                fixture.closure.validation_record_digests[0],
            ),
        ).with_digest()
        repository = fixture.repository(closures=(duplicated,))
        with self.assertRaisesRegex(ClosureError, "duplicate"):
            repository.require_eligible(duplicated)

        with self.assertRaisesRegex(ClosureError, "duplicate artifact identity"):
            ClosureRepository(
                claims=(fixture.claim,),
                edges=(fixture.edge,),
                artifacts=(*fixture.artifacts, fixture.artifacts[0]),
                dependency_closures=(fixture.dependency,),
                validations=fixture.validations,
                audits=(fixture.audit,),
                reproductions=(fixture.reproduction,),
                closures=(fixture.closure,),
                route_subjects=(fixture.route,),
                reproduction_bundles=(fixture.bundle,),
                problem_manifest=fixture.manifest,
                problem_manifest_digest=sha256_digest(
                    canonical_json_bytes(fixture.manifest.to_dict())
                ),
                validation_execution_resolver=(
                    fixture.validation_runtime.snapshot()
                ),
                reproduction_execution_resolver=(
                    fixture.validation_runtime.reproduction_snapshot()
                ),
                policy=fixture.policy,
                registry=fixture.registry,
            )


@dataclass(frozen=True)
class AndFixture:
    repository: ClosureRepository
    parent: Claim
    parent_closure: ClosureRecord
    parent_dependency: DependencyClosure
    coverage_validation: ValidationRecord


def make_and_fixture() -> AndFixture:
    policy, registry = policy_and_registry()
    validation_runtime = ClosureValidationRuntime(
        policy, registry, manifest(policy)
    )
    left = make_leaf(
        "left",
        policy=policy,
        registry=registry,
        validation_runtime=validation_runtime,
    )
    right = make_leaf(
        "right",
        policy=policy,
        registry=registry,
        validation_runtime=validation_runtime,
    )
    parent_scope = scope("parent")
    parent_statement = artifact(
        "parent:statement", "core/FormalStatement@1", parent_scope
    )
    parent = Claim(
        problem_version="synthetic@1",
        kind="Goal",
        statement_artifact_digest=parent_statement.artifact_digest,
        logical_scope=parent_scope,
    ).with_digest()
    assembly = artifact(
        "parent:assembly", "core/FormalSoundnessBridge@1", parent_scope
    )
    coverage = artifact(
        "parent:coverage", "core/CoverageCertificate@1", parent_scope
    )
    parent_edge = EvidenceEdge(
        kind="decomposes_into",
        parent_claim_digest=parent.claim_digest,
        child_claim_digests=(left.claim.claim_digest, right.claim.claim_digest),
        evidence_artifact_digests=(),
        assembly_artifact_digest=assembly.artifact_digest,
        coverage_obligation_digest=coverage.artifact_digest,
    ).with_digest()
    all_claims = (parent, left.claim, right.claim)
    all_edges = (parent_edge, left.edge, right.edge)
    graph = ClaimGraph(all_claims, all_edges)
    parent_dependency = graph.dependency_closure(
        root_claim_digest=parent.claim_digest,
        selected_edges={parent.claim_digest: parent_edge.edge_digest},
        child_closure_digests={
            left.claim.claim_digest: left.closure.digest,
            right.claim.claim_digest: right.closure.digest,
        },
    )

    all_artifacts = (*left.artifacts, *right.artifacts, parent_statement, assembly, coverage)
    artifact_by_digest = {item.artifact_digest: item for item in all_artifacts}
    validation_by_artifact = {
        record.artifact_digest: record
        for record in (*left.validations, *right.validations)
    }
    for item in (parent_statement, assembly, coverage):
        validation_by_artifact[item.artifact_digest] = validation_runtime.validate(item)
    regular = tuple(
        validation_by_artifact[item]
        for item in parent_dependency.artifact_digests
        if item != coverage.artifact_digest
    )
    coverage_validation = validation_by_artifact[coverage.artifact_digest]
    parent_audit = dependency_audit(
        parent_dependency, policy, registry, label="parent"
    )
    closure_validator = next(
        entry
        for entry in registry.validator_entries
        if entry.capability == "core.closure.validate"
    )
    parent_route = ClosureRouteSubject(
        problem_manifest_digest=validation_runtime.problem_manifest_digest,
        claim_digest=parent.claim_digest,
        logical_scope=parent_scope,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=parent_edge.edge_digest,
        dependency_closure_digest=parent_dependency.digest,
        acceptance_policy_digest=policy.digest,
        closure_validator_digest=closure_validator.validator_digest,
    ).with_digest()
    parent_bundle = verified_bundle(
        parent_route, parent, policy, registry, left.manifest, label="parent"
    )
    parent_reproduction = validation_runtime.reproduce(
        parent_bundle, parent_route
    ).reproduction_record
    parent_closure = ClosureRecord(
        claim_digest=parent.claim_digest,
        logical_scope=parent_scope,
        acceptance_policy_digest=policy.digest,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=parent_edge.edge_digest,
        dependency_closure_digest=parent_dependency.digest,
        closure_validator_digest=closure_validator.validator_digest,
        validation_record_digests=tuple(item.digest for item in regular),
        coverage_validation_record_digests=(coverage_validation.digest,),
        audit_record_digests=(parent_audit.digest,),
        reproduction_record_digests=(parent_reproduction.digest,),
        timestamp="2026-08-11T00:03:00Z",
    ).with_digest()

    unique_validations = {
        item.digest: item
        for item in (
            *left.validations,
            *right.validations,
            *regular,
            coverage_validation,
        )
    }
    repository = ClosureRepository(
        claims=all_claims,
        edges=all_edges,
        artifacts=all_artifacts,
        dependency_closures=(
            parent_dependency,
            left.dependency,
            right.dependency,
        ),
        validations=tuple(unique_validations.values()),
        audits=(parent_audit, left.audit, right.audit),
        reproductions=(
            parent_reproduction,
            left.reproduction,
            right.reproduction,
        ),
        closures=(parent_closure, left.closure, right.closure),
        route_subjects=(parent_route, left.route, right.route),
        reproduction_bundles=(parent_bundle, left.bundle, right.bundle),
        problem_manifest=left.manifest,
        problem_manifest_digest=validation_runtime.problem_manifest_digest,
        validation_execution_resolver=validation_runtime.snapshot(),
        reproduction_execution_resolver=validation_runtime.reproduction_snapshot(),
        policy=policy,
        registry=registry,
    )
    return AndFixture(
        repository=repository,
        parent=parent,
        parent_closure=parent_closure,
        parent_dependency=parent_dependency,
        coverage_validation=coverage_validation,
    )


class RecursiveClosureTests(unittest.TestCase):
    def test_and_closure_recursively_validates_exact_child_mapping(self) -> None:
        fixture = make_and_fixture()
        self.assertEqual(
            fixture.repository.require_eligible(fixture.parent_closure),
            fixture.parent_closure,
        )
        self.assertIs(
            fixture.repository.claim_status(
                fixture.parent,
                fixture.parent.logical_scope,
                fixture.repository.policy,
            ),
            ClaimStatus.PROVED,
        )
        result = derive_claim_result(fixture.parent_closure, fixture.repository)
        self.assertEqual(result.claim_digest, fixture.parent.claim_digest)
        self.assertEqual(result.logical_scope, fixture.parent.logical_scope)
        self.assertIs(result.derived_status, ClaimStatus.PROVED)

        incomplete_dependency = replace(
            fixture.parent_dependency,
            digest="",
            child_closure_digests=fixture.parent_dependency.child_closure_digests[:1],
        ).with_digest()
        incomplete_closure = replace(
            fixture.parent_closure,
            digest="",
            dependency_closure_digest=incomplete_dependency.digest,
        ).with_digest()
        repository = replace(
            fixture.repository,
            dependency_closures=(
                incomplete_dependency,
                *tuple(
                    item
                    for item in fixture.repository.dependency_closures
                    if item.root_claim_digest != fixture.parent.claim_digest
                ),
            ),
            closures=(
                incomplete_closure,
                *tuple(
                    item
                    for item in fixture.repository.closures
                    if item.claim_digest != fixture.parent.claim_digest
                ),
            ),
        )
        with self.assertRaisesRegex(ClosureError, "exactly the edge children"):
            repository.require_eligible(incomplete_closure)

    def test_coverage_validation_must_be_in_the_coverage_array(self) -> None:
        fixture = make_and_fixture()
        misplaced = replace(
            fixture.parent_closure,
            digest="",
            validation_record_digests=(
                *fixture.parent_closure.validation_record_digests,
                fixture.coverage_validation.digest,
            ),
            coverage_validation_record_digests=(),
        ).with_digest()
        repository = replace(
            fixture.repository,
            closures=(
                misplaced,
                *tuple(
                    item
                    for item in fixture.repository.closures
                    if item.claim_digest != fixture.parent.claim_digest
                ),
            ),
        )
        with self.assertRaisesRegex(ClosureError, "coverage validation"):
            repository.require_eligible(misplaced)


class ContradictionTests(unittest.TestCase):
    def test_contradictory_eligible_closures_fail_closed(self) -> None:
        proof = make_leaf("contradiction")
        witness = artifact(
            "contradiction:witness",
            "core/ExecutableCertificate@1",
            proof.claim.logical_scope,
        )
        refute_edge = EvidenceEdge(
            kind="refutes",
            parent_claim_digest=proof.claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(witness.artifact_digest,),
        ).with_digest()
        graph = ClaimGraph((proof.claim,), (proof.edge, refute_edge))
        refute_dependency = graph.dependency_closure(
            root_claim_digest=proof.claim.claim_digest,
            selected_edges={proof.claim.claim_digest: refute_edge.edge_digest},
        )
        witness_validation = proof.validation_runtime.validate(witness)
        validation_by_artifact = {
            item.artifact_digest: item for item in proof.validations
        }
        validation_by_artifact[witness.artifact_digest] = witness_validation
        refute_validations = tuple(
            validation_by_artifact[item]
            for item in refute_dependency.artifact_digests
        )
        refute_audit = dependency_audit(
            refute_dependency,
            proof.policy,
            proof.registry,
            label="contradiction-refute",
        )
        closure_validator = next(
            item
            for item in proof.registry.validator_entries
            if item.capability == "core.closure.validate"
        )
        refute_route = ClosureRouteSubject(
            problem_manifest_digest=proof.validation_runtime.problem_manifest_digest,
            claim_digest=proof.claim.claim_digest,
            logical_scope=proof.claim.logical_scope,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=refute_edge.edge_digest,
            dependency_closure_digest=refute_dependency.digest,
            acceptance_policy_digest=proof.policy.digest,
            closure_validator_digest=closure_validator.validator_digest,
        ).with_digest()
        refute_bundle = verified_bundle(
            refute_route,
            proof.claim,
            proof.policy,
            proof.registry,
            proof.manifest,
            label="contradiction-refute",
        )
        refute_reproduction = proof.validation_runtime.reproduce(
            refute_bundle, refute_route
        ).reproduction_record
        refute_closure = ClosureRecord(
            claim_digest=proof.claim.claim_digest,
            logical_scope=proof.claim.logical_scope,
            acceptance_policy_digest=proof.policy.digest,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=refute_edge.edge_digest,
            dependency_closure_digest=refute_dependency.digest,
            closure_validator_digest=closure_validator.validator_digest,
            validation_record_digests=tuple(
                item.digest for item in refute_validations
            ),
            coverage_validation_record_digests=(),
            audit_record_digests=(refute_audit.digest,),
            reproduction_record_digests=(refute_reproduction.digest,),
            timestamp="2026-08-11T00:04:00Z",
        ).with_digest()
        unique_validations = {
            item.digest: item for item in (*proof.validations, witness_validation)
        }
        repository = ClosureRepository(
            claims=(proof.claim,),
            edges=(proof.edge, refute_edge),
            artifacts=(*proof.artifacts, witness),
            dependency_closures=(proof.dependency, refute_dependency),
            validations=tuple(unique_validations.values()),
            audits=(proof.audit, refute_audit),
            reproductions=(proof.reproduction, refute_reproduction),
            closures=(proof.closure, refute_closure),
            route_subjects=(proof.route, refute_route),
            reproduction_bundles=(proof.bundle, refute_bundle),
            problem_manifest=proof.manifest,
            problem_manifest_digest=(
                proof.validation_runtime.problem_manifest_digest
            ),
            validation_execution_resolver=proof.validation_runtime.snapshot(),
            reproduction_execution_resolver=(
                proof.validation_runtime.reproduction_snapshot()
            ),
            policy=proof.policy,
            registry=proof.registry,
        )
        self.assertEqual(repository.require_eligible(proof.closure), proof.closure)
        self.assertEqual(repository.require_eligible(refute_closure), refute_closure)
        with self.assertRaisesRegex(ClosureError, "contradictory"):
            repository.claim_status(
                proof.claim,
                proof.claim.logical_scope,
                proof.policy,
            )
        with self.assertRaisesRegex(ClosureError, "contradictory"):
            derive_claim_result(proof.closure, repository)


if __name__ == "__main__":
    unittest.main()
