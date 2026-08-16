#!/usr/bin/env python3
"""Prepare and run the two repository-withheld generated GF(2) campaigns.

Preparation is authority-inert.  Execution consumes caller-supplied legacy and
generic lifecycle records, stages the root statement Artifact as the sole V2
producer input, and closes only after two validators plus result/build replay.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import import_module
import json
from pathlib import Path
import sys
from types import MappingProxyType
from typing import Any, Mapping, Sequence, cast


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.bundle import (  # noqa: E402
    BundleFile,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_bundle,
    current_platform_constraints,
    verify_bundle,
)
from proofgraph.campaign import (  # noqa: E402
    BoundedLocalCampaignExecutor,
    CampaignCandidateAction,
    CampaignRunPolicy,
    CampaignRunResult,
    CampaignRunner,
    CampaignTelemetryRequest,
    LeafRouteEvaluation,
    LeafRouteRequest,
    NodeCommandSpecV2,
    ProducerIsolationReceiptV2,
    campaign_records,
)
from proofgraph.canonical import (  # noqa: E402
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.closure import ClosureRepository  # noqa: E402
from proofgraph.domain_registry import DomainPackRegistry  # noqa: E402
from proofgraph.errors import IntegrityError  # noqa: E402
from proofgraph.executor import LocalExecutor  # noqa: E402
from proofgraph.manifest import (  # noqa: E402
    LoadedProblemPackage,
    SemanticLockApproval,
    load_problem_package,
)
from proofgraph.models import (  # noqa: E402
    Artifact,
    AuditRecord,
    AuditStatus,
    CampaignActivationRecord,
    CampaignSpec,
    Claim,
    ClaimStatus,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    PolicyComparison,
    PolicyComparisonRecord,
    ProblemManifest,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    ValidationRecord,
)
from proofgraph.onboarding import (  # noqa: E402
    CampaignActivationRecordV2,
    CampaignBudget,
    CampaignPackageBuild,
    CampaignPreflightReceipt,
    CampaignStopPolicy,
    LoadedCampaignPackage,
    ProblemProfile,
    ProblemProfileRegistry,
    SemanticReviewApproval,
    build_campaign_package,
    load_campaign_package,
    publish_campaign_package,
)
from proofgraph.policy import (  # noqa: E402
    require_artifact_validations,
    require_policy_at_least_as_strong,
    require_reproductions,
    resolve_required_validators,
)
from proofgraph.reproduction import (  # noqa: E402
    ReproductionExecutionSnapshot,
    ReproductionIssuance,
    run_and_issue_reproduction,
)
from proofgraph.result_identity import (  # noqa: E402
    ClaimResultIdentity,
    derive_claim_result,
)
from proofgraph.runtime import (  # noqa: E402
    RuntimeWorkspace,
    TelemetryContext,
    ValidationExecutionSnapshot,
)
from proofgraph_gf2.domain_pack import (  # noqa: E402
    INCONSISTENCY_ARTIFACT_KIND,
    SOLUTION_ARTIFACT_KIND,
)
from proofgraph_gf2.models import (  # noqa: E402
    GF2InconsistencyCertificate,
    GF2LinearSystem,
    GF2SolutionCertificate,
)
from tools.campaign_runtime_support import (  # noqa: E402
    ArtifactValidationEvidence,
    LockedReproductionCommands,
    LockedValidatorWorkflows,
    execute_artifact_validation,
    parse_reproduction_lock,
    parse_validator_workflow_lock,
    recompute_leaf_route_subject,
    resolve_locked_component_payloads,
)


FIXED_TIMESTAMP = "2026-08-16T12:00:00Z"


class GeneratedGF2CampaignError(IntegrityError):
    """A generated GF(2) production calibration failed closed."""


def _fail(message: str) -> GeneratedGF2CampaignError:
    return GeneratedGF2CampaignError(message)


def _locker() -> Any:
    try:
        return import_module("tools.lock_generated_gf2_package")
    except Exception as exc:
        raise _fail("the generated GF(2) package locker is unavailable") from exc


def _case(case: str) -> Mapping[str, str]:
    locker = _locker()
    try:
        return locker.CASES[case]
    except (AttributeError, KeyError, TypeError) as exc:
        raise _fail(f"unsupported generated GF(2) case: {case!r}") from exc


def _utc(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except (TypeError, ValueError) as exc:
        raise _fail("lifecycle timestamp is not a UTC instant") from exc
    if parsed.tzinfo != timezone.utc:
        raise _fail("lifecycle timestamp is not UTC")
    return parsed


def _latest(*values: str) -> str:
    return max(values, key=_utc)


@dataclass(frozen=True, slots=True)
class GeneratedGF2CampaignPreparation:
    case: str
    source_root: Path
    published_root: Path
    build: CampaignPackageBuild
    profile: ProblemProfile
    profile_registry: ProblemProfileRegistry
    domain_registry: DomainPackRegistry
    instance: GF2LinearSystem
    statement: Artifact
    statement_payload: bytes
    root_claim: Claim
    command_spec: NodeCommandSpecV2


@dataclass(frozen=True, slots=True)
class GeneratedGF2RouteEvidence:
    route_subject: ClosureRouteSubject
    validations: tuple[ValidationRecord, ...]
    validation_executions: tuple[ArtifactValidationEvidence, ...]
    validation_snapshot: ValidationExecutionSnapshot
    audit: AuditRecord
    bundle: VerifiedReproductionBundle
    reproduction_issuances: tuple[ReproductionIssuance, ...]
    reproduction_snapshot: ReproductionExecutionSnapshot
    closure: ClosureRecord
    repository: ClosureRepository
    semantic_result: ClaimResultIdentity


@dataclass(frozen=True, slots=True)
class GeneratedGF2CampaignResult:
    preparation: GeneratedGF2CampaignPreparation
    package: LoadedProblemPackage
    loaded_campaign_package: LoadedCampaignPackage
    campaign_spec: CampaignSpec
    campaign_activation: CampaignActivationRecord
    runner_result: CampaignRunResult
    candidate: Artifact
    certificate: GF2SolutionCertificate | GF2InconsistencyCertificate
    producer_receipt: ProducerIsolationReceiptV2
    route: GeneratedGF2RouteEvidence
    status: ClaimStatus
    semantic_result: ClaimResultIdentity
    reopened_semantic_result: ClaimResultIdentity
    policy_preflight: PolicyComparisonRecord
    runtime_root: Path


def prepare_generated_gf2_campaign(
    case: str,
    package_root: Path | str,
    publication_root: Path | str,
    *,
    requested_by: str,
    requested_at: str,
) -> GeneratedGF2CampaignPreparation:
    """Publish one exact package while deliberately minting no authority."""

    config = _case(case)
    locker = _locker()
    failures = tuple(locker.check_outputs(ROOT))
    if failures:
        raise _fail("generated GF(2) lock preflight failed: " + "; ".join(failures))
    source = Path(package_root).resolve(strict=True)
    expected_source = (ROOT / locker.PACKAGE_RELATIVE / case).resolve(strict=True)
    if source != expected_source:
        raise _fail("source package is not the exact reviewed case directory")
    loaded = load_problem_package(source)
    if loaded.manifest.id != config["package_id"]:
        raise _fail("package identity differs from the case contract")
    statement = locker.statement_artifact(ROOT, case)
    statement_payload = (source / "instance.json").read_bytes()
    if (
        len(statement_payload) != 478
        or sha256_digest(statement_payload) != statement.payload_digest
    ):
        raise _fail("root statement is not the exact 478-byte input")
    instance = GF2LinearSystem.from_bytes(statement_payload)
    profile = locker.production_profile(ROOT, case, statement)
    command = locker.discovery_command_spec(ROOT, case, statement)
    if type(profile) is not ProblemProfile or type(command) is not NodeCommandSpecV2:
        raise _fail("locker returned an inexact V2 profile or command")
    profile.require_valid_digest()
    command.require_valid_digest()
    if (
        command.declared_problem_inputs[0].artifact_digest
        != statement.artifact_digest
        or command.declared_problem_inputs[0].relative_path
        != f"../inputs/0000-{statement.payload_digest[7:]}.bin"
        or profile.strategy_command_bindings[0].expected_edge_kind
        != config["edge_kind"]
    ):
        raise _fail("profile does not bind the exact statement input and route")
    root_claim = Claim(
        problem_version=loaded.manifest.version,
        kind=profile.root_claim_kind,
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=cast(Any, statement.logical_scope),
    ).with_digest()
    build = build_campaign_package(
        source,
        profile=profile,
        campaign_id=f"generated-gf2-{case}-production",
        campaign_version="1.0.0",
        root_claim={"claim_digest": root_claim.claim_digest},
        budget=CampaignBudget(
            max_attempts=1,
            max_wall_time_seconds=20,
            max_retries_per_action=0,
        ),
        stop_policy=CampaignStopPolicy(stop_on_first_eligible_route=True),
        requested_by=requested_by,
        requested_at=requested_at,
    )
    published = publish_campaign_package(build, publication_root)
    profile_registry = ProblemProfileRegistry((profile,)).freeze()
    ungated = load_campaign_package(published, registry=profile_registry)
    if (
        not ungated.semantic_valid
        or ungated.approved
        or ungated.execution_ready
        or ungated.approval is not None
        or ungated.preflight is not None
        or ungated.activation is not None
    ):
        raise _fail("preparation crossed the caller-controlled authority boundary")
    domain_registry = DomainPackRegistry((locker.domain_registration(ROOT),))
    return GeneratedGF2CampaignPreparation(
        case=case,
        source_root=source,
        published_root=published,
        build=build,
        profile=profile,
        profile_registry=profile_registry,
        domain_registry=domain_registry,
        instance=instance,
        statement=statement,
        statement_payload=statement_payload,
        root_claim=root_claim,
        command_spec=command,
    )


def _campaign_spec(
    preparation: GeneratedGF2CampaignPreparation,
    loaded: LoadedProblemPackage,
) -> CampaignSpec:
    if loaded.approval is None:
        raise _fail("legacy semantic approval is absent")
    plan = preparation.build.campaign_plan
    return CampaignSpec(
        campaign_id=plan.campaign_id,
        version=plan.version,
        problem_version=loaded.manifest.version,
        root_claim={"claim_digest": preparation.root_claim.claim_digest},
        knowledge_snapshot={"semantic_fingerprint": loaded.semantic_fingerprint},
        budget={"attempts": plan.budget.max_attempts},
        stop_policy={"on_root_closure": True},
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        tool_and_model_policy={"models": []},
        network_policy={"mode": "forbidden"},
        human_approval_policy={"approval_digest": loaded.approval.digest},
        publication_policy={"release": False},
    ).with_digest()


def _telemetry(
    preparation: GeneratedGF2CampaignPreparation,
    loaded: LoadedProblemPackage,
    *,
    strategy: str,
    scheduler_digest: str,
    action_digests: tuple[str, ...],
    selected_digest: str,
    attempts_used: int,
    attempts_remaining: int,
    validator_digest: str,
    seed: int,
) -> TelemetryContext:
    return TelemetryContext(
        problem_version=loaded.manifest.version,
        claim_digest=preparation.root_claim.claim_digest,
        problem_features={
            "column_count": preparation.instance.column_count,
            "row_count": preparation.instance.row_count,
        },
        problem_feature_extractor_digest=sha256_digest(
            b"proofgraph.gf2.generated.features/1"
        ),
        claim_features={"kind": preparation.root_claim.kind},
        claim_feature_extractor_digest=sha256_digest(
            b"proofgraph.gf2.generated.claim-features/1"
        ),
        representation_ids=(_case(preparation.case)["candidate_kind"],),
        strategy_id=strategy,
        scheduler_policy_digest=scheduler_digest,
        candidate_action_digests=action_digests,
        selected_action_digest=selected_digest,
        selection_probability=1,
        budget_state_before={"attempts_used": attempts_used},
        budget_state_after={"attempts_remaining": attempts_remaining},
        tool_and_model_versions={"producer": "generic-gaussian-elimination-v1"},
        validator_digest=validator_digest,
        random_seed=seed,
        diagnostic_class="none",
        diagnostic_classifier_digest=sha256_digest(
            b"proofgraph.gf2.generated.diagnostic/1"
        ),
        coverage_delta={"candidate": 1},
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0,
        peak_memory_bytes=0,
    )


def _bundle_file(path: str, payload: bytes) -> BundleFile:
    return BundleFile.from_bytes(
        path=path,
        payload=payload,
        media_type="application/json" if path.endswith(".json") else "text/x-python",
        executable=False,
    )


def _custom_record(value: Mapping[str, Any]) -> bytes:
    item = {**value, "digest": ""}
    item["digest"] = record_digest(item)
    return canonical_json_bytes(item)


def _validation_payload(
    capability: str,
    executions: tuple[ArtifactValidationEvidence, ...],
    *,
    statement_digest: str,
) -> bytes:
    matching = tuple(
        item
        for item in executions
        if item.receipts and item.receipts[-1].capability == capability
    )
    by_artifact = {item.validation.artifact_digest: item for item in matching}
    if len(by_artifact) != 2:
        raise _fail(f"{capability} does not cover statement and candidate")
    statement = by_artifact.get(statement_digest)
    candidate = next(
        (item for digest, item in by_artifact.items() if digest != statement_digest),
        None,
    )
    if statement is None or candidate is None:
        raise _fail(f"{capability} validation roles are ambiguous")
    return _custom_record(
        {
            "capability": capability,
            "schema_version": 1,
            "validator_digest": statement.validation.validator_digest,
            "toolchain_digest": statement.validation.toolchain_digest,
            "statement_validation": statement.validation.to_dict(),
            "candidate_validation": candidate.validation.to_dict(),
        }
    )


def _capsule_payload(
    *,
    loaded: LoadedProblemPackage,
    loaded_campaign: LoadedCampaignPackage,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    statement: Artifact,
    candidate: Artifact,
    edge: EvidenceEdge,
    dependency: Any,
    validations: tuple[ValidationRecord, ...],
    audit: AuditRecord,
    receipt: ProducerIsolationReceiptV2,
    payloads: Mapping[str, bytes],
    reproducer_lock: LockedReproductionCommands,
) -> bytes:
    if (
        loaded.approval is None
        or loaded_campaign.approval is None
        or loaded_campaign.preflight is None
        or loaded_campaign.activation is None
    ):
        raise _fail("reproduction capsule cannot omit lifecycle authority")
    registry = {
        item.capability: item for item in loaded.validator_registry.validator_entries
    }
    primary = registry[_locker().PRIMARY_CAPABILITY]
    independent = registry[_locker().INDEPENDENT_CAPABILITY]
    closure = registry[_locker().CLOSURE_CAPABILITY]
    audit_entry = registry[_locker().AUDIT_CAPABILITY]
    result_command = next(
        item
        for item in reproducer_lock.commands
        if item.level is ReproductionLevel.RESULT_VERIFICATION
    )
    build_command = next(
        item
        for item in reproducer_lock.commands
        if item.level is ReproductionLevel.BUILD_REPRODUCTION
    )
    primary_validation = json.loads(payloads["validation-primary.json"].decode("utf-8"))
    independent_validation = json.loads(
        payloads["validation-independent.json"].decode("utf-8")
    )
    return _custom_record(
        {
            "authority": {
                "problem_id": loaded.manifest.id,
                "problem_version": loaded.manifest.version,
                "acceptance_policy_digest": loaded.acceptance_policy.digest,
                "problem_manifest_digest": sha256_digest(
                    canonical_json_bytes(loaded.manifest.to_dict())
                ),
                "problem_specification_hash": loaded.semantic_fingerprint,
                "domain_pack_and_version": statement.domain_pack_and_version,
                "closure_validator_digest": closure.validator_digest,
                "audit_validator_digest": audit_entry.validator_digest,
                "audit_toolchain_digest": audit_entry.toolchain_digest,
                "audit_environment_digest": audit.environment_digest,
                "primary_capability": primary.capability,
                "primary_validator_digest": primary.validator_digest,
                "primary_implementation_digest": primary.implementation_digest,
                "primary_toolchain_digest": primary.toolchain_digest,
                "independent_capability": independent.capability,
                "independent_validator_digest": independent.validator_digest,
                "independent_implementation_digest": independent.implementation_digest,
                "independent_toolchain_digest": independent.toolchain_digest,
                "reproduction_toolchain_digest": reproducer_lock.toolchain_digest,
            },
            "citation": {"citation": loaded.manifest.source["citation"]},
            "commands": {
                "python_executable_digest": result_command.executable_digest,
                "result_command_digest": result_command.command_digest,
                "build_command_digest": build_command.command_digest,
            },
            "license": {
                "status": "repository license not declared",
                "use": "generated GF(2) campaign calibration",
            },
            "payload_digests": {
                path: sha256_digest(payload) for path, payload in sorted(payloads.items())
            },
            "producer_receipt": receipt.to_dict(),
            "route": {
                "audit_digest": audit.digest,
                "candidate_artifact_digest": candidate.artifact_digest,
                "candidate_kind": candidate.kind,
                "root_claim_digest": claim.claim_digest,
                "dependency_closure_digest": dependency.digest,
                "status": route_subject.derived_status.value,
                "edge_kind": edge.kind,
                "evidence_edge_digest": edge.edge_digest,
                "route_subject_digest": route_subject.digest,
                "statement_artifact_digest": statement.artifact_digest,
                "primary_validation_digest": primary_validation["digest"],
                "independent_validation_digest": independent_validation["digest"],
                "audit_digest": audit.digest,
            },
            "schema_version": 1,
            "type": "proofgraph.generated-gf2-result-capsule/1",
        }
    )


def _build_and_run_bundle(
    *,
    workspace: RuntimeWorkspace,
    workspace_parent: Path,
    preparation: GeneratedGF2CampaignPreparation,
    loaded: LoadedProblemPackage,
    loaded_campaign: LoadedCampaignPackage,
    route_subject: ClosureRouteSubject,
    candidate: Artifact,
    candidate_payload: bytes,
    edge: EvidenceEdge,
    dependency: Any,
    validations: tuple[ValidationRecord, ...],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    audit: AuditRecord,
    reproducer_lock: LockedReproductionCommands,
    executor: LocalExecutor,
    timestamp: str,
) -> tuple[VerifiedReproductionBundle, tuple[ReproductionIssuance, ...]]:
    locker = _locker()
    receipts = tuple(
        item
        for item in campaign_records(workspace, ProducerIsolationReceiptV2)
        if item.input_artifact_digests
        == (preparation.statement.artifact_digest,)
    )
    if len(receipts) != 1:
        raise _fail("route does not have one exact V2 producer receipt")
    producer_receipt = receipts[0]
    primary_payload = _validation_payload(
        locker.PRIMARY_CAPABILITY,
        validation_executions,
        statement_digest=preparation.statement.artifact_digest,
    )
    independent_payload = _validation_payload(
        locker.INDEPENDENT_CAPABILITY,
        validation_executions,
        statement_digest=preparation.statement.artifact_digest,
    )
    verifier = (ROOT / "tools" / "verify_generated_gf2_result.py").read_bytes()
    payloads: dict[str, bytes] = {
        "audit.json": canonical_json_bytes(audit.to_dict()),
        "candidate-artifact.json": canonical_json_bytes(candidate.to_dict()),
        "candidate.json": candidate_payload,
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        "discover.py": (preparation.source_root / "discover.py").read_bytes(),
        "evidence-edge.json": canonical_json_bytes(edge.to_dict()),
        "instance.json": preparation.statement_payload,
        "root-claim.json": canonical_json_bytes(preparation.root_claim.to_dict()),
        "route-subject.json": canonical_json_bytes(route_subject.to_dict()),
        "statement-artifact.json": canonical_json_bytes(
            preparation.statement.to_dict()
        ),
        "validation-independent.json": independent_payload,
        "validation-primary.json": primary_payload,
        "verify_certificate.py": (
            preparation.source_root / "verify_certificate.py"
        ).read_bytes(),
        "verify_certificate_independent.py": (
            preparation.source_root / "verify_certificate_independent.py"
        ).read_bytes(),
        "verify_result.py": verifier,
    }
    payloads["capsule.json"] = _capsule_payload(
        loaded=loaded,
        loaded_campaign=loaded_campaign,
        route_subject=route_subject,
        claim=preparation.root_claim,
        statement=preparation.statement,
        candidate=candidate,
        edge=edge,
        dependency=dependency,
        validations=validations,
        audit=audit,
        receipt=producer_receipt,
        payloads=payloads,
        reproducer_lock=reproducer_lock,
    )
    capsule = json.loads(payloads["capsule.json"].decode("utf-8"))
    manifest = ReproductionBundleManifest(
        subject_digest=route_subject.digest,
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        problem_manifest_digest=route_subject.problem_manifest_digest,
        problem_specification_hash=loaded.semantic_fingerprint,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        toolchain_digest=reproducer_lock.toolchain_digest,
        required_platform=current_platform_constraints(),
        files=tuple(
            sorted(
                (_bundle_file(path, payload) for path, payload in payloads.items()),
                key=lambda item: item.path,
            )
        ),
        commands=tuple(
            sorted(reproducer_lock.commands, key=lambda item: item.command_digest)
        ),
        provenance={
            "capsule_digest": capsule["digest"],
            "network": "disabled",
            "producer_isolation_receipt_digest": producer_receipt.digest,
        },
        citation={"citation": loaded.manifest.source["citation"]},
        license={
            "status": "repository license not declared",
            "use": "generated GF(2) campaign calibration",
        },
    ).with_digest()
    bundle = verify_bundle(build_bundle(manifest, payloads))
    issuances = []
    for level in (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    ):
        issuance = run_and_issue_reproduction(
            bundle=bundle,
            route_subject=route_subject,
            problem_manifest_digest=route_subject.problem_manifest_digest,
            policy=loaded.acceptance_policy,
            registry=loaded.validator_registry,
            entry=reproducer_lock.entries_by_level[level],
            output_directory=workspace_parent / "reproduction" / level.value,
            timestamp=timestamp,
            executor=executor,
        )
        if (
            issuance.execution_record.exit_status != "succeeded"
            or issuance.execution_record.exit_code != 0
        ):
            raise _fail(f"{level.value} reproduction failed")
        workspace.persist_typed_record(issuance.reproduction_record)
        workspace.persist_typed_record(issuance.execution_record)
        issuances.append(issuance)
    return bundle, tuple(issuances)


class _RouteEvaluator:
    def __init__(
        self,
        *,
        workspace: RuntimeWorkspace,
        workspace_parent: Path,
        preparation: GeneratedGF2CampaignPreparation,
        loaded: LoadedProblemPackage,
        loaded_campaign: LoadedCampaignPackage,
        campaign_activation: CampaignActivationRecord,
        validators: LockedValidatorWorkflows,
        fixed_payloads: Mapping[str, bytes],
        reproducer_lock: LockedReproductionCommands,
        validator_executor: LocalExecutor,
        timestamp: str,
        manifest_digest: str,
        run_policy: CampaignRunPolicy,
        action: CampaignCandidateAction,
    ) -> None:
        self.workspace = workspace
        self.workspace_parent = workspace_parent
        self.preparation = preparation
        self.loaded = loaded
        self.loaded_campaign = loaded_campaign
        self.campaign_activation = campaign_activation
        self.validators = validators
        self.fixed_payloads = fixed_payloads
        self.reproducer_lock = reproducer_lock
        self.validator_executor = validator_executor
        self.timestamp = timestamp
        self.manifest_digest = manifest_digest
        self.run_policy = run_policy
        self.action = action
        self.completed: GeneratedGF2RouteEvidence | None = None

    def _validate(
        self, artifact: Artifact, payload: bytes, *, role: str
    ) -> tuple[ArtifactValidationEvidence, ...]:
        required = resolve_required_validators(
            self.loaded.acceptance_policy,
            self.loaded.validator_registry,
            artifact.kind,
        )
        expected = {
            _locker().PRIMARY_CAPABILITY,
            _locker().INDEPENDENT_CAPABILITY,
        }
        if {entry.capability for entry in required} != expected:
            raise _fail(f"{role} does not require both exact validators")
        selected = []
        for ordinal, entry in enumerate(required):
            workflow = self.validators.workflows_by_capability[entry.capability]
            observed = execute_artifact_validation(
                workspace=self.workspace,
                activation=self.campaign_activation,
                artifact=artifact,
                artifact_payload=payload,
                capability=entry.capability,
                workflow=workflow,
                command_specs=self.validators.command_specs,
                fixed_payloads=self.fixed_payloads,
                dynamic_payloads={
                    "problem_input": self.preparation.statement_payload,
                    "statement_envelope": canonical_json_bytes(
                        self.preparation.statement.to_dict()
                    ),
                },
                executor=self.validator_executor,
                telemetry_factory=lambda spec, index, entry=entry, ordinal=ordinal: _telemetry(
                    self.preparation,
                    self.loaded,
                    strategy=f"validator:{entry.capability}:{spec.stage}",
                    scheduler_digest=self.run_policy.digest,
                    action_digests=(self.action.action_digest,),
                    selected_digest=self.action.action_digest,
                    attempts_used=1,
                    attempts_remaining=0,
                    validator_digest=entry.validator_digest,
                    seed=ordinal + index,
                ),
                attempt_id_prefix=f"generated-gf2-{role}-{ordinal}",
                scheduled_at=self.timestamp,
            )
            selected.append(observed)
        return tuple(selected)

    def __call__(self, request: LeafRouteRequest) -> LeafRouteEvaluation | None:
        if self.completed is not None:
            return LeafRouteEvaluation(
                closure=self.completed.closure,
                repository=self.completed.repository,
            )
        config = _case(self.preparation.case)
        expected_type = (
            GF2SolutionCertificate
            if self.preparation.case == "positive"
            else GF2InconsistencyCertificate
        )
        if type(request.decoded_payload) is not expected_type:
            raise _fail("domain-decoded certificate has the wrong polarity")
        if (
            request.requested_status.value != config["status"]
            or request.edge.kind != config["edge_kind"]
        ):
            raise _fail("candidate route has the wrong edge/status polarity")
        candidate = request.imported_candidate.artifact
        payload = self.workspace.storage.get_bytes(candidate.payload_digest)
        decoded = expected_type.from_bytes(payload)
        if decoded != request.decoded_payload:
            raise _fail("decoded candidate differs from exact imported bytes")
        for spec in self.validators.command_specs.values():
            self.workspace.persist_typed_record(spec)
        for workflow in self.validators.workflows_by_capability.values():
            self.workspace.persist_typed_record(workflow)
        executions = (
            *self._validate(
                self.preparation.statement,
                self.preparation.statement_payload,
                role="statement",
            ),
            *self._validate(candidate, payload, role="candidate"),
        )
        snapshot = self.workspace.validation_execution_snapshot()
        all_records = tuple(item.validation for item in executions)
        artifacts = {
            self.preparation.statement.artifact_digest: self.preparation.statement,
            candidate.artifact_digest: candidate,
        }
        validations = tuple(
            record
            for artifact_digest in request.dependency_closure.artifact_digests
            for record in require_artifact_validations(
                artifacts[artifact_digest],
                tuple(
                    item
                    for item in all_records
                    if item.artifact_digest == artifact_digest
                ),
                policy=self.loaded.acceptance_policy,
                registry=self.loaded.validator_registry,
                execution_resolver=snapshot,
                problem_manifest_digest=self.manifest_digest,
            )
        )
        if {item.digest for item in validations} != {
            item.digest for item in all_records
        }:
            raise _fail("validation set differs from the exact dependency closure")
        route_subject = recompute_leaf_route_subject(
            self.preparation.root_claim,
            request.edge,
            request.dependency_closure,
            request.requested_status,
            self.loaded,
        )
        registry = {
            entry.capability: entry
            for entry in self.loaded.validator_registry.validator_entries
        }
        audit_entry = registry[_locker().AUDIT_CAPABILITY]
        audit = AuditRecord(
            subject_digest=request.dependency_closure.digest,
            acceptance_policy_digest=self.loaded.acceptance_policy.digest,
            check_results=(
                {
                    "schema_version": 1,
                    "check": "exact-generated-gf2-leaf-dependency",
                    "passed": True,
                    "root_claim_digest": self.preparation.root_claim.claim_digest,
                    "edge_digest": request.edge.edge_digest,
                    "artifact_digests": list(
                        request.dependency_closure.artifact_digests
                    ),
                },
            ),
            findings=(),
            result=AuditStatus.AUDITED,
            auditor_digest=audit_entry.validator_digest,
            toolchain_digest=audit_entry.toolchain_digest,
            environment_digest=sha256_digest(
                canonical_json_bytes(
                    {
                        "isolation": self.validator_executor.isolation_backend,
                        "network": "disabled",
                        "schema_version": 1,
                    }
                )
            ),
            timestamp=self.timestamp,
        ).with_digest()
        bundle, issuances = _build_and_run_bundle(
            workspace=self.workspace,
            workspace_parent=self.workspace_parent,
            preparation=self.preparation,
            loaded=self.loaded,
            loaded_campaign=self.loaded_campaign,
            route_subject=route_subject,
            candidate=candidate,
            candidate_payload=payload,
            edge=request.edge,
            dependency=request.dependency_closure,
            validations=validations,
            validation_executions=executions,
            audit=audit,
            reproducer_lock=self.reproducer_lock,
            executor=self.validator_executor,
            timestamp=self.timestamp,
        )
        reproduction_snapshot = ReproductionExecutionSnapshot.from_issuances(issuances)
        reproductions = tuple(item.reproduction_record for item in issuances)
        require_reproductions(
            reproductions,
            route_subject=route_subject,
            problem_manifest_digest=self.manifest_digest,
            bundles={
                ReproductionLevel.RESULT_VERIFICATION: bundle,
                ReproductionLevel.BUILD_REPRODUCTION: bundle,
            },
            policy=self.loaded.acceptance_policy,
            registry=self.loaded.validator_registry,
            execution_resolver=reproduction_snapshot,
        )
        closure_entry = registry[_locker().CLOSURE_CAPABILITY]
        closure = ClosureRecord(
            claim_digest=self.preparation.root_claim.claim_digest,
            logical_scope=cast(Any, self.preparation.statement.logical_scope),
            acceptance_policy_digest=self.loaded.acceptance_policy.digest,
            derived_status=request.requested_status,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            closure_validator_digest=closure_entry.validator_digest,
            validation_record_digests=tuple(item.digest for item in validations),
            coverage_validation_record_digests=(),
            audit_record_digests=(audit.digest,),
            reproduction_record_digests=tuple(item.digest for item in reproductions),
            timestamp=self.timestamp,
        ).with_digest()
        for record in (route_subject, audit, closure):
            self.workspace.persist_typed_record(record)
        repository = ClosureRepository(
            claims=(self.preparation.root_claim,),
            edges=(request.edge,),
            artifacts=(self.preparation.statement, candidate),
            dependency_closures=(request.dependency_closure,),
            validations=validations,
            audits=(audit,),
            reproductions=reproductions,
            closures=(closure,),
            route_subjects=(route_subject,),
            reproduction_bundles=(bundle,),
            problem_manifest=self.loaded.manifest,
            problem_manifest_digest=self.manifest_digest,
            validation_execution_resolver=snapshot,
            reproduction_execution_resolver=reproduction_snapshot,
            policy=self.loaded.acceptance_policy,
            registry=self.loaded.validator_registry,
        )
        repository.require_eligible(closure)
        semantic_result = derive_claim_result(closure, repository)
        self.completed = GeneratedGF2RouteEvidence(
            route_subject=route_subject,
            validations=validations,
            validation_executions=executions,
            validation_snapshot=snapshot,
            audit=audit,
            bundle=bundle,
            reproduction_issuances=issuances,
            reproduction_snapshot=reproduction_snapshot,
            closure=closure,
            repository=repository,
            semantic_result=semantic_result,
        )
        return LeafRouteEvaluation(closure=closure, repository=repository)


def _reopen_and_reverify(
    *,
    runtime_root: Path,
    workspace_parent: Path,
    preparation: GeneratedGF2CampaignPreparation,
    loaded: LoadedProblemPackage,
    route: GeneratedGF2RouteEvidence,
    reproducer_lock: LockedReproductionCommands,
    executor: LocalExecutor,
    timestamp: str,
) -> ClaimResultIdentity:
    with RuntimeWorkspace(runtime_root) as reopened:
        reopened.validate_integrity()
        claim = cast(
            Claim,
            reopened.load_typed_record(
                preparation.root_claim.claim_digest, expected_type=Claim
            ),
        )
        statement = cast(
            Artifact,
            reopened.load_typed_record(
                preparation.statement.artifact_digest, expected_type=Artifact
            ),
        )
        candidate_digest = next(
            digest
            for digest in route.closure.validation_record_digests
            if cast(
                ValidationRecord,
                reopened.load_typed_record(digest, expected_type=ValidationRecord),
            ).artifact_digest
            != statement.artifact_digest
        )
        candidate_validation = cast(
            ValidationRecord,
            reopened.load_typed_record(
                candidate_digest, expected_type=ValidationRecord
            ),
        )
        candidate = cast(
            Artifact,
            reopened.load_typed_record(
                candidate_validation.artifact_digest, expected_type=Artifact
            ),
        )
        edge = cast(
            EvidenceEdge,
            reopened.load_typed_record(
                route.closure.supporting_edge_digest, expected_type=EvidenceEdge
            ),
        )
        dependency = reopened.load_typed_record(
            route.closure.dependency_closure_digest
        )
        route_subject = cast(
            ClosureRouteSubject,
            reopened.load_typed_record(
                route.route_subject.digest, expected_type=ClosureRouteSubject
            ),
        )
        audit = cast(
            AuditRecord,
            reopened.load_typed_record(route.audit.digest, expected_type=AuditRecord),
        )
        closure = cast(
            ClosureRecord,
            reopened.load_typed_record(
                route.closure.digest, expected_type=ClosureRecord
            ),
        )
        validations = tuple(
            cast(
                ValidationRecord,
                reopened.load_typed_record(digest, expected_type=ValidationRecord),
            )
            for digest in closure.validation_record_digests
        )
        reproductions = tuple(
            cast(
                ReproductionRecord,
                reopened.load_typed_record(digest, expected_type=ReproductionRecord),
            )
            for digest in closure.reproduction_record_digests
        )
        manifest = cast(
            ProblemManifest,
            reopened.load_typed_record(
                route_subject.problem_manifest_digest, expected_type=ProblemManifest
            ),
        )
        policy = reopened.load_typed_record(loaded.acceptance_policy.digest)
        registry = reopened.load_typed_record(loaded.validator_registry.digest)
        bundle = verify_bundle(
            reopened.storage.get_bytes(route.bundle.bundle_digest)
        )
        durable_execution = {
            item.reproduction_record.digest: item.execution_record
            for item in route.reproduction_issuances
        }
        replayed = []
        for record in reproductions:
            replay = run_and_issue_reproduction(
                bundle=bundle,
                route_subject=route_subject,
                problem_manifest_digest=route_subject.problem_manifest_digest,
                policy=policy,
                registry=registry,
                entry=reproducer_lock.entries_by_level[record.level],
                output_directory=workspace_parent / "fresh-replay" / record.level.value,
                timestamp=timestamp,
                executor=executor,
            )
            expected_execution = cast(
                ReproductionExecutionRecord,
                reopened.load_typed_record(
                    durable_execution[record.digest].digest,
                    expected_type=ReproductionExecutionRecord,
                ),
            )
            if (
                replay.reproduction_record != record
                or replay.execution_record != expected_execution
            ):
                raise _fail("fresh reproduction differs from durable evidence")
            replayed.append(replay)
        repository = ClosureRepository(
            claims=(claim,),
            edges=(edge,),
            artifacts=(statement, candidate),
            dependency_closures=(dependency,),
            validations=validations,
            audits=(audit,),
            reproductions=reproductions,
            closures=(closure,),
            route_subjects=(route_subject,),
            reproduction_bundles=(bundle,),
            problem_manifest=manifest,
            problem_manifest_digest=route_subject.problem_manifest_digest,
            validation_execution_resolver=reopened.validation_execution_snapshot(),
            reproduction_execution_resolver=ReproductionExecutionSnapshot.from_issuances(
                replayed
            ),
            policy=policy,
            registry=registry,
        )
        repository.require_eligible(closure)
        return derive_claim_result(closure.digest, repository)


def run_generated_gf2_campaign(
    preparation: GeneratedGF2CampaignPreparation,
    workspace_root: Path | str,
    *,
    legacy_approval: Mapping[str, Any] | SemanticLockApproval,
    semantic_review_approval: Mapping[str, Any] | SemanticReviewApproval,
    preflight: Mapping[str, Any] | CampaignPreflightReceipt,
    activation: Mapping[str, Any] | CampaignActivationRecordV2,
) -> GeneratedGF2CampaignResult:
    """Run one exact case after parsing every caller-supplied authority record."""

    if type(preparation) is not GeneratedGF2CampaignPreparation:
        raise TypeError("preparation must be exact GeneratedGF2CampaignPreparation")
    config = _case(preparation.case)
    locker = _locker()
    failures = tuple(locker.check_outputs(ROOT))
    if failures:
        raise _fail("generated GF(2) lock preflight failed: " + "; ".join(failures))
    loaded = load_problem_package(
        preparation.published_root, approval=legacy_approval
    )
    loaded_campaign = load_campaign_package(
        preparation.published_root,
        registry=preparation.profile_registry,
        approval=semantic_review_approval,
        preflight=preflight,
        activation=activation,
    )
    if (
        not loaded.eligible_for_search
        or loaded.approval is None
        or not loaded_campaign.execution_ready
    ):
        raise _fail("explicit package and campaign lifecycle authority is required")
    if (
        loaded.manifest != loaded_campaign.problem_package.manifest
        or loaded.acceptance_policy
        != loaded_campaign.problem_package.acceptance_policy
        or loaded.validator_registry
        != loaded_campaign.problem_package.validator_registry
    ):
        raise _fail("legacy and generic package views differ")
    loaded.reverify()
    loaded_campaign.reverify(preparation.profile_registry)
    policy_preflight = require_policy_at_least_as_strong(
        loaded.acceptance_policy, loaded.acceptance_policy
    )
    if policy_preflight.comparison is not PolicyComparison.EQUAL:
        raise _fail("active policy is not exactly the reviewed policy")
    validators = parse_validator_workflow_lock(
        preparation.source_root,
        loaded,
        repository_root=ROOT,
        required_capabilities=(
            locker.PRIMARY_CAPABILITY,
            locker.INDEPENDENT_CAPABILITY,
        ),
        expected_interface_version=locker.LOCK_INTERFACE_VERSION,
    )
    reproducer_lock = parse_reproduction_lock(
        preparation.source_root,
        loaded,
        repository_root=ROOT,
        expected_interface_version=locker.LOCK_INTERFACE_VERSION,
    )
    fixed_payloads = resolve_locked_component_payloads(validators.components, ROOT)
    validator_executor = LocalExecutor(
        additional_read_paths=(preparation.source_root, preparation.published_root)
    )
    execution_policy = preparation.profile.execution_policy
    python_path = Path(sys.executable).resolve(strict=True)
    campaign_executor = BoundedLocalCampaignExecutor(
        max_stdout_bytes=execution_policy.max_stdout_bytes,
        max_stderr_bytes=execution_policy.max_stderr_bytes,
        max_output_file_bytes=execution_policy.max_output_file_bytes,
        max_aggregate_output_bytes=execution_policy.max_aggregate_output_bytes,
        max_output_entries=execution_policy.max_output_entries,
        external_executables={"sealed-python": python_path},
    )
    if campaign_executor.execution_policy != execution_policy:
        raise _fail("campaign executor differs from the reviewed V2 policy")
    assert loaded_campaign.activation is not None
    timestamp = _latest(
        FIXED_TIMESTAMP,
        loaded.approval.approved_at,
        loaded_campaign.activation.activated_at,
    )
    campaign = _campaign_spec(preparation, loaded)
    manifest_digest = sha256_digest(canonical_json_bytes(loaded.manifest.to_dict()))
    workspace_parent = Path(workspace_root)
    workspace_parent.mkdir(parents=True, exist_ok=False)
    runtime_root = workspace_parent / "runtime"
    with RuntimeWorkspace(runtime_root, timestamp_factory=lambda: timestamp) as workspace:
        if workspace.storage.put_bytes(preparation.statement_payload) != (
            preparation.statement.payload_digest
        ):
            raise _fail("statement payload CAS binding differs")
        for record in (
            loaded.approval,
            loaded.manifest,
            loaded.acceptance_policy,
            loaded.validator_registry,
            policy_preflight,
            preparation.statement,
            preparation.root_claim,
            campaign,
        ):
            workspace.persist_typed_record(record)
        campaign_activation = workspace.activate_campaign(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=manifest_digest,
            semantic_approval_digest=loaded.approval.digest,
            policy_comparison_digest=policy_preflight.digest,
            activated_at=timestamp,
        )
        run_policy = CampaignRunPolicy.from_campaign_plan(
            loaded_campaign.campaign_plan,
            allowed_edge_kinds=(config["edge_kind"],),
        ).with_digest()
        command = preparation.command_spec
        action = CampaignCandidateAction(
            campaign_plan_digest=loaded_campaign.campaign_plan.digest,
            campaign_spec_digest=campaign.digest,
            root_claim_digest=preparation.root_claim.claim_digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=command.strategy_id,
            expected_edge_kind=config["edge_kind"],
            root_leverage=1,
            probability_of_progress=1,
            checkability=1,
            information_gain=1,
            reuse_value=1,
            diversity_bonus=0,
            expected_cost=1,
            correlation_penalty=0,
        ).with_digest()
        evaluator = _RouteEvaluator(
            workspace=workspace,
            workspace_parent=workspace_parent,
            preparation=preparation,
            loaded=loaded,
            loaded_campaign=loaded_campaign,
            campaign_activation=campaign_activation,
            validators=validators,
            fixed_payloads=fixed_payloads,
            reproducer_lock=reproducer_lock,
            validator_executor=validator_executor,
            timestamp=timestamp,
            manifest_digest=manifest_digest,
            run_policy=run_policy,
            action=action,
        )

        def telemetry(request: CampaignTelemetryRequest) -> TelemetryContext:
            entry = next(
                item
                for item in loaded.validator_registry.validator_entries
                if item.capability == locker.PRIMARY_CAPABILITY
            )
            return _telemetry(
                preparation,
                loaded,
                strategy=request.action.strategy_id,
                scheduler_digest=request.prepared.run_policy.digest,
                action_digests=request.decision.candidate_action_digests,
                selected_digest=request.action.action_digest,
                attempts_used=request.attempts_used_before,
                attempts_remaining=request.attempts_remaining_after,
                validator_digest=entry.validator_digest,
                seed=0,
            )

        runner = CampaignRunner(
            workspace,
            executor=campaign_executor,
            domain_registry=preparation.domain_registry,
            profile_registry=preparation.profile_registry,
            telemetry_factory=telemetry,
            leaf_route_evaluator=evaluator,
            timestamp_factory=lambda: timestamp,
        )
        prepared = runner.prepare(
            loaded_package=loaded_campaign,
            campaign_activation_digest=campaign_activation.digest,
            root_claim_digest=preparation.root_claim.claim_digest,
            run_policy=run_policy,
            command_specs=(command,),
            actions=(action,),
        )
        runner_result = runner.run(prepared)
        route = evaluator.completed
        expected_status = ClaimStatus(config["status"])
        if (
            route is None
            or runner_result.status is not expected_status
            or runner_result.closure != route.closure
            or runner.resume(prepared) != runner_result
        ):
            raise _fail("generic runner did not derive and replay the exact route")
        if len(runner_result.output_bindings) != 1:
            raise _fail("campaign did not bind exactly one producer output")
        binding = runner_result.output_bindings[0]
        if binding.artifact_digest is None:
            raise _fail("producer output was not imported")
        candidate = cast(
            Artifact,
            workspace.load_typed_record(
                binding.artifact_digest, expected_type=Artifact
            ),
        )
        candidate_payload = workspace.storage.get_bytes(candidate.payload_digest)
        certificate = (
            GF2SolutionCertificate.from_bytes(candidate_payload)
            if preparation.case == "positive"
            else GF2InconsistencyCertificate.from_bytes(candidate_payload)
        )
        receipts = tuple(
            item
            for item in campaign_records(workspace, ProducerIsolationReceiptV2)
            if item.attempt_id == binding.attempt_id
        )
        if len(receipts) != 1:
            raise _fail("producer attempt lacks one V2 isolation receipt")
        producer_receipt = receipts[0]
        if (
            producer_receipt.raw_exit_status != "succeeded"
            or producer_receipt.raw_exit_code != 0
            or producer_receipt.expected_exit_code != 0
            or producer_receipt.timed_out
            or producer_receipt.input_artifact_digests
            != (preparation.statement.artifact_digest,)
            or not producer_receipt.repository_package_withheld
            or producer_receipt.ambient_runtime_content_frozen
            or producer_receipt.originality_claimed
        ):
            raise _fail("V2 isolation receipt does not preserve exact raw semantics")
        execution_root = workspace.layout.runs / binding.attempt_id / "execution-0"
        expected_input = (
            execution_root
            / "inputs"
            / f"0000-{preparation.statement.payload_digest[7:]}.bin"
        )
        if (
            expected_input.read_bytes() != preparation.statement_payload
            or tuple((execution_root / "work").iterdir())
        ):
            raise _fail("producer received undeclared work/package content")
        if workspace.storage.put_bytes(route.bundle.archive_bytes) != (
            route.bundle.bundle_digest
        ):
            raise _fail("reproduction bundle CAS identity differs")
        workspace.validate_integrity()
        semantic_result = derive_claim_result(route.closure, route.repository)
    reopened_result = _reopen_and_reverify(
        runtime_root=runtime_root,
        workspace_parent=workspace_parent,
        preparation=preparation,
        loaded=loaded,
        route=route,
        reproducer_lock=reproducer_lock,
        executor=validator_executor,
        timestamp=timestamp,
    )
    if reopened_result != semantic_result:
        raise _fail("reopened ClaimResultIdentity differs")
    loaded.reverify()
    loaded_campaign.reverify(preparation.profile_registry)
    return GeneratedGF2CampaignResult(
        preparation=preparation,
        package=loaded,
        loaded_campaign_package=loaded_campaign,
        campaign_spec=campaign,
        campaign_activation=campaign_activation,
        runner_result=runner_result,
        candidate=candidate,
        certificate=certificate,
        producer_receipt=producer_receipt,
        route=route,
        status=expected_status,
        semantic_result=semantic_result,
        reopened_semantic_result=reopened_result,
        policy_preflight=policy_preflight,
        runtime_root=runtime_root,
    )


def main(arguments: Sequence[str] | None = None) -> int:
    del arguments
    print(
        "Use prepare_generated_gf2_campaign/run_generated_gf2_campaign with "
        "caller-supplied lifecycle authority.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
