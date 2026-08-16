#!/usr/bin/env python3
"""Run the repository-withheld ``S(2,2,2,2,2,2)`` calibration.

The public API is deliberately split at the authority boundary:

``prepare_spider_s2x6_campaign``
    Builds and immutably publishes the generic campaign package.  It creates
    no approval, preflight receipt, or activation record.

``run_spider_s2x6_campaign``
    Accepts explicit legacy and generic lifecycle records, reverifies the
    complete package closure, and then executes the reviewed discovery command
    with ProofGraph's production local campaign executor.  The producer sees
    only the exact instance and its finite node budget.  All evidence authority
    comes from locked RuntimeWorkspace validation and reproduction receipts.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import import_module
import json
from pathlib import Path
import sys
import tempfile
from types import MappingProxyType
from typing import Any, Mapping, Sequence, cast


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from proofgraph.audit import audit_lean_sources, make_audit_record  # noqa: E402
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
    CandidateProvenanceRequest,
    LeafRouteEvaluation,
    LeafRouteRequest,
    NodeCommandSpec,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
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
    CampaignOutcome,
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
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorResultChannel,
    ValidatorStorageClass,
)
from proofgraph.observation import (  # noqa: E402
    CampaignObservationSnapshot,
    CampaignObserver,
    persist_campaign_dossier,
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
    require_lean_artifact_verifier_output,
    require_policy_at_least_as_strong,
    require_reproductions,
    resolve_required_validators,
)
from proofgraph.report import CampaignDossier, ClaimAssessment  # noqa: E402
from proofgraph.reproduction import (  # noqa: E402
    ReproductionExecutionSnapshot,
    ReproductionIssuance,
    canonical_reproduction_output_manifest,
    run_and_issue_reproduction,
)
from proofgraph.runtime import (  # noqa: E402
    RuntimeWorkspace,
    TelemetryContext,
    ValidationExecutionSnapshot,
)
from proofgraph_spiders.discovery_domain import (  # noqa: E402
    canonical_instance_scope,
    spider_discovery_domain_registration,
)
from proofgraph_spiders.models import (  # noqa: E402
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)
from tools.campaign_runtime_support import (  # noqa: E402
    ArtifactValidationEvidence,
    LockedReproductionCommands,
    LockedValidatorWorkflows,
    execute_artifact_validation,
    make_execution_request,
    parse_reproduction_lock,
    parse_validator_workflow_lock,
    recompute_leaf_route_subject,
    resolve_locked_component_payloads,
    resolve_pinned_lean,
    strict_json_object_file,
)


PACKAGE_DIRECTORY = "spider_s2x6_discovery_calibration"
FIXED_TIMESTAMP = "2026-08-14T12:00:00Z"
PACKAGE_LOCK_INTERFACE = "proofgraph.package-lock/2"
STATEMENT_KIND = "core/FormalStatement@1"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"


class SpiderS2X6CampaignError(IntegrityError):
    """The exact S2x6 production calibration failed closed."""


def _fail(message: str) -> SpiderS2X6CampaignError:
    return SpiderS2X6CampaignError(message)


def _locker() -> Any:
    """Load the generated package contract lazily during repository assembly."""

    try:
        return import_module("tools.lock_spider_s2x6_package")
    except Exception as exc:
        raise _fail("the generated S2x6 package locker is unavailable") from exc


@dataclass(frozen=True, slots=True)
class SpiderS2X6CampaignPreparation:
    """Purely prepared campaign material, with no minted authority records."""

    source_root: Path
    published_root: Path
    build: CampaignPackageBuild
    profile: ProblemProfile
    profile_registry: ProblemProfileRegistry
    domain_registry: DomainPackRegistry
    instance: SixArmSpiderInstance
    logical_scope: ScopeRef
    statement: Artifact
    statement_payload: bytes
    root_claim: Claim
    command_spec: NodeCommandSpec


@dataclass(frozen=True, slots=True)
class SpiderS2X6RouteEvidence:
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


@dataclass(frozen=True, slots=True)
class SpiderS2X6CampaignResult:
    preparation: SpiderS2X6CampaignPreparation
    package: LoadedProblemPackage
    loaded_campaign_package: LoadedCampaignPackage
    campaign_spec: CampaignSpec
    campaign_activation: CampaignActivationRecord
    runner_result: CampaignRunResult
    candidate: Artifact
    certificate: GracefulLabelingCertificate
    route: SpiderS2X6RouteEvidence
    status: ClaimStatus
    dossier: CampaignDossier
    observation: CampaignObservationSnapshot
    reopened_observation: CampaignObservationSnapshot
    policy_preflight: PolicyComparisonRecord
    runtime_root: Path


@dataclass(frozen=True, slots=True)
class _LeanWitnessEvidence:
    source: bytes
    audit_output: bytes
    source_digest: str
    audit_output_digest: str
    theorem_name: str
    theorem_type: str
    command_digest: str
    audit_result: Any | None = None


def _utc(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except (TypeError, ValueError) as exc:
        raise _fail("lifecycle timestamps must be canonical UTC instants") from exc
    if parsed.tzinfo != timezone.utc:
        raise _fail("lifecycle timestamps must use UTC")
    return parsed


def _latest_timestamp(*values: str) -> str:
    selected = max(values, key=_utc)
    # Parsing above rejects malformed values.  Returning an existing spelling
    # preserves the exact externally supplied authority timestamp.
    return selected


def _package_contract() -> tuple[Any, ...]:
    locker = _locker()
    required = (
        "PACKAGE_ID",
        "DOMAIN_PACK_AND_VERSION",
        "CANDIDATE_KIND",
        "SEMANTIC_CAPABILITY",
        "PRIMARY_CAPABILITY",
        "INDEPENDENT_CAPABILITY",
        "LEAN_CAPABILITY",
        "LOCK_INTERFACE_VERSION",
        "check_outputs",
        "discovery_command_spec",
        "production_profile",
    )
    missing = tuple(name for name in required if not hasattr(locker, name))
    if missing:
        raise _fail("S2x6 package locker omits: " + ", ".join(missing))
    return tuple(getattr(locker, name) for name in required)


def prepare_spider_s2x6_campaign(
    package_root: Path | str,
    publication_root: Path | str,
    *,
    requested_by: str,
    requested_at: str,
) -> SpiderS2X6CampaignPreparation:
    """Build and publish an exact generic campaign package without approval."""

    (
        package_id,
        domain_pack_and_version,
        candidate_kind,
        _semantic_capability,
        _primary_capability,
        _independent_capability,
        _lean_capability,
        lock_interface,
        check_outputs,
        discovery_command_spec,
        production_profile,
    ) = _package_contract()
    if lock_interface != PACKAGE_LOCK_INTERFACE:
        raise _fail("S2x6 package uses an unsupported lock interface")
    failures = tuple(check_outputs(ROOT))
    if failures:
        raise _fail("S2x6 package lock preflight failed: " + "; ".join(failures))
    source = Path(package_root).resolve(strict=True)
    source_loaded = load_problem_package(source)
    if source_loaded.manifest.id != package_id:
        raise _fail("S2x6 package identity differs from its generated contract")

    instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
    scope_payload = canonical_instance_scope(instance)
    logical_scope = ScopeRef(
        domain_pack_and_version=domain_pack_and_version,
        normalized_scope_digest=sha256_digest(instance.to_bytes()),
        scope_payload=scope_payload,
    )
    statement_path = source / str(source_loaded.manifest.source["statement_snapshot"])
    statement_payload = statement_path.read_bytes()
    statement_lean = _static_lean_evidence(source)
    statement = Artifact(
        payload_digest=sha256_digest(statement_payload),
        kind=STATEMENT_KIND,
        problem_version=source_loaded.manifest.version,
        domain_pack_and_version=domain_pack_and_version,
        logical_scope=logical_scope,
        producer_attempt="semantic-lock",
        parent_artifact_digests=(),
        declared_trust_requirements={
            "acceptance_policy_digest": source_loaded.acceptance_policy.digest,
            "semantic_fingerprint": source_loaded.semantic_fingerprint,
        },
        provenance={
            "lean_validation": {
                "schema_version": 1,
                "locked_spec_digest": statement_lean.source_digest,
                "theorem_name": statement_lean.theorem_name,
                "theorem_type": statement_lean.theorem_type,
                "build_output_digest": statement_lean.audit_output_digest,
                "command_digest": statement_lean.command_digest,
            },
            "package_id": source_loaded.manifest.id,
            "semantic_fingerprint": source_loaded.semantic_fingerprint,
            "semantic_role": "root_statement",
        },
        media_type="text/markdown",
    ).with_digest()
    profile = production_profile(root=ROOT)
    command = discovery_command_spec(root=ROOT)
    if type(profile) is not ProblemProfile or type(command) is not NodeCommandSpec:
        raise _fail("S2x6 locker returned an invalid profile or command spec")
    profile.require_valid_digest()
    command.require_valid_digest()
    if (
        profile.domain_pack_and_version != domain_pack_and_version
        or profile.accepted_artifact_kinds.count(candidate_kind) != 1
        or len(profile.strategy_command_bindings) != 1
        or profile.strategy_command_bindings[0].command_spec_digest != command.digest
    ):
        raise _fail("S2x6 profile does not bind the exact discovery command")
    root_claim = Claim(
        problem_version=source_loaded.manifest.version,
        kind=profile.root_claim_kind,
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=logical_scope,
    ).with_digest()
    build = build_campaign_package(
        source,
        profile=profile,
        campaign_id="spider-s2x6-production-discovery",
        campaign_version="1.0.0",
        root_claim={"claim_digest": root_claim.claim_digest},
        budget=CampaignBudget(
            max_attempts=1,
            max_wall_time_seconds=30,
            max_retries_per_action=0,
        ),
        stop_policy=CampaignStopPolicy(stop_on_first_eligible_route=True),
        requested_by=requested_by,
        requested_at=requested_at,
    )
    published = publish_campaign_package(build, publication_root)
    profile_registry = ProblemProfileRegistry((profile,)).freeze()
    # Loading without authority is a deliberate assertion about the preparation
    # phase.  The object must remain semantically valid but non-executable.
    ungated = load_campaign_package(published, registry=profile_registry)
    if (
        not ungated.semantic_valid
        or ungated.approved
        or ungated.execution_ready
        or ungated.approval is not None
        or ungated.preflight is not None
        or ungated.activation is not None
    ):
        raise _fail("campaign preparation crossed the external authority boundary")
    domain_registry = DomainPackRegistry((spider_discovery_domain_registration(),))
    return SpiderS2X6CampaignPreparation(
        source_root=source,
        published_root=published,
        build=build,
        profile=profile,
        profile_registry=profile_registry,
        domain_registry=domain_registry,
        instance=instance,
        logical_scope=logical_scope,
        statement=statement,
        statement_payload=statement_payload,
        root_claim=root_claim,
        command_spec=command,
    )


def _campaign_spec(
    preparation: SpiderS2X6CampaignPreparation,
    loaded: LoadedProblemPackage,
) -> CampaignSpec:
    approval = loaded.approval
    if approval is None:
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
        human_approval_policy={"approval_digest": approval.digest},
        publication_policy={"release": False},
    ).with_digest()


def _telemetry(
    preparation: SpiderS2X6CampaignPreparation,
    loaded: LoadedProblemPackage,
    *,
    strategy: str,
    scheduler_policy_digest: str,
    candidate_action_digests: tuple[str, ...],
    selected_action_digest: str,
    selection_probability: float,
    attempts_used: int,
    attempts_remaining: int,
    validator_digest: str,
    random_seed: int,
) -> TelemetryContext:
    locker = _locker()
    return TelemetryContext(
        problem_version=loaded.manifest.version,
        claim_digest=preparation.root_claim.claim_digest,
        problem_features={"arm_lengths": list(preparation.instance.arm_lengths)},
        problem_feature_extractor_digest=sha256_digest(
            b"proofgraph.spiders.discovery.s2x6.features/1"
        ),
        claim_features={"kind": preparation.root_claim.kind},
        claim_feature_extractor_digest=sha256_digest(
            b"proofgraph.spiders.discovery.s2x6.claim-features/1"
        ),
        representation_ids=(locker.CANDIDATE_KIND,),
        strategy_id=strategy,
        scheduler_policy_digest=scheduler_policy_digest,
        candidate_action_digests=candidate_action_digests,
        selected_action_digest=selected_action_digest,
        selection_probability=selection_probability,
        budget_state_before={"attempts_used": attempts_used},
        budget_state_after={"attempts_remaining": attempts_remaining},
        tool_and_model_versions={"discovery": "bounded-dfs-v1"},
        validator_digest=validator_digest,
        random_seed=random_seed,
        diagnostic_class="none",
        diagnostic_classifier_digest=sha256_digest(
            b"proofgraph.spiders.discovery.s2x6.diagnostic/1"
        ),
        coverage_delta={"candidate": 1},
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0,
        peak_memory_bytes=0,
    )


def _bundle_file(path: str, payload: bytes) -> BundleFile:
    media_type = (
        "application/json"
        if path.endswith((".json", ".yaml"))
        else "text/x-lean"
        if path.endswith(".lean")
        else "text/x-python"
        if path.endswith(".py")
        else "text/markdown"
        if path.endswith(".md")
        else "text/plain"
    )
    return BundleFile.from_bytes(
        path=path,
        payload=payload,
        media_type=media_type,
        executable=False,
    )


def _canonical_line(payload: bytes, *, label: str) -> Mapping[str, Any]:
    if not payload.endswith(b"\n") or b"\n" in payload[:-1]:
        raise _fail(f"{label} must be one canonical JSON line")
    try:
        value = json.loads(payload[:-1])
    except (UnicodeError, ValueError) as exc:
        raise _fail(f"{label} is not JSON") from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload[:-1]:
        raise _fail(f"{label} is not canonical JSON")
    return value


def _load_python_contract(path: Path, *, label: str) -> Mapping[str, Any]:
    """Read simple public constants from one locked Python implementation."""

    import importlib.util

    if path.is_symlink() or not path.is_file():
        raise _fail(f"{label} is not a regular locked file")
    spec = importlib.util.spec_from_file_location(
        "proofgraph_spider_s2x6_" + label.replace("-", "_"), path
    )
    if spec is None or spec.loader is None:
        raise _fail(f"{label} cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    previous_dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous_dont_write_bytecode
    return MappingProxyType(vars(module))


def _render_candidate_lean(
    preparation: SpiderS2X6CampaignPreparation,
    candidate_payload: bytes,
) -> _LeanWitnessEvidence:
    renderer = _load_python_contract(
        preparation.source_root / "render_candidate_lean.py",
        label="candidate_renderer",
    )
    render = renderer.get("render")
    if not callable(render):
        raise _fail("locked candidate renderer omits render(bytes)")
    source = render(candidate_payload)
    if type(source) is not bytes:
        raise _fail("candidate renderer did not return exact bytes")
    binder = _load_python_contract(
        preparation.source_root / "lean_artifact_validator.py",
        label="lean_binder",
    )
    theorem_name = binder.get("THEOREM_NAME")
    theorem_type = binder.get("THEOREM_TYPE")
    command_spec = binder.get("COMMAND_SPEC")
    if (
        type(theorem_name) is not str
        or type(theorem_type) is not str
        or type(command_spec) is not dict
    ):
        raise _fail("locked Lean binder omits its theorem/command contract")
    audit_output = (
        f"{theorem_name} : {theorem_type}\n"
        f"'{theorem_name}' does not depend on any axioms\n"
    ).encode("utf-8")
    return _LeanWitnessEvidence(
        source=source,
        audit_output=audit_output,
        source_digest=sha256_digest(source),
        audit_output_digest=sha256_digest(audit_output),
        theorem_name=theorem_name,
        theorem_type=theorem_type,
        command_digest=sha256_digest(canonical_json_bytes(command_spec)),
    )


def _execute_candidate_lean(
    preparation: SpiderS2X6CampaignPreparation,
    candidate_payload: bytes,
    *,
    executor: LocalExecutor,
    temporary_parent: Path,
) -> _LeanWitnessEvidence:
    """Build and audit candidate-specific Lean bytes before provenance binding."""

    rendered = _render_candidate_lean(preparation, candidate_payload)
    audit_source = (
        preparation.source_root / "reproduction" / "Audit.lean"
    ).read_bytes()
    with tempfile.TemporaryDirectory(
        prefix="spider-s2x6-candidate-lean-", dir=temporary_parent
    ) as raw:
        temporary = Path(raw)
        build = make_execution_request(
            temporary / "build",
            (
                "lean",
                "-j",
                "1",
                "-o",
                "../output/Verification.olean",
                "Verification.lean",
            ),
            memory_bytes=8_589_934_592,
            timeout_seconds=60,
            environment={"LEAN_NUM_THREADS": "1"},
        )
        (build.working_directory / "Verification.lean").write_bytes(rendered.source)
        compiled = executor.execute(build)
        compiled_path = build.output_directory / "Verification.olean"
        if (
            compiled.exit_status != "succeeded"
            or compiled.exit_code != 0
            or compiled.stderr != b""
            or not compiled_path.is_file()
        ):
            raise _fail("candidate-specific Lean compilation failed")
        audit = make_execution_request(
            temporary / "audit",
            ("lean", "-j", "1", "Audit.lean"),
            memory_bytes=8_589_934_592,
            timeout_seconds=60,
            environment={"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."},
        )
        (audit.working_directory / "Verification.olean").write_bytes(
            compiled_path.read_bytes()
        )
        (audit.working_directory / "Audit.lean").write_bytes(audit_source)
        audited = executor.execute(audit)
        if (
            audited.exit_status != "succeeded"
            or audited.exit_code != 0
            or audited.stderr != b""
            or audited.stdout != rendered.audit_output
        ):
            raise _fail("candidate-specific Lean axiom audit failed")
        source_root = temporary / "sources"
        source_root.mkdir()
        (source_root / "Verification.lean").write_bytes(rendered.source)
        (source_root / "Audit.lean").write_bytes(audit_source)
        audit_result = audit_lean_sources(
            source_root=source_root,
            expected_source_digests={
                "Audit.lean": sha256_digest(audit_source),
                "Verification.lean": rendered.source_digest,
            },
            theorem_names=(rendered.theorem_name,),
            build_log=audited.stdout,
            policy=preparation.build.problem_package.acceptance_policy,
            expected_theorem_types={rendered.theorem_name: rendered.theorem_type},
        )
    if audit_result.status is not AuditStatus.AUDITED:
        raise _fail("candidate-specific Lean source audit failed")
    return _LeanWitnessEvidence(
        source=rendered.source,
        audit_output=audited.stdout,
        source_digest=rendered.source_digest,
        audit_output_digest=sha256_digest(audited.stdout),
        theorem_name=rendered.theorem_name,
        theorem_type=rendered.theorem_type,
        command_digest=rendered.command_digest,
        audit_result=audit_result,
    )


def _static_lean_evidence(package_root: Path) -> _LeanWitnessEvidence:
    source = (package_root / "reproduction" / "Verification.lean").read_bytes()
    binder = _load_python_contract(
        package_root / "lean_artifact_validator.py", label="lean_binder_static"
    )
    theorem_name = binder.get("THEOREM_NAME")
    theorem_type = binder.get("THEOREM_TYPE")
    command_spec = binder.get("COMMAND_SPEC")
    if (
        type(theorem_name) is not str
        or type(theorem_type) is not str
        or type(command_spec) is not dict
    ):
        raise _fail("locked Lean binder omits its static contract")
    audit_output = (
        f"{theorem_name} : {theorem_type}\n"
        f"'{theorem_name}' does not depend on any axioms\n"
    ).encode("utf-8")
    return _LeanWitnessEvidence(
        source=source,
        audit_output=audit_output,
        source_digest=sha256_digest(source),
        audit_output_digest=sha256_digest(audit_output),
        theorem_name=theorem_name,
        theorem_type=theorem_type,
        command_digest=sha256_digest(canonical_json_bytes(command_spec)),
    )


def _lean_context(
    *,
    artifact_role: str,
    artifact: Artifact,
    loaded: LoadedProblemPackage,
    entry: Any,
    evidence: _LeanWitnessEvidence,
) -> bytes:
    if artifact_role not in {"candidate", "statement"}:
        raise _fail("unsupported S2x6 Lean artifact role")
    return canonical_json_bytes(
        {
            "artifact_role": artifact_role,
            "build_output_digest": evidence.audit_output_digest,
            "command_digest": evidence.command_digest,
            "expected_artifact_kind": artifact.kind,
            "expected_payload_digest": artifact.payload_digest,
            "expected_payload_value": (
                artifact.payload_digest if artifact_role == "candidate" else None
            ),
            "locked_spec_digest": evidence.source_digest,
            "policy_digest": loaded.acceptance_policy.digest,
            "schema_version": 1,
            "semantic_fingerprint": loaded.semantic_fingerprint,
            "theorem_name": evidence.theorem_name,
            "theorem_type": evidence.theorem_type,
            "toolchain_digest": entry.toolchain_digest,
            "validator_digest": entry.validator_digest,
            "validator_implementation_digest": entry.implementation_digest,
        }
    )


def _dossier(
    *,
    campaign: CampaignSpec,
    loaded: LoadedProblemPackage,
    closure: ClosureRecord,
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    reproductions: tuple[ReproductionRecord, ...],
    timestamp: str,
) -> CampaignDossier:
    levels = tuple(item.level for item in reproductions)
    expected_levels = (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    )
    if levels != expected_levels:
        raise _fail("S2x6 dossier reproduction levels are not exact")
    assessment = ClaimAssessment(
        claim_digest=closure.claim_digest,
        logical_scope=closure.logical_scope,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        status=ClaimStatus.PROVED,
        trust_classification=TrustClassification.LEAN_KERNEL_VERIFIED,
        audit_status=AuditStatus.AUDITED,
        reproduction_levels=levels,
        eligible_closure_digest=closure.digest,
        stale=False,
    )
    return CampaignDossier(
        campaign_spec_digest=campaign.digest,
        problem_version=loaded.manifest.version,
        root=assessment,
        accepted_descendants=(),
        reportable_descendant_digests=(),
        outcome=CampaignOutcome.PROVED,
        remaining_frontier=(),
        blockers=(),
        resource_usage={
            "attempts": 1,
            "validator_stages": sum(
                len(item.stage_runs) for item in validation_executions
            ),
            "validator_workflows": len(validation_executions),
        },
        generated_at=timestamp,
    ).with_digest()


def _validator_trace_payloads(
    workspace: RuntimeWorkspace,
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    snapshot: ValidationExecutionSnapshot,
    policy_preflight: PolicyComparisonRecord,
) -> Mapping[str, bytes]:
    """Materialize the complete RuntimeWorkspace validator receipt closure."""

    payloads: dict[str, bytes] = {}
    records: dict[str, Mapping[str, Any]] = {}
    blobs: dict[str, bytes] = {}
    chains: list[Mapping[str, Any]] = []

    def add_record(kind: str, record_id: str, envelope: bytes) -> None:
        envelope_digest = sha256_digest(envelope)
        path = f"validator-trace/records/{record_id[7:]}.json"
        declaration = {
            "envelope_digest": envelope_digest,
            "kind": kind,
            "path": path,
            "record_id": record_id,
        }
        prior = records.get(record_id)
        if prior is not None and prior != declaration:
            raise _fail("validator trace record identity conflicts")
        records[record_id] = declaration
        payloads[path] = envelope

    def add_blob(digest: str, payload: bytes) -> None:
        if sha256_digest(payload) != digest:
            raise _fail("validator trace blob identity differs")
        prior = blobs.get(digest)
        if prior is not None and prior != payload:
            raise _fail("validator trace blob identity conflicts")
        blobs[digest] = payload
        payloads[f"validator-trace/blobs/{digest[7:]}.bin"] = payload

    add_record(
        "PolicyComparisonRecord",
        policy_preflight.digest,
        canonical_json_bytes(policy_preflight.to_dict()),
    )
    for evidence in validation_executions:
        if not evidence.receipts:
            raise _fail("validator execution chain is empty")
        chains.append(
            {
                "artifact_digest": evidence.validation.artifact_digest,
                "capability": evidence.receipts[0].capability,
                "execution_digests": [item.digest for item in evidence.receipts],
                "validation_record_digest": evidence.validation.digest,
                "workflow_spec_digest": evidence.receipts[0].workflow_spec_digest,
            }
        )
        add_record(
            "ValidationRecord",
            evidence.validation.digest,
            canonical_json_bytes(evidence.validation.to_dict()),
        )
        for receipt, stage in zip(
            evidence.receipts, evidence.stage_runs, strict=True
        ):
            add_record(
                "ValidatorExecutionRecord",
                receipt.digest,
                canonical_json_bytes(receipt.to_dict()),
            )
            command = snapshot.command_spec(receipt.command_spec_digest)
            workflow = snapshot.workflow(receipt.workflow_spec_digest)
            add_record(
                "ValidatorCommandSpec",
                command.digest,
                canonical_json_bytes(command.to_dict()),
            )
            add_record(
                "ValidatorWorkflowSpec",
                workflow.digest,
                canonical_json_bytes(workflow.to_dict()),
            )
            indexed_attempt = workspace.ledger.get_attempt(receipt.attempt_id).record
            add_record(
                indexed_attempt.kind,
                indexed_attempt.record_id,
                indexed_attempt.canonical_bytes,
            )
            attempt = type(stage.attempt_run.attempt).from_dict(
                json.loads(indexed_attempt.canonical_bytes)
            )
            related = (
                receipt.terminal_event_digest,
                attempt.node_spec_digest,
                attempt.configuration_digest,
                attempt.environment_digest,
                stage.attempt_run.telemetry_record_digest,
                attempt.campaign_activation_digest,
                attempt.campaign_spec_digest,
            )
            for record_id in related:
                indexed = workspace.ledger.get_record(record_id)
                add_record(indexed.kind, indexed.record_id, indexed.canonical_bytes)
            for binding in receipt.input_bindings:
                value = (
                    workspace.storage.get(binding.blob_digest)
                    if binding.storage_class is ValidatorStorageClass.ORDINARY
                    else workspace.storage.get_quarantined(binding.blob_digest)
                )
                add_blob(binding.blob_digest, value)
            add_blob(receipt.stdout_digest, stage.attempt_run.execution.stdout)
            add_blob(receipt.stderr_digest, stage.attempt_run.execution.stderr)
            result_payload = (
                stage.attempt_run.execution.stdout
                if command.result_channel is ValidatorResultChannel.STDOUT
                else stage.attempt_run.execution.stderr
                if command.result_channel is ValidatorResultChannel.STDERR
                else workspace.storage.get_quarantined(receipt.result_blob_digest)
            )
            add_blob(receipt.result_blob_digest, result_payload)
    payloads["validator-trace.json"] = canonical_json_bytes(
        {
            "blobs": [
                {
                    "digest": digest,
                    "path": f"validator-trace/blobs/{digest[7:]}.bin",
                }
                for digest in sorted(blobs)
            ],
            "policy_comparison_digest": policy_preflight.digest,
            "records": [records[key] for key in sorted(records)],
            "schema_version": 1,
            "validation_chains": sorted(
                chains, key=lambda item: cast(str, item["validation_record_digest"])
            ),
        }
    )
    return MappingProxyType(payloads)


def _package_payloads(package_root: Path) -> Mapping[str, bytes]:
    payloads: dict[str, bytes] = {}
    for path in sorted(package_root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            payloads[path.relative_to(package_root).as_posix()] = path.read_bytes()
    return MappingProxyType(payloads)


def _build_and_run_bundle(
    *,
    workspace: RuntimeWorkspace,
    workspace_parent: Path,
    preparation: SpiderS2X6CampaignPreparation,
    loaded: LoadedProblemPackage,
    loaded_campaign: LoadedCampaignPackage,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    statement: Artifact,
    statement_payload: bytes,
    candidate: Artifact,
    candidate_payload: bytes,
    edge: EvidenceEdge,
    dependency: Any,
    validations: tuple[ValidationRecord, ...],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    validation_snapshot: ValidationExecutionSnapshot,
    audit: AuditRecord,
    lean_evidence: _LeanWitnessEvidence,
    policy_preflight: PolicyComparisonRecord,
    validators: LockedValidatorWorkflows,
    fixed_payloads: Mapping[str, bytes],
    reproducer_lock: LockedReproductionCommands,
    executor: LocalExecutor,
    timestamp: str,
) -> tuple[VerifiedReproductionBundle, tuple[ReproductionIssuance, ...]]:
    verifier_path = ROOT / "tools" / "verify_spider_s2x6_result.py"
    if not verifier_path.is_file():
        raise _fail("locked S2x6 offline verifier source is unavailable")
    generic_approval = loaded_campaign.approval
    generic_preflight = loaded_campaign.preflight
    generic_activation = loaded_campaign.activation
    if (
        loaded.approval is None
        or generic_approval is None
        or generic_preflight is None
        or generic_activation is None
    ):
        raise _fail("S2x6 bundle cannot omit lifecycle authority")
    payloads: dict[str, bytes] = {
        "Verification.lean": lean_evidence.source,
        "acceptance-policy.json": canonical_json_bytes(
            loaded.acceptance_policy.to_dict()
        ),
        "artifact-candidate.json": canonical_json_bytes(candidate.to_dict()),
        "artifact-statement.json": canonical_json_bytes(statement.to_dict()),
        "audit.json": canonical_json_bytes(audit.to_dict()),
        "candidate.json": candidate_payload,
        "campaign-activation-v2.json": canonical_json_bytes(
            generic_activation.to_dict()
        ),
        "campaign-plan.json": canonical_json_bytes(
            loaded_campaign.campaign_plan.to_dict()
        ),
        "campaign-preflight.json": canonical_json_bytes(
            generic_preflight.to_dict()
        ),
        "claim.json": canonical_json_bytes(claim.to_dict()),
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        "edge.json": canonical_json_bytes(edge.to_dict()),
        "lean-toolchain": (preparation.source_root / "lean-toolchain").read_bytes(),
        "package-lock-root.json": canonical_json_bytes(
            loaded_campaign.package_lock_root.to_dict()
        ),
        "policy-comparison.json": canonical_json_bytes(policy_preflight.to_dict()),
        "problem-manifest.json": canonical_json_bytes(loaded.manifest.to_dict()),
        "problem-profile.json": canonical_json_bytes(preparation.profile.to_dict()),
        "reproduction_commands.lock.json": (
            preparation.source_root / "reproduction_commands.lock.json"
        ).read_bytes(),
        "route-subject.json": canonical_json_bytes(route_subject.to_dict()),
        "semantic-approval.json": canonical_json_bytes(loaded.approval.to_dict()),
        "semantic-review-approval.json": canonical_json_bytes(
            generic_approval.to_dict()
        ),
        "semantic-review-request.json": canonical_json_bytes(
            loaded_campaign.semantic_review_request.to_dict()
        ),
        "statement.md": statement_payload,
        "validations.json": canonical_json_bytes(
            {
                "schema_version": 1,
                "validation_records": [
                    item.to_dict()
                    for item in sorted(validations, key=lambda value: value.digest)
                ],
            }
        ),
        "validator-registry.json": canonical_json_bytes(
            loaded.validator_registry.to_dict()
        ),
        "validator_implementations.lock.json": (
            preparation.source_root / "validator_implementations.lock.json"
        ).read_bytes(),
        "verify_result.py": verifier_path.read_bytes(),
    }
    payloads.update(
        _validator_trace_payloads(
            workspace,
            validation_executions,
            validation_snapshot,
            policy_preflight,
        )
    )
    for path, payload in _package_payloads(preparation.source_root).items():
        payloads[f"referee/package/{path}"] = payload
    for label, record in (
        ("route-subject.json", route_subject),
        ("artifact-statement.json", statement),
        ("artifact-candidate.json", candidate),
        ("claim.json", claim),
        ("edge.json", edge),
        ("dependency-closure.json", dependency),
        ("audit.json", audit),
        ("policy-comparison.json", policy_preflight),
        ("external-semantic-approval.json", loaded.approval),
        ("semantic-review-approval.json", generic_approval),
        ("campaign-preflight.json", generic_preflight),
        ("campaign-activation-v2.json", generic_activation),
    ):
        payloads[f"referee/evidence/{label}"] = canonical_json_bytes(
            record.to_dict()
        )
    for index, record in enumerate(sorted(validations, key=lambda item: item.digest)):
        payloads[f"referee/evidence/validation-{index:02d}.json"] = (
            canonical_json_bytes(record.to_dict())
        )
    for component in validators.components:
        component_payload = fixed_payloads.get(component.digest)
        if (
            type(component_payload) is not bytes
            or len(component_payload) != component.byte_length
            or sha256_digest(component_payload) != component.digest
        ):
            raise _fail(f"locked component bytes are unavailable: {component.path}")
        mirror = f"referee/repository/{component.path}"
        if mirror in payloads and payloads[mirror] != component_payload:
            raise _fail(f"locked component mirror conflicts: {component.path}")
        payloads[mirror] = component_payload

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
            "campaign_activation_digest": generic_activation.digest,
            "candidate_payload_digest": candidate.payload_digest,
            "legacy_approval_digest": loaded.approval.digest,
            "network": "disabled",
            "package_lock_root_digest": loaded_campaign.package_lock_root.digest,
            "semantic_review_approval_digest": generic_approval.digest,
        },
        citation={"citation": loaded.manifest.source["citation"]},
        license={
            "status": "repository license not declared",
            "use": "S2x6 production discovery calibration",
        },
    ).with_digest()
    bundle = verify_bundle(build_bundle(manifest, payloads))
    issuances: list[ReproductionIssuance] = []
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
            output_directory=workspace_parent / "reproduction-output" / level.value,
            timestamp=timestamp,
            environment=(
                {"LEAN_NUM_THREADS": "1"}
                if level is ReproductionLevel.BUILD_REPRODUCTION
                else None
            ),
            executor=executor,
        )
        if (
            issuance.execution_record.exit_status != "succeeded"
            or issuance.execution_record.exit_code != 0
        ):
            raise _fail(f"authoritative {level.value} reproduction failed")
        workspace.persist_typed_record(issuance.reproduction_record)
        workspace.persist_typed_record(issuance.execution_record)
        issuances.append(issuance)
    result = issuances[0]
    if result.stderr != b"" or _canonical_line(
        result.stdout, label="offline S2x6 result report"
    ).get("accepted") is not True:
        raise _fail("offline S2x6 result verifier rejected the capsule")
    if issuances[1].stdout != b"" or issuances[1].stderr != b"":
        raise _fail("direct S2x6 Lean reproduction was not silent")
    return bundle, tuple(issuances)


class _SpiderRouteEvaluator:
    """One-shot authoritative validator/reproducer for the imported leaf."""

    def __init__(
        self,
        *,
        workspace: RuntimeWorkspace,
        workspace_parent: Path,
        preparation: SpiderS2X6CampaignPreparation,
        loaded: LoadedProblemPackage,
        loaded_campaign: LoadedCampaignPackage,
        campaign: CampaignSpec,
        campaign_activation: CampaignActivationRecord,
        policy_preflight: PolicyComparisonRecord,
        validators: LockedValidatorWorkflows,
        fixed_payloads: Mapping[str, bytes],
        reproducer_lock: LockedReproductionCommands,
        validator_executor: LocalExecutor,
        lean_path: Path,
        timestamp: str,
        manifest_digest: str,
        run_policy: CampaignRunPolicy,
        action: CampaignCandidateAction,
        candidate_lean_cache: Mapping[str, _LeanWitnessEvidence],
    ) -> None:
        self.workspace = workspace
        self.workspace_parent = workspace_parent
        self.preparation = preparation
        self.loaded = loaded
        self.loaded_campaign = loaded_campaign
        self.campaign = campaign
        self.campaign_activation = campaign_activation
        self.policy_preflight = policy_preflight
        self.validators = validators
        self.fixed_payloads = fixed_payloads
        self.reproducer_lock = reproducer_lock
        self.validator_executor = validator_executor
        self.lean_path = lean_path
        self.timestamp = timestamp
        self.manifest_digest = manifest_digest
        self.run_policy = run_policy
        self.action = action
        self.candidate_lean_cache = candidate_lean_cache
        self.completed: SpiderS2X6RouteEvidence | None = None

    def _validation_telemetry(
        self,
        *,
        capability: str,
        validator_digest: str,
        spec: Any,
        index: int,
    ) -> TelemetryContext:
        return _telemetry(
            self.preparation,
            self.loaded,
            strategy=f"authoritative-validator:{capability}:{spec.stage}",
            scheduler_policy_digest=self.run_policy.digest,
            candidate_action_digests=(self.action.action_digest,),
            selected_action_digest=self.action.action_digest,
            selection_probability=1,
            attempts_used=1,
            attempts_remaining=0,
            validator_digest=validator_digest,
            random_seed=index,
        )

    def _dynamic_inputs(
        self,
        *,
        capability: str,
        artifact_role: str,
        artifact: Artifact,
        lean_evidence: _LeanWitnessEvidence,
        entry: Any,
    ) -> Mapping[str, bytes]:
        workflow = self.validators.workflows_by_capability[capability]
        automatic = {"artifact_envelope", "artifact_payload"}
        roles = {
            role
            for digest in workflow.command_spec_digests
            for role in self.validators.command_specs[digest].dynamic_input_roles
            if role not in automatic
        }
        known = {
            "validator_context": _lean_context(
                artifact_role=artifact_role,
                artifact=artifact,
                loaded=self.loaded,
                entry=entry,
                evidence=lean_evidence,
            )
        }
        unknown = roles - set(known)
        if unknown:
            raise _fail(
                f"S2x6 {capability} workflow has unknown dynamic roles: "
                + ", ".join(sorted(unknown))
            )
        return MappingProxyType({role: known[role] for role in roles})

    def _validate(
        self,
        *,
        artifact_role: str,
        artifact: Artifact,
        payload: bytes,
        lean_evidence: _LeanWitnessEvidence,
    ) -> tuple[ArtifactValidationEvidence, ...]:
        registry = {
            entry.capability: entry
            for entry in self.loaded.validator_registry.validator_entries
        }
        selected: list[ArtifactValidationEvidence] = []
        required = resolve_required_validators(
            self.loaded.acceptance_policy,
            self.loaded.validator_registry,
            artifact.kind,
        )
        expected_capabilities = (
            {_locker().SEMANTIC_CAPABILITY}
            if artifact_role == "statement"
            else {
                _locker().PRIMARY_CAPABILITY,
                _locker().INDEPENDENT_CAPABILITY,
                _locker().LEAN_CAPABILITY,
            }
            if artifact_role == "candidate"
            else set()
        )
        if {entry.capability for entry in required} != expected_capabilities:
            raise _fail(
                f"{artifact_role} policy does not require the exact S2x6 validators"
            )
        for entry in required:
            workflow = self.validators.workflows_by_capability.get(entry.capability)
            if workflow is None:
                raise _fail(f"missing locked workflow for {entry.capability}")
            dynamic = self._dynamic_inputs(
                capability=entry.capability,
                artifact_role=artifact_role,
                artifact=artifact,
                lean_evidence=lean_evidence,
                entry=entry,
            )
            observed = execute_artifact_validation(
                workspace=self.workspace,
                activation=self.campaign_activation,
                artifact=artifact,
                artifact_payload=payload,
                capability=entry.capability,
                workflow=workflow,
                command_specs=self.validators.command_specs,
                fixed_payloads=self.fixed_payloads,
                dynamic_payloads=dynamic,
                executor=self.validator_executor,
                telemetry_factory=(
                    lambda spec, index, entry=entry: self._validation_telemetry(
                        capability=entry.capability,
                        validator_digest=entry.validator_digest,
                        spec=spec,
                        index=index,
                    )
                ),
                attempt_id_prefix=(
                    "spider-s2x6-validator-"
                    + artifact_role
                    + "-"
                    + entry.capability.rsplit(".", 1)[-1]
                ),
                scheduled_at=self.timestamp,
            )
            if entry.capability == _locker().LEAN_CAPABILITY:
                require_lean_artifact_verifier_output(
                    observed.validation.result,
                    artifact=artifact,
                    entry=registry[entry.capability],
                    policy=self.loaded.acceptance_policy,
                )
            selected.append(observed)
        return tuple(selected)

    def __call__(self, request: LeafRouteRequest) -> LeafRouteEvaluation | None:
        if self.completed is not None:
            return LeafRouteEvaluation(
                closure=self.completed.closure,
                repository=self.completed.repository,
            )
        if request.decoded_payload.__class__ is not GracefulLabelingCertificate:
            raise _fail("domain registry did not decode an exact graceful certificate")
        candidate = request.imported_candidate.artifact
        candidate_payload = self.workspace.storage.get_bytes(candidate.payload_digest)
        if GracefulLabelingCertificate.from_bytes(candidate_payload) != (
            request.decoded_payload
        ):
            raise _fail("decoded S2x6 candidate differs from imported bytes")

        # Candidate-specific source is deterministic from exact candidate
        # bytes.  The generic runner's import-provenance hook must have bound
        # these identities before import; validation never replaces an Artifact.
        candidate_lean = self.candidate_lean_cache.get(candidate.payload_digest)
        if candidate_lean is None:
            raise _fail("candidate-specific Lean preparation is unavailable")
        if _render_candidate_lean(self.preparation, candidate_payload).source != (
            candidate_lean.source
        ):
            raise _fail("candidate-specific Lean source failed deterministic replay")
        lean_provenance = candidate.provenance.get("lean_validation")
        expected_provenance = {
            "schema_version": 1,
            "locked_spec_digest": candidate_lean.source_digest,
            "theorem_name": candidate_lean.theorem_name,
            "theorem_type": candidate_lean.theorem_type,
            "build_output_digest": candidate_lean.audit_output_digest,
            "command_digest": candidate_lean.command_digest,
        }
        if lean_provenance != expected_provenance:
            raise _fail("imported candidate lacks exact generated Lean provenance")

        statement_lean = _static_lean_evidence(self.preparation.source_root)
        for spec in self.validators.command_specs.values():
            self.workspace.persist_typed_record(spec)
        for workflow in self.validators.workflows_by_capability.values():
            self.workspace.persist_typed_record(workflow)
        validation_executions = (
            *self._validate(
                artifact_role="statement",
                artifact=self.preparation.statement,
                payload=self.preparation.statement_payload,
                lean_evidence=statement_lean,
            ),
            *self._validate(
                artifact_role="candidate",
                artifact=candidate,
                payload=candidate_payload,
                lean_evidence=candidate_lean,
            ),
        )
        snapshot = self.workspace.validation_execution_snapshot()
        records = tuple(item.validation for item in validation_executions)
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
                    item for item in records if item.artifact_digest == artifact_digest
                ),
                policy=self.loaded.acceptance_policy,
                registry=self.loaded.validator_registry,
                execution_resolver=snapshot,
                problem_manifest_digest=self.manifest_digest,
            )
        )
        if {item.digest for item in validations} != {item.digest for item in records}:
            raise _fail("S2x6 validations do not cover the exact dependency artifacts")

        route_subject = recompute_leaf_route_subject(
            self.preparation.root_claim,
            request.edge,
            request.dependency_closure,
            ClaimStatus.PROVED,
            self.loaded,
        )
        registry = {
            entry.capability: entry
            for entry in self.loaded.validator_registry.validator_entries
        }
        audit_result = candidate_lean.audit_result
        if audit_result is None or audit_result.status is not AuditStatus.AUDITED:
            raise _fail("S2x6 locked Lean dependency audit failed")
        audit = make_audit_record(
            audit_result,
            subject_digest=request.dependency_closure.digest,
            policy=self.loaded.acceptance_policy,
            auditor_digest=registry[AUDIT_CAPABILITY].validator_digest,
            toolchain_digest=registry[AUDIT_CAPABILITY].toolchain_digest,
            environment_digest=sha256_digest(
                canonical_json_bytes(
                    {
                        "candidate_lean_source_digest": candidate_lean.source_digest,
                        "isolation": self.validator_executor.isolation_backend,
                        "lean_binary_digest": sha256_digest(self.lean_path.read_bytes()),
                        "network": "disabled",
                    }
                )
            ),
            timestamp=self.timestamp,
        )
        bundle, issuances = _build_and_run_bundle(
            workspace=self.workspace,
            workspace_parent=self.workspace_parent,
            preparation=self.preparation,
            loaded=self.loaded,
            loaded_campaign=self.loaded_campaign,
            route_subject=route_subject,
            claim=self.preparation.root_claim,
            statement=self.preparation.statement,
            statement_payload=self.preparation.statement_payload,
            candidate=candidate,
            candidate_payload=candidate_payload,
            edge=request.edge,
            dependency=request.dependency_closure,
            validations=validations,
            validation_executions=validation_executions,
            validation_snapshot=snapshot,
            audit=audit,
            lean_evidence=candidate_lean,
            policy_preflight=self.policy_preflight,
            validators=self.validators,
            fixed_payloads=self.fixed_payloads,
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
        closure = ClosureRecord(
            claim_digest=self.preparation.root_claim.claim_digest,
            logical_scope=self.preparation.logical_scope,
            acceptance_policy_digest=self.loaded.acceptance_policy.digest,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            closure_validator_digest=registry[CLOSURE_CAPABILITY].validator_digest,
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
        self.completed = SpiderS2X6RouteEvidence(
            route_subject=route_subject,
            validations=validations,
            validation_executions=validation_executions,
            validation_snapshot=snapshot,
            audit=audit,
            bundle=bundle,
            reproduction_issuances=issuances,
            reproduction_snapshot=reproduction_snapshot,
            closure=closure,
            repository=repository,
        )
        return LeafRouteEvaluation(closure=closure, repository=repository)


def _reopen_and_reverify(
    *,
    runtime_root: Path,
    workspace_parent: Path,
    preparation: SpiderS2X6CampaignPreparation,
    loaded: LoadedProblemPackage,
    campaign: CampaignSpec,
    route: SpiderS2X6RouteEvidence,
    reproducer_lock: LockedReproductionCommands,
    executor: LocalExecutor,
    timestamp: str,
) -> CampaignObservationSnapshot:
    """Reconstruct validation/reproduction authority from durable workspace bytes."""

    with RuntimeWorkspace(runtime_root) as reopened:
        reopened.validate_integrity()
        bundle = verify_bundle(
            reopened.storage.get_bytes(route.bundle.bundle_digest)
        )
        if bundle != route.bundle:
            raise _fail("reopened S2x6 reproduction bundle differs")
        claim = cast(
            Claim,
            reopened.load_typed_record(
                preparation.root_claim.claim_digest, expected_type=Claim
            ),
        )
        edge = cast(
            EvidenceEdge,
            reopened.load_typed_record(
                route.closure.supporting_edge_digest, expected_type=EvidenceEdge
            ),
        )
        from proofgraph.graph import DependencyClosure

        dependency = cast(
            DependencyClosure,
            reopened.load_typed_record(
                route.closure.dependency_closure_digest,
                expected_type=DependencyClosure,
            ),
        )
        route_subject = cast(
            ClosureRouteSubject,
            reopened.load_typed_record(
                route.route_subject.digest, expected_type=ClosureRouteSubject
            ),
        )
        statement = cast(
            Artifact,
            reopened.load_typed_record(
                preparation.statement.artifact_digest, expected_type=Artifact
            ),
        )
        candidate_digest = edge.evidence_artifact_digests[0]
        candidate = cast(
            Artifact,
            reopened.load_typed_record(candidate_digest, expected_type=Artifact),
        )
        validations = tuple(
            cast(
                ValidationRecord,
                reopened.load_typed_record(digest, expected_type=ValidationRecord),
            )
            for digest in route.closure.validation_record_digests
        )
        audit = cast(
            AuditRecord,
            reopened.load_typed_record(
                route.closure.audit_record_digests[0], expected_type=AuditRecord
            ),
        )
        reproductions = tuple(
            cast(
                ReproductionRecord,
                reopened.load_typed_record(digest, expected_type=ReproductionRecord),
            )
            for digest in route.closure.reproduction_record_digests
        )
        closure = cast(
            ClosureRecord,
            reopened.load_typed_record(
                route.closure.digest, expected_type=ClosureRecord
            ),
        )
        manifest = cast(
            ProblemManifest,
            reopened.load_typed_record(
                route_subject.problem_manifest_digest,
                expected_type=ProblemManifest,
            ),
        )
        policy = cast(
            type(loaded.acceptance_policy),
            reopened.load_typed_record(
                loaded.acceptance_policy.digest,
                expected_type=type(loaded.acceptance_policy),
            ),
        )
        registry = cast(
            type(loaded.validator_registry),
            reopened.load_typed_record(
                loaded.validator_registry.digest,
                expected_type=type(loaded.validator_registry),
            ),
        )
        replayed: list[ReproductionIssuance] = []
        execution_by_reproduction = {
            item.reproduction_record.digest: item.execution_record
            for item in route.reproduction_issuances
        }
        for record in reproductions:
            entry = reproducer_lock.entries_by_level[record.level]
            replay = run_and_issue_reproduction(
                bundle=bundle,
                route_subject=route_subject,
                problem_manifest_digest=route_subject.problem_manifest_digest,
                policy=policy,
                registry=registry,
                entry=entry,
                output_directory=(
                    workspace_parent / "fresh-replay" / record.level.value
                ),
                timestamp=timestamp,
                environment=(
                    {"LEAN_NUM_THREADS": "1"}
                    if record.level is ReproductionLevel.BUILD_REPRODUCTION
                    else None
                ),
                executor=executor,
            )
            durable_execution = cast(
                ReproductionExecutionRecord,
                reopened.load_typed_record(
                    execution_by_reproduction[record.digest].digest,
                    expected_type=ReproductionExecutionRecord,
                ),
            )
            if (
                replay.reproduction_record != record
                or replay.execution_record != durable_execution
            ):
                raise _fail("fresh S2x6 reproduction differs from durable evidence")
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
            reproduction_execution_resolver=(
                ReproductionExecutionSnapshot.from_issuances(replayed)
            ),
            policy=policy,
            registry=registry,
        )
        repository.require_eligible(closure)
        if repository.claim_status(
            claim, claim.logical_scope, policy
        ) is not ClaimStatus.PROVED:
            raise _fail("reopened S2x6 repository did not derive proved")
        snapshot = CampaignObserver(
            reopened.ledger,
            campaign_spec_digest=campaign.digest,
            closure_repository=repository,
        ).snapshot()
        if (
            len(snapshot.claims) != 1
            or snapshot.claims[0].truth_status is not ClaimStatus.PROVED
        ):
            raise _fail("reopened S2x6 observation did not report proved")
        return snapshot


def _approval_file(path: Path, *, label: str) -> Mapping[str, Any]:
    return strict_json_object_file(path, label=label)


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--package", type=Path, default=ROOT / "problems" / PACKAGE_DIRECTORY
    )
    parser.add_argument("--publication-root", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--legacy-approval", type=Path, required=True)
    parser.add_argument("--semantic-review-approval", type=Path, required=True)
    parser.add_argument("--preflight", type=Path, required=True)
    parser.add_argument("--activation", type=Path, required=True)
    parser.add_argument("--lean-executable", type=Path)
    parser.add_argument("--requested-by", default="production campaign coordinator")
    parser.add_argument("--requested-at", default=FIXED_TIMESTAMP)
    args = parser.parse_args(arguments)
    preparation = prepare_spider_s2x6_campaign(
        args.package,
        args.publication_root,
        requested_by=args.requested_by,
        requested_at=args.requested_at,
    )
    result = run_spider_s2x6_campaign(
        preparation,
        args.workspace,
        legacy_approval=_approval_file(
            args.legacy_approval, label="explicit legacy semantic approval"
        ),
        semantic_review_approval=_approval_file(
            args.semantic_review_approval,
            label="explicit generic semantic review approval",
        ),
        preflight=_approval_file(args.preflight, label="explicit campaign preflight"),
        activation=_approval_file(args.activation, label="explicit campaign activation"),
        lean_executable=args.lean_executable,
    )
    sys.stdout.buffer.write(
        canonical_json_bytes(
            {
                "bundle_digest": result.route.bundle.bundle_digest,
                "claim_digest": result.preparation.root_claim.claim_digest,
                "closure_digest": result.route.closure.digest,
                "dossier_digest": result.dossier.digest,
                "observation_cursor": result.observation.cursor,
                "package": PACKAGE_DIRECTORY,
                "schema_version": 1,
                "status": result.status.value,
            }
        )
        + b"\n"
    )
    return 0


def run_spider_s2x6_campaign(
    preparation: SpiderS2X6CampaignPreparation,
    workspace_root: Path | str,
    *,
    legacy_approval: Mapping[str, Any] | SemanticLockApproval,
    semantic_review_approval: Mapping[str, Any] | SemanticReviewApproval,
    preflight: Mapping[str, Any] | CampaignPreflightReceipt,
    activation: Mapping[str, Any] | CampaignActivationRecordV2,
    lean_executable: Path | str | None = None,
) -> SpiderS2X6CampaignResult:
    """Consume explicit lifecycle authority and run the production campaign."""

    if type(preparation) is not SpiderS2X6CampaignPreparation:
        raise TypeError("preparation must be an exact SpiderS2X6CampaignPreparation")
    locker = _locker()
    failures = tuple(locker.check_outputs(ROOT))
    if failures:
        raise _fail("S2x6 package lock preflight failed: " + "; ".join(failures))

    # All external lifecycle records are parsed and linked before creating the
    # workspace.  Failed authority input therefore leaves no execution state.
    loaded = load_problem_package(
        preparation.published_root,
        approval=legacy_approval,
    )
    if not loaded.eligible_for_search or loaded.approval is None:
        raise _fail("an explicit package-bound legacy semantic approval is required")
    loaded_campaign = load_campaign_package(
        preparation.published_root,
        registry=preparation.profile_registry,
        approval=semantic_review_approval,
        preflight=preflight,
        activation=activation,
    )
    if not loaded_campaign.execution_ready:
        raise _fail("the generic campaign lifecycle is not production-ready")
    if (
        loaded.manifest != loaded_campaign.problem_package.manifest
        or loaded.acceptance_policy != loaded_campaign.problem_package.acceptance_policy
        or loaded.validator_registry != loaded_campaign.problem_package.validator_registry
        or loaded.semantic_fingerprint
        != loaded_campaign.problem_package.semantic_fingerprint
    ):
        raise _fail("legacy and generic package views differ")
    loaded.reverify()
    loaded_campaign.reverify(preparation.profile_registry)
    policy_preflight = require_policy_at_least_as_strong(
        loaded.acceptance_policy, loaded.acceptance_policy
    )
    if (
        policy_preflight.comparison is not PolicyComparison.EQUAL
        or policy_preflight.baseline_policy_digest
        != loaded.acceptance_policy.digest
        or policy_preflight.candidate_policy_digest
        != loaded.acceptance_policy.digest
    ):
        raise _fail("S2x6 active policy failed exact activation preflight")

    required_capabilities = (
        locker.SEMANTIC_CAPABILITY,
        locker.PRIMARY_CAPABILITY,
        locker.INDEPENDENT_CAPABILITY,
        locker.LEAN_CAPABILITY,
    )
    validators = parse_validator_workflow_lock(
        preparation.source_root,
        loaded,
        repository_root=ROOT,
        required_capabilities=required_capabilities,
        expected_interface_version=locker.LOCK_INTERFACE_VERSION,
    )
    reproducer_lock = parse_reproduction_lock(
        preparation.source_root,
        loaded,
        repository_root=ROOT,
        expected_interface_version=locker.LOCK_INTERFACE_VERSION,
    )
    fixed_payloads = resolve_locked_component_payloads(validators.components, ROOT)
    lean_path = resolve_pinned_lean(
        preparation.source_root / "lean-toolchain", supplied=lean_executable
    )
    validator_executor = LocalExecutor(
        additional_read_paths=(preparation.source_root, preparation.published_root),
        executable_overrides={"lean": lean_path},
    )
    execution_policy = preparation.profile.execution_policy
    campaign_executor = BoundedLocalCampaignExecutor(
        max_stdout_bytes=execution_policy.max_stdout_bytes,
        max_stderr_bytes=execution_policy.max_stderr_bytes,
        max_output_file_bytes=execution_policy.max_output_file_bytes,
        max_aggregate_output_bytes=execution_policy.max_aggregate_output_bytes,
        max_output_entries=execution_policy.max_output_entries,
    )
    if campaign_executor.execution_policy != execution_policy:
        raise _fail("constructed campaign executor differs from the reviewed policy")
    protected_roots = (ROOT, preparation.source_root, preparation.published_root)
    for readable_root in campaign_executor._system_read_paths:
        if any(
            readable_root == protected
            or readable_root in protected.parents
            or protected in readable_root.parents
            for protected in protected_roots
        ):
            raise _fail(
                "producer executor read authority overlaps application or package bytes"
            )
    command_argv = preparation.command_spec.argv
    if (
        len(command_argv) < 3
        or command_argv[0] != "python3"
        or command_argv[1] != "-c"
        or command_argv[2].encode("utf-8")
        != (preparation.source_root / "discover.py").read_bytes()
    ):
        raise _fail("reviewed producer command is not the exact embedded discovery asset")

    assert loaded_campaign.activation is not None
    timestamp = _latest_timestamp(
        FIXED_TIMESTAMP,
        loaded.approval.approved_at,
        loaded_campaign.activation.activated_at,
    )
    campaign = _campaign_spec(preparation, loaded)
    manifest_digest = sha256_digest(canonical_json_bytes(loaded.manifest.to_dict()))
    workspace_parent = Path(workspace_root)
    workspace_parent.mkdir(parents=True, exist_ok=False)
    runtime_root = workspace_parent / "runtime"

    with RuntimeWorkspace(
        runtime_root, timestamp_factory=lambda: timestamp
    ) as workspace:
        if workspace.storage.put_bytes(preparation.statement_payload) != (
            preparation.statement.payload_digest
        ):
            raise _fail("statement payload CAS identity differs")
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
        workspace.validate_integrity()

        run_policy = CampaignRunPolicy.from_campaign_plan(
            loaded_campaign.campaign_plan,
            allowed_edge_kinds=("verified_by",),
        ).with_digest()
        command = preparation.command_spec
        action = CampaignCandidateAction(
            campaign_plan_digest=loaded_campaign.campaign_plan.digest,
            campaign_spec_digest=campaign.digest,
            root_claim_digest=preparation.root_claim.claim_digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=command.strategy_id,
            expected_edge_kind="verified_by",
            root_leverage=1,
            probability_of_progress=1,
            checkability=1,
            information_gain=1,
            reuse_value=1,
            diversity_bonus=0,
            expected_cost=1,
            correlation_penalty=0,
        ).with_digest()

        candidate_lean_cache: dict[str, _LeanWitnessEvidence] = {}

        def candidate_provenance(
            request: CandidateProvenanceRequest,
        ) -> Mapping[str, Any]:
            if type(request) is not CandidateProvenanceRequest:
                raise _fail("candidate provenance request has an inexact type")
            if type(request.decoded_payload) is not GracefulLabelingCertificate:
                raise _fail("candidate provenance requires an exact decoded certificate")
            observed = GracefulLabelingCertificate.from_bytes(request.payload)
            if observed != request.decoded_payload:
                raise _fail("candidate provenance decoded value differs from bytes")
            evidence = candidate_lean_cache.get(request.payload_digest)
            if evidence is None:
                evidence = _execute_candidate_lean(
                    preparation,
                    request.payload,
                    executor=validator_executor,
                    temporary_parent=workspace_parent,
                )
                candidate_lean_cache[request.payload_digest] = evidence
            elif _render_candidate_lean(preparation, request.payload).source != (
                evidence.source
            ):
                raise _fail("cached candidate Lean preparation differs on replay")
            return {
                "lean_validation": {
                    "schema_version": 1,
                    "locked_spec_digest": evidence.source_digest,
                    "theorem_name": evidence.theorem_name,
                    "theorem_type": evidence.theorem_type,
                    "build_output_digest": evidence.audit_output_digest,
                    "command_digest": evidence.command_digest,
                }
            }

        evaluator = _SpiderRouteEvaluator(
            workspace=workspace,
            workspace_parent=workspace_parent,
            preparation=preparation,
            loaded=loaded,
            loaded_campaign=loaded_campaign,
            campaign=campaign,
            campaign_activation=campaign_activation,
            policy_preflight=policy_preflight,
            validators=validators,
            fixed_payloads=fixed_payloads,
            reproducer_lock=reproducer_lock,
            validator_executor=validator_executor,
            lean_path=lean_path,
            timestamp=timestamp,
            manifest_digest=manifest_digest,
            run_policy=run_policy,
            action=action,
            candidate_lean_cache=candidate_lean_cache,
        )

        def runner_telemetry(request: CampaignTelemetryRequest) -> TelemetryContext:
            registry_entry = {
                item.capability: item
                for item in loaded.validator_registry.validator_entries
            }.get(locker.PRIMARY_CAPABILITY)
            validator_digest = (
                registry_entry.validator_digest
                if registry_entry is not None
                else sha256_digest(b"proofgraph.spiders.discovery.producer/1")
            )
            return _telemetry(
                preparation,
                loaded,
                strategy=request.action.strategy_id,
                scheduler_policy_digest=request.prepared.run_policy.digest,
                candidate_action_digests=request.decision.candidate_action_digests,
                selected_action_digest=request.action.action_digest,
                selection_probability=request.decision.selection_probability,
                attempts_used=request.attempts_used_before,
                attempts_remaining=request.attempts_remaining_after,
                validator_digest=validator_digest,
                random_seed=0,
            )

        runner = CampaignRunner(
            workspace,
            executor=campaign_executor,
            domain_registry=preparation.domain_registry,
            profile_registry=preparation.profile_registry,
            telemetry_factory=runner_telemetry,
            candidate_provenance_factory=candidate_provenance,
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
        if (
            route is None
            or runner_result.status is not ClaimStatus.PROVED
            or runner_result.closure != route.closure
        ):
            raise _fail("S2x6 generic runner did not derive the eligible proved route")
        if runner.resume(prepared) != runner_result:
            raise _fail("S2x6 generic runner resume differed from its frozen run")
        if len(runner_result.output_bindings) != 1:
            raise _fail("S2x6 campaign did not bind exactly one producer output")
        binding = runner_result.output_bindings[0]
        if binding.artifact_digest is None:
            raise _fail("S2x6 producer output was not promoted as a candidate")
        candidate = cast(
            Artifact,
            workspace.load_typed_record(
                binding.artifact_digest, expected_type=Artifact
            ),
        )
        candidate_payload = workspace.storage.get_bytes(candidate.payload_digest)
        certificate = GracefulLabelingCertificate.from_bytes(candidate_payload)
        execution_root = (
            workspace.layout.runs
            / binding.attempt_id
            / "execution-0"
        )
        for directory_name in ("inputs", "work"):
            directory = execution_root / directory_name
            if not directory.is_dir() or any(directory.rglob("*")):
                raise _fail(
                    "producer attempt received or materialized undeclared package inputs"
                )
        dossier = _dossier(
            campaign=campaign,
            loaded=loaded,
            closure=route.closure,
            validation_executions=route.validation_executions,
            reproductions=tuple(
                item.reproduction_record for item in route.reproduction_issuances
            ),
            timestamp=timestamp,
        )
        persist_campaign_dossier(workspace.ledger, workspace.storage, dossier)
        workspace.validate_integrity()
        observation = CampaignObserver(
            workspace.ledger,
            closure_repository=route.repository,
        ).snapshot()
        if (
            len(observation.claims) != 1
            or observation.claims[0].truth_status is not ClaimStatus.PROVED
            or observation.root_claim_digest != preparation.root_claim.claim_digest
        ):
            raise _fail("authoritative campaign observation did not report proved")
        # Keep the exact archive in ordinary CAS so the reopen check starts
        # from durable bytes rather than the caller's in-memory bundle object.
        if workspace.storage.put_bytes(route.bundle.archive_bytes) != (
            route.bundle.bundle_digest
        ):
            raise _fail("reproduction bundle CAS identity differs")

    reopened_observation = _reopen_and_reverify(
        runtime_root=runtime_root,
        workspace_parent=workspace_parent,
        preparation=preparation,
        loaded=loaded,
        campaign=campaign,
        route=route,
        reproducer_lock=reproducer_lock,
        executor=validator_executor,
        timestamp=timestamp,
    )
    loaded.reverify()
    loaded_campaign.reverify(preparation.profile_registry)
    return SpiderS2X6CampaignResult(
        preparation=preparation,
        package=loaded,
        loaded_campaign_package=loaded_campaign,
        campaign_spec=campaign,
        campaign_activation=campaign_activation,
        runner_result=runner_result,
        candidate=candidate,
        certificate=certificate,
        route=route,
        status=ClaimStatus.PROVED,
        dossier=dossier,
        observation=observation,
        reopened_observation=reopened_observation,
        policy_preflight=policy_preflight,
        runtime_root=runtime_root,
    )


if __name__ == "__main__":
    raise SystemExit(main())
