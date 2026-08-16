#!/usr/bin/env python3
"""Run the repository-withheld PHP(5,4) CaDiCaL/LRAT calibration.

Package preparation is authority-inert.  Execution requires caller-supplied
lifecycle records and one exact external CaDiCaL binary.  The core closure uses
only two semantic validators plus exit-zero result verification.  A separate
post-discovery Reproduction V2 report is runtime-only and never enters the
ClosureRepository.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import import_module
import json
from pathlib import Path, PurePosixPath
import stat
import sys
from types import MappingProxyType
from typing import Any, Mapping, Sequence, cast


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.bundle import (  # noqa: E402
    BundleCommand,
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
    CampaignExecutionReceipt,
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
from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest  # noqa: E402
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
    AcceptancePolicy,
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
    NativeDecidePolicy,
    PolicyComparison,
    ProblemManifest,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    TrustClassification,
    ValidationRecord,
    ValidatorRegistry,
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
from proofgraph.reproduction_v2 import (  # noqa: E402
    BundleCommandV2,
    ReproductionExecutionSnapshotV2,
    ReproductionIssuanceV2,
    ReproductionOutputSpecV2,
    replay_and_resolve_v2,
    reproduction_v2_runner_implementation_digest,
    require_reproduction_v2_eligible,
    run_and_issue_reproduction_v2,
)
from proofgraph.result_identity import ClaimResultIdentity, derive_claim_result  # noqa: E402
from proofgraph.runtime import (  # noqa: E402
    RuntimeWorkspace,
    TelemetryContext,
    ValidationExecutionSnapshot,
)
from proofgraph_sat_php54.domain_pack import RAW_LRAT_REFUTATION_KIND  # noqa: E402
from proofgraph_sat_php54.models import PHP54Scope, RawLRATRefutation  # noqa: E402
from tools.campaign_runtime_support import (  # noqa: E402
    ArtifactValidationEvidence,
    LockedReproductionCommands,
    LockedValidatorWorkflows,
    execute_artifact_validation,
    parse_validator_workflow_lock,
    recompute_leaf_route_subject,
    resolve_locked_component_payloads,
)


FIXED_TIMESTAMP = "2026-08-16T12:00:00Z"
EXPECTED_STDOUT = b"s UNSATISFIABLE\n"
EXPECTED_STDERR = b""


class PHP54CampaignError(IntegrityError):
    """The PHP(5,4) production calibration failed closed."""


def _fail(message: str) -> PHP54CampaignError:
    return PHP54CampaignError(message)


@dataclass(frozen=True, slots=True)
class _PHP54ResultReproductionLock:
    commands: tuple[BundleCommand, ...]
    entries_by_level: Mapping[ReproductionLevel, ReproducerEntry]
    toolchain_digest: str


def _locked_file_set_digest(paths: tuple[str, ...]) -> str:
    if not paths or len(paths) != len(set(paths)):
        raise _fail("PHP54 reproducer closure paths are empty or repeated")
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for relative in sorted(paths):
        selected = PurePosixPath(relative)
        if (
            selected.is_absolute()
            or selected.as_posix() != relative
            or any(part in {"", ".", ".."} for part in selected.parts)
        ):
            raise _fail("PHP54 reproducer closure contains an unsafe path")
        cursor = ROOT
        try:
            for part in selected.parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise _fail("PHP54 reproducer closure traverses a symlink")
            resolved = cursor.resolve(strict=True)
            resolved.relative_to(ROOT)
            metadata = resolved.stat()
            payload = resolved.read_bytes()
        except PHP54CampaignError:
            raise
        except (OSError, RuntimeError, ValueError) as exc:
            raise _fail("PHP54 reproducer closure path is unavailable") from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise _fail("PHP54 reproducer closure path is not a regular file")
        encoded = relative.encode("utf-8")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


def _parse_result_reproduction_lock(
    preparation: "PHP54CampaignPreparation", loaded: LoadedProblemPackage
) -> _PHP54ResultReproductionLock:
    """Parse the deliberate result-only lock without changing shared legacy code."""

    locker = _locker()
    path = preparation.source_root / "reproduction_commands.lock.json"
    try:
        if path.is_symlink() or not path.is_file():
            raise _fail("PHP54 reproduction lock is missing or unsafe")
        payload = path.read_bytes()
        value = json.loads(payload.decode("utf-8", errors="strict"))
    except PHP54CampaignError:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise _fail("PHP54 reproduction lock is not strict JSON") from exc
    expected_keys = {
        "commands",
        "digest",
        "interface_version",
        "package_id",
        "reproducer_entries",
        "schema_version",
        "type",
    }
    if (
        type(value) is not dict
        or set(value) != expected_keys
        or canonical_json_bytes(value) != payload
        or value.get("schema_version") != 1
        or value.get("type") != locker.REPRODUCTION_LOCK_TYPE
        or value.get("interface_version") != locker.LOCK_INTERFACE_VERSION
        or value.get("package_id") != locker.PACKAGE_ID
        or value.get("digest") != record_digest(value)
    ):
        raise _fail("PHP54 reproduction lock header or identity differs")
    try:
        commands = tuple(BundleCommand.from_dict(item) for item in value["commands"])
    except Exception as exc:
        raise _fail("PHP54 reproduction lock command is malformed") from exc
    if len(commands) != 1:
        raise _fail("PHP54 reproduction lock must contain one result command")
    command = commands[0]
    command.require_valid_digest()
    if (
        command.level is not ReproductionLevel.RESULT_VERIFICATION
        or command.argv
        != ("python3", "-I", "-S", "verify_result.py", "result")
        or command.expected_exit_code != 0
        or command.cwd != "."
        or command.timeout_seconds != 30
        or command.memory_bytes != 536_870_912
        or command.process_limit != 1
    ):
        raise _fail("PHP54 result command differs from the exact offline contract")
    raw_entries = value["reproducer_entries"]
    if type(raw_entries) is not list or len(raw_entries) != 1:
        raise _fail("PHP54 reproduction lock must contain one result entry")
    raw = raw_entries[0]
    entry_keys = {
        "allowed_command_digests",
        "implementation_digest",
        "implementation_paths",
        "level",
        "runner_digest",
        "toolchain_digest",
        "toolchain_paths",
    }
    if type(raw) is not dict or set(raw) != entry_keys:
        raise _fail("PHP54 result reproducer entry has an inexact schema")
    implementation_paths = raw["implementation_paths"]
    toolchain_paths = raw["toolchain_paths"]
    if (
        type(implementation_paths) is not list
        or not implementation_paths
        or any(type(item) is not str for item in implementation_paths)
        or len(implementation_paths) != len(set(implementation_paths))
        or type(toolchain_paths) is not list
        or not toolchain_paths
        or any(type(item) is not str for item in toolchain_paths)
        or len(toolchain_paths) != len(set(toolchain_paths))
    ):
        raise _fail("PHP54 result reproducer paths are not unique arrays")
    stripped = {
        key: raw[key]
        for key in entry_keys - {"implementation_paths", "toolchain_paths"}
    }
    try:
        locked_entry = ReproducerEntry.from_dict(stripped)
    except Exception as exc:
        raise _fail("PHP54 result reproducer identity is malformed") from exc
    registry_entries = loaded.validator_registry.reproducer_entries
    if registry_entries != (locked_entry,):
        raise _fail("PHP54 loaded registry differs from the result-only lock")
    implementation_digest = _locked_file_set_digest(tuple(implementation_paths))
    toolchain_digest = _locked_file_set_digest(tuple(toolchain_paths))
    expected_runner = sha256_digest(
        canonical_json_bytes(
            {
                "descriptor_type": "proofgraph.reproducer/1",
                "descriptor_version": 1,
                "implementation_digest": implementation_digest,
                "level": ReproductionLevel.RESULT_VERIFICATION.value,
                "toolchain_digest": toolchain_digest,
            }
        )
    )
    try:
        toolchain_lock = json.loads(
            (preparation.source_root / "toolchain.lock.json").read_text(
                encoding="utf-8"
            )
        )
    except (OSError, UnicodeError, ValueError) as exc:
        raise _fail("PHP54 toolchain lock is malformed") from exc
    if (
        locked_entry.implementation_digest != implementation_digest
        or locked_entry.toolchain_digest != toolchain_digest
        or locked_entry.runner_digest != expected_runner
        or locked_entry.allowed_command_digests != (command.command_digest,)
        or command.executable_digest != toolchain_lock.get("python_executable_digest")
    ):
        raise _fail("PHP54 result reproducer closure or executable drifted")
    return _PHP54ResultReproductionLock(
        commands=commands,
        entries_by_level=MappingProxyType(
            {ReproductionLevel.RESULT_VERIFICATION: locked_entry}
        ),
        toolchain_digest=toolchain_digest,
    )


def _locker() -> Any:
    try:
        return import_module("tools.lock_php54_sat_lrat_package")
    except Exception as exc:
        raise _fail("the PHP54 package locker is unavailable") from exc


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
class PHP54CampaignPreparation:
    source_root: Path
    published_root: Path
    build: CampaignPackageBuild
    profile: ProblemProfile
    profile_registry: ProblemProfileRegistry
    domain_registry: DomainPackRegistry
    scope: PHP54Scope
    statement: Artifact
    statement_payload: bytes
    root_claim: Claim
    command_spec: NodeCommandSpecV2


@dataclass(frozen=True, slots=True)
class PHP54RouteEvidence:
    route_subject: ClosureRouteSubject
    validations: tuple[ValidationRecord, ...]
    validation_executions: tuple[ArtifactValidationEvidence, ...]
    validation_snapshot: ValidationExecutionSnapshot
    audit: AuditRecord
    bundle: VerifiedReproductionBundle
    reproduction_issuance: ReproductionIssuance
    reproduction_snapshot: ReproductionExecutionSnapshot
    closure: ClosureRecord
    repository: ClosureRepository
    semantic_result: ClaimResultIdentity


@dataclass(frozen=True, slots=True)
class PHP54ReproductionV2Report:
    """Runtime-only exact rerun; never closure or package authority."""

    closure_authorizing: bool
    registry: ValidatorRegistry
    policy: AcceptancePolicy
    route_subject: ClosureRouteSubject
    bundle: VerifiedReproductionBundle
    command: BundleCommandV2
    entry: ReproducerEntry
    issuance: ReproductionIssuanceV2
    snapshot: ReproductionExecutionSnapshotV2
    replay_snapshot: ReproductionExecutionSnapshotV2


@dataclass(frozen=True, slots=True)
class PHP54CampaignResult:
    preparation: PHP54CampaignPreparation
    package: LoadedProblemPackage
    loaded_campaign_package: LoadedCampaignPackage
    campaign_spec: CampaignSpec
    campaign_activation: CampaignActivationRecord
    runner_result: CampaignRunResult
    candidate: Artifact
    candidate_payload: bytes
    candidate_model: RawLRATRefutation
    producer_receipt: ProducerIsolationReceiptV2
    producer_execution_receipt: CampaignExecutionReceipt
    route: PHP54RouteEvidence
    reproduction_v2: PHP54ReproductionV2Report
    status: ClaimStatus
    semantic_result: ClaimResultIdentity
    reopened_semantic_result: ClaimResultIdentity
    policy_preflight: Any
    runtime_root: Path


def prepare_php54_sat_lrat_campaign(
    package_root: Path | str,
    publication_root: Path | str,
    *,
    requested_by: str,
    requested_at: str,
) -> PHP54CampaignPreparation:
    """Publish exact bytes while deliberately minting no authority."""

    locker = _locker()
    failures = tuple(locker.check_outputs(ROOT))
    if failures:
        raise _fail("PHP54 lock preflight failed: " + "; ".join(failures))
    source = Path(package_root).resolve(strict=True)
    expected_source = (ROOT / locker.PACKAGE_RELATIVE).resolve(strict=True)
    if source != expected_source:
        raise _fail("source package is not the exact reviewed PHP54 directory")
    loaded = load_problem_package(source)
    if loaded.manifest.id != locker.PACKAGE_ID:
        raise _fail("PHP54 package identity differs")
    statement = locker.statement_artifact(ROOT)
    statement_payload = (source / "instance.cnf").read_bytes()
    if (
        len(statement_payload) != locker.FORMULA_BYTES
        or sha256_digest(statement_payload) != statement.payload_digest
    ):
        raise _fail("root statement is not the exact 437-byte input")
    scope = PHP54Scope()
    profile = locker.production_profile(ROOT, statement)
    command = locker.discovery_command_spec(ROOT, statement)
    if type(profile) is not ProblemProfile or type(command) is not NodeCommandSpecV2:
        raise _fail("locker returned an inexact PHP54 profile or command")
    profile.require_valid_digest()
    command.require_valid_digest()
    binding = command.declared_problem_inputs[0]
    if (
        binding.role != "formula"
        or binding.artifact_digest != statement.artifact_digest
        or binding.relative_path
        != f"../inputs/0000-{statement.payload_digest[7:]}.bin"
        or profile.strategy_command_bindings[0].expected_edge_kind != "refutes"
        or command.expected_exit_code != 20
    ):
        raise _fail("profile does not bind the exact formula/exit/refutes route")
    root_claim = Claim(
        problem_version=loaded.manifest.version,
        kind=profile.root_claim_kind,
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=cast(Any, statement.logical_scope),
    ).with_digest()
    build = build_campaign_package(
        source,
        profile=profile,
        campaign_id="php54-cadical-repository-withheld-production",
        campaign_version="1.0.0",
        root_claim={"claim_digest": root_claim.claim_digest},
        budget=CampaignBudget(
            max_attempts=1,
            max_wall_time_seconds=60,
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
    return PHP54CampaignPreparation(
        source_root=source,
        published_root=published,
        build=build,
        profile=profile,
        profile_registry=profile_registry,
        domain_registry=domain_registry,
        scope=scope,
        statement=statement,
        statement_payload=statement_payload,
        root_claim=root_claim,
        command_spec=command,
    )


def _campaign_spec(
    preparation: PHP54CampaignPreparation, loaded: LoadedProblemPackage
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
    preparation: PHP54CampaignPreparation,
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
        problem_features={"clauses": 45, "variables": 20},
        problem_feature_extractor_digest=sha256_digest(b"proofgraph.php54.features/1"),
        claim_features={"kind": "existence"},
        claim_feature_extractor_digest=sha256_digest(
            b"proofgraph.php54.claim-features/1"
        ),
        representation_ids=(RAW_LRAT_REFUTATION_KIND,),
        strategy_id=strategy,
        scheduler_policy_digest=scheduler_digest,
        candidate_action_digests=action_digests,
        selected_action_digest=selected_digest,
        selection_probability=1,
        budget_state_before={"attempts_used": attempts_used},
        budget_state_after={"attempts_remaining": attempts_remaining},
        tool_and_model_versions={"producer": "cadical-3.0.1-static"},
        validator_digest=validator_digest,
        random_seed=seed,
        diagnostic_class="none",
        diagnostic_classifier_digest=sha256_digest(b"proofgraph.php54.diagnostic/1"),
        coverage_delta={"raw_lrat_candidate": 1},
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0,
        peak_memory_bytes=0,
    )


def _bundle_file(path: str, payload: bytes) -> BundleFile:
    if path.endswith(".json"):
        media_type = "application/json"
    elif path.endswith(".py"):
        media_type = "text/x-python"
    elif path.endswith(".cnf"):
        media_type = "text/x-dimacs"
    elif path.endswith(".lrat"):
        media_type = _locker().RAW_MEDIA_TYPE
    else:
        media_type = "application/octet-stream"
    return BundleFile.from_bytes(
        path=path, payload=payload, media_type=media_type, executable=False
    )


def _custom_record(value: Mapping[str, Any]) -> bytes:
    item = {**value, "digest": ""}
    item["digest"] = record_digest(item)
    return canonical_json_bytes(item)


def _exact_producer_evidence(
    workspace: RuntimeWorkspace,
    preparation: PHP54CampaignPreparation,
    *,
    attempt_id: str,
    candidate: Artifact,
    candidate_payload: bytes,
) -> tuple[ProducerIsolationReceiptV2, CampaignExecutionReceipt]:
    isolation = tuple(
        item
        for item in campaign_records(workspace, ProducerIsolationReceiptV2)
        if item.attempt_id == attempt_id
    )
    if len(isolation) != 1:
        raise _fail("producer attempt lacks one exact V2 isolation receipt")
    receipt = isolation[0]
    executions = tuple(
        item
        for item in campaign_records(workspace, CampaignExecutionReceipt)
        if item.digest == receipt.execution_receipt_digest
        and item.attempt_id == attempt_id
    )
    if len(executions) != 1:
        raise _fail("producer isolation receipt lacks one execution receipt")
    execution = executions[0]
    binding = receipt.declared_problem_inputs[0]
    expected_path = (
        f"../inputs/0000-{preparation.statement.payload_digest[7:]}.bin"
    )
    if (
        receipt.classification != "repository_withheld"
        or receipt.campaign_plan_digest != execution.campaign_plan_digest
        or receipt.command_spec_digest != preparation.command_spec.digest
        or receipt.node_spec_digest != preparation.command_spec.node_spec_digest
        or receipt.execution_receipt_digest != execution.digest
        or receipt.execution_policy_digest != execution.execution_policy_digest
        or receipt.executor_authority_digest
        != BoundedLocalCampaignExecutor.authority_digest()
        or receipt.executor_authority_digest != execution.executor_authority_digest
        or receipt.tool_and_model_policy_digest
        != sha256_digest(canonical_json_bytes({"models": []}))
        or receipt.raw_exit_status != "failed"
        or receipt.raw_exit_code != 20
        or receipt.expected_exit_code != 20
        or receipt.timed_out
        or receipt.executable_source != "sealed_external"
        or receipt.executable_alias != "sealed-cadical"
        or receipt.executable_digest != _locker().CADICAL_EXECUTABLE_DIGEST
        or receipt.input_artifact_digests
        != (preparation.statement.artifact_digest,)
        or len(receipt.declared_problem_inputs) != 1
        or binding.role != "formula"
        or binding.artifact_kind != preparation.statement.kind
        or binding.artifact_digest != preparation.statement.artifact_digest
        or binding.artifact_envelope_digest
        != sha256_digest(canonical_json_bytes(preparation.statement.to_dict()))
        or binding.payload_digest != preparation.statement.payload_digest
        or binding.relative_path != expected_path
        or binding.classification != "declared_problem_input"
        or not receipt.repository_package_withheld
        or receipt.ambient_runtime_content_frozen
        or receipt.originality_claimed
        or receipt.network_policy != "disabled"
        or receipt.filesystem_policy != "sealed-production-runtime-v1"
    ):
        raise _fail("ProducerIsolationReceiptV2 raw/input/isolation facts differ")
    if (
        execution.exit_status != "failed"
        or execution.executor_interface_version
        != BoundedLocalCampaignExecutor.interface_version
        or execution.isolation_backend
        != BoundedLocalCampaignExecutor.isolation_backend
        or execution.stdout_digest != sha256_digest(EXPECTED_STDOUT)
        or execution.stdout_byte_length != len(EXPECTED_STDOUT)
        or execution.stderr_digest != sha256_digest(EXPECTED_STDERR)
        or execution.stderr_byte_length != 0
        or execution.output_relative_paths != ("candidate.lrat",)
        or execution.output_digests != (candidate.payload_digest,)
        or execution.output_byte_lengths != (len(candidate_payload),)
        or execution.aggregate_output_bytes != len(candidate_payload)
        or execution.cache_hit
        or execution.executor_authority_digest
        != BoundedLocalCampaignExecutor.authority_digest()
    ):
        raise _fail("CampaignExecutionReceipt channel/output facts differ")
    expected_provenance = {
        "campaign_plan_digest": receipt.campaign_plan_digest,
        "command_spec_digest": receipt.command_spec_digest,
        "producer_attempt": receipt.attempt_id,
        "node_spec_digest": receipt.node_spec_digest,
        "quarantined_payload_digest": candidate.payload_digest,
        "selected_action_digest": candidate.provenance.get(
            "selected_action_digest"
        ),
        "output_role": "candidate",
    }
    if (
        candidate.producer_attempt != receipt.attempt_id
        or candidate.parent_artifact_digests
        != (preparation.statement.artifact_digest,)
        or candidate.declared_trust_requirements
        != {
            "required_validation_capabilities": tuple(
                preparation.command_spec.node_spec.required_validation_capabilities
            )
        }
        or dict(candidate.provenance) != expected_provenance
        or not isinstance(expected_provenance["selected_action_digest"], str)
    ):
        raise _fail("candidate Artifact is rebound from producer authority")
    if (
        workspace.storage.get_quarantined(execution.stdout_digest) != EXPECTED_STDOUT
        or workspace.storage.get_quarantined(execution.stderr_digest) != EXPECTED_STDERR
        or sha256_digest(candidate_payload) != candidate.payload_digest
    ):
        raise _fail("producer retained channel or candidate bytes differ")
    return receipt, execution


def _validation_files(
    executions: tuple[ArtifactValidationEvidence, ...],
    *,
    statement_digest: str,
    candidate_digest: str,
) -> dict[str, bytes]:
    locker = _locker()
    expected = {
        (locker.PRIMARY_CAPABILITY, statement_digest): "validation-primary-statement.json",
        (locker.PRIMARY_CAPABILITY, candidate_digest): "validation-primary-candidate.json",
        (
            locker.INDEPENDENT_CAPABILITY,
            statement_digest,
        ): "validation-independent-statement.json",
        (
            locker.INDEPENDENT_CAPABILITY,
            candidate_digest,
        ): "validation-independent-candidate.json",
    }
    result: dict[str, bytes] = {}
    for execution in executions:
        if not execution.receipts:
            raise _fail("validation execution omits its workflow receipt")
        key = (execution.receipts[-1].capability, execution.validation.artifact_digest)
        try:
            path = expected[key]
        except KeyError as exc:
            raise _fail("validation execution has an unexpected route binding") from exc
        if path in result:
            raise _fail("validation route occurs more than once")
        result[path] = canonical_json_bytes(execution.validation.to_dict())
    if set(result) != set(expected.values()):
        raise _fail("validation files do not cover both routes and Artifacts")
    return result


def _capsule_payload(
    *,
    loaded: LoadedProblemPackage,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    statement: Artifact,
    candidate: Artifact,
    edge: EvidenceEdge,
    dependency: Any,
    validations: tuple[ValidationRecord, ...],
    audit: AuditRecord,
    producer_receipt: ProducerIsolationReceiptV2,
    producer_execution: CampaignExecutionReceipt,
    producer_command: NodeCommandSpecV2,
    producer_action: CampaignCandidateAction,
    payloads: Mapping[str, bytes],
    reproducer_lock: LockedReproductionCommands,
) -> bytes:
    locker = _locker()
    registry = {
        item.capability: item for item in loaded.validator_registry.validator_entries
    }
    primary = registry[locker.PRIMARY_CAPABILITY]
    independent = registry[locker.INDEPENDENT_CAPABILITY]
    closure = registry[locker.CLOSURE_CAPABILITY]
    audit_entry = registry[locker.AUDIT_CAPABILITY]
    result_command = reproducer_lock.commands[0]
    result_entry = reproducer_lock.entries_by_level[
        ReproductionLevel.RESULT_VERIFICATION
    ]
    if (
        result_command.level is not ReproductionLevel.RESULT_VERIFICATION
        or len(validations) != 4
    ):
        raise _fail("capsule authority has the wrong reproduction/validation shape")
    validation_by = {
        (record.validator_digest, record.artifact_digest): record.digest
        for record in validations
    }
    return _custom_record(
        {
            "authority": {
                "acceptance_policy_digest": loaded.acceptance_policy.digest,
                "audit_environment_digest": audit.environment_digest,
                "audit_implementation_digest": audit_entry.implementation_digest,
                "audit_toolchain_digest": audit_entry.toolchain_digest,
                "audit_validator_digest": audit_entry.validator_digest,
                "cadical_executable_digest": producer_command.executable_digest,
                "campaign_plan_digest": producer_receipt.campaign_plan_digest,
                "campaign_spec_digest": producer_receipt.campaign_spec_digest,
                "closure_implementation_digest": closure.implementation_digest,
                "closure_validator_digest": closure.validator_digest,
                "closure_toolchain_digest": closure.toolchain_digest,
                "command_spec_digest": producer_receipt.command_spec_digest,
                "domain_pack_and_version": statement.domain_pack_and_version,
                "execution_policy_digest": producer_receipt.execution_policy_digest,
                "executor_authority_digest": producer_receipt.executor_authority_digest,
                "independent_capability": independent.capability,
                "independent_implementation_digest": independent.implementation_digest,
                "independent_toolchain_digest": independent.toolchain_digest,
                "independent_validator_digest": independent.validator_digest,
                "node_spec_digest": producer_receipt.node_spec_digest,
                "primary_capability": primary.capability,
                "primary_implementation_digest": primary.implementation_digest,
                "primary_toolchain_digest": primary.toolchain_digest,
                "primary_validator_digest": primary.validator_digest,
                "problem_id": loaded.manifest.id,
                "problem_manifest_digest": route_subject.problem_manifest_digest,
                "problem_specification_hash": loaded.semantic_fingerprint,
                "problem_version": loaded.manifest.version,
                "reproduction_lock_digest": sha256_digest(
                    payloads["reproduction-lock.json"]
                ),
                "result_implementation_digest": result_entry.implementation_digest,
                "result_runner_digest": result_entry.runner_digest,
                "result_toolchain_digest": result_entry.toolchain_digest,
                "tool_and_model_policy_digest": producer_receipt.tool_and_model_policy_digest,
                "toolchain_lock_digest": sha256_digest(payloads["toolchain-lock.json"]),
                "toolchain_digest": producer_command.node_spec.toolchain_digest,
                "validator_lock_digest": sha256_digest(payloads["validator-lock.json"]),
                "validator_registry_digest": loaded.validator_registry.digest,
            },
            "citation": {"citation": loaded.manifest.source["citation"]},
            "commands": {
                "python_executable_digest": result_command.executable_digest,
                "result_command_digest": result_command.command_digest,
            },
            "license": {
                "status": "repository license not declared",
                "use": "PHP(5,4) SAT/LRAT campaign calibration",
            },
            "payload_digests": {
                path: sha256_digest(payload) for path, payload in sorted(payloads.items())
            },
            "producer_command": producer_command.to_dict(),
            "producer_action": producer_action.to_dict(),
            "producer_execution_receipt_digest": producer_execution.digest,
            "producer_receipt_digest": producer_receipt.digest,
            "route": {
                "audit_digest": audit.digest,
                "candidate_artifact_digest": candidate.artifact_digest,
                "candidate_kind": candidate.kind,
                "dependency_closure_digest": dependency.digest,
                "edge_kind": edge.kind,
                "evidence_edge_digest": edge.edge_digest,
                "independent_candidate_validation_digest": validation_by[
                    (independent.validator_digest, candidate.artifact_digest)
                ],
                "independent_statement_validation_digest": validation_by[
                    (independent.validator_digest, statement.artifact_digest)
                ],
                "primary_candidate_validation_digest": validation_by[
                    (primary.validator_digest, candidate.artifact_digest)
                ],
                "primary_statement_validation_digest": validation_by[
                    (primary.validator_digest, statement.artifact_digest)
                ],
                "root_claim_digest": claim.claim_digest,
                "route_subject_digest": route_subject.digest,
                "statement_artifact_digest": statement.artifact_digest,
                "status": route_subject.derived_status.value,
            },
            "schema_version": 1,
            "type": "proofgraph.php54-sat-lrat-result-capsule/1",
        }
    )


def _build_and_run_bundle(
    *,
    workspace: RuntimeWorkspace,
    workspace_parent: Path,
    preparation: PHP54CampaignPreparation,
    loaded: LoadedProblemPackage,
    route_subject: ClosureRouteSubject,
    candidate: Artifact,
    candidate_payload: bytes,
    edge: EvidenceEdge,
    dependency: Any,
    validations: tuple[ValidationRecord, ...],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    audit: AuditRecord,
    producer_receipt: ProducerIsolationReceiptV2,
    producer_execution: CampaignExecutionReceipt,
    producer_action: CampaignCandidateAction,
    reproducer_lock: LockedReproductionCommands,
    executor: LocalExecutor,
    timestamp: str,
) -> tuple[VerifiedReproductionBundle, ReproductionIssuance]:
    locker = _locker()
    validation_payloads = _validation_files(
        validation_executions,
        statement_digest=preparation.statement.artifact_digest,
        candidate_digest=candidate.artifact_digest,
    )
    payloads: dict[str, bytes] = {
        "acceptance-policy.json": canonical_json_bytes(
            loaded.acceptance_policy.to_dict()
        ),
        "audit.json": canonical_json_bytes(audit.to_dict()),
        "candidate-artifact.json": canonical_json_bytes(candidate.to_dict()),
        "candidate.lrat": candidate_payload,
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        "evidence-edge.json": canonical_json_bytes(edge.to_dict()),
        "instance.cnf": preparation.statement_payload,
        "problem.json": canonical_json_bytes(loaded.manifest.to_dict()),
        "producer-execution-receipt.json": canonical_json_bytes(
            producer_execution.to_dict()
        ),
        "producer-isolation-receipt.json": canonical_json_bytes(
            producer_receipt.to_dict()
        ),
        "reproduction-lock.json": (
            preparation.source_root / "reproduction_commands.lock.json"
        ).read_bytes(),
        "root-claim.json": canonical_json_bytes(preparation.root_claim.to_dict()),
        "route-subject.json": canonical_json_bytes(route_subject.to_dict()),
        "statement-artifact.json": canonical_json_bytes(
            preparation.statement.to_dict()
        ),
        "toolchain-lock.json": (
            preparation.source_root / "toolchain.lock.json"
        ).read_bytes(),
        "validation-independent-candidate.json": validation_payloads[
            "validation-independent-candidate.json"
        ],
        "validation-independent-statement.json": validation_payloads[
            "validation-independent-statement.json"
        ],
        "validation-primary-candidate.json": validation_payloads[
            "validation-primary-candidate.json"
        ],
        "validation-primary-statement.json": validation_payloads[
            "validation-primary-statement.json"
        ],
        "validator-lock.json": (
            preparation.source_root / "validator_implementations.lock.json"
        ).read_bytes(),
        "validator-registry.json": canonical_json_bytes(
            loaded.validator_registry.to_dict()
        ),
        "validator.py": (ROOT / locker.VALIDATOR_PATH).read_bytes(),
        "verify_result.py": (ROOT / locker.RESULT_REPLAY_PATH).read_bytes(),
    }
    for path in sorted(set((*locker.PRIMARY_SAT_PATHS, *locker.INDEPENDENT_SAT_PATHS))):
        archive_path = Path(path).relative_to("src").as_posix()
        payloads[archive_path] = (ROOT / path).read_bytes()
    payloads["capsule.json"] = _capsule_payload(
        loaded=loaded,
        route_subject=route_subject,
        claim=preparation.root_claim,
        statement=preparation.statement,
        candidate=candidate,
        edge=edge,
        dependency=dependency,
        validations=validations,
        audit=audit,
        producer_receipt=producer_receipt,
        producer_execution=producer_execution,
        producer_command=preparation.command_spec,
        producer_action=producer_action,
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
        commands=reproducer_lock.commands,
        provenance={
            "capsule_digest": capsule["digest"],
            "network": "disabled",
            "producer_execution_receipt_digest": producer_execution.digest,
            "producer_isolation_receipt_digest": producer_receipt.digest,
        },
        citation={"citation": loaded.manifest.source["citation"]},
        license={
            "status": "repository license not declared",
            "use": "PHP(5,4) SAT/LRAT campaign calibration",
        },
    ).with_digest()
    bundle = verify_bundle(build_bundle(manifest, payloads))
    entry = reproducer_lock.entries_by_level[ReproductionLevel.RESULT_VERIFICATION]
    issuance = run_and_issue_reproduction(
        bundle=bundle,
        route_subject=route_subject,
        problem_manifest_digest=route_subject.problem_manifest_digest,
        policy=loaded.acceptance_policy,
        registry=loaded.validator_registry,
        entry=entry,
        output_directory=workspace_parent / "result-verification",
        timestamp=timestamp,
        executor=executor,
    )
    if (
        issuance.execution_record.exit_status != "succeeded"
        or issuance.execution_record.exit_code != 0
    ):
        raise _fail("standalone result verification failed")
    workspace.persist_typed_record(issuance.reproduction_record)
    workspace.persist_typed_record(issuance.execution_record)
    return bundle, issuance


class _RouteEvaluator:
    def __init__(
        self,
        *,
        workspace: RuntimeWorkspace,
        workspace_parent: Path,
        preparation: PHP54CampaignPreparation,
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
        self.completed: PHP54RouteEvidence | None = None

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
            raise _fail(f"{role} does not require both exact semantic validators")
        selected: list[ArtifactValidationEvidence] = []
        for ordinal, entry in enumerate(required):
            workflow = self.validators.workflows_by_capability[entry.capability]
            selected.append(
                execute_artifact_validation(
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
                    attempt_id_prefix=f"php54-{role}-{ordinal}",
                    scheduled_at=self.timestamp,
                )
            )
        return tuple(selected)

    def __call__(self, request: LeafRouteRequest) -> LeafRouteEvaluation | None:
        if self.completed is not None:
            return LeafRouteEvaluation(
                closure=self.completed.closure,
                repository=self.completed.repository,
            )
        if type(request.decoded_payload) is not RawLRATRefutation:
            raise _fail("domain-decoded candidate is not an exact raw LRAT record")
        if (
            request.requested_status is not ClaimStatus.DISPROVED
            or request.edge.kind != "refutes"
        ):
            raise _fail("PHP54 route must be refutes -> DISPROVED")
        candidate = request.imported_candidate.artifact
        payload = self.workspace.storage.get_bytes(candidate.payload_digest)
        decoded = RawLRATRefutation.from_bytes(payload)
        if decoded != request.decoded_payload:
            raise _fail("decoded raw LRAT differs from imported immutable bytes")

        # Reject producer-evidence drift before any mathematical validator runs.
        producer_receipt, producer_execution = _exact_producer_evidence(
            self.workspace,
            self.preparation,
            attempt_id=request.decision.attempt_id,
            candidate=candidate,
            candidate_payload=payload,
        )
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
        if {record.digest for record in validations} != {
            record.digest for record in all_records
        }:
            raise _fail("validated records differ from the exact leaf dependency")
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
                    "check": "exact-php54-unsat-leaf-dependency",
                    "passed": True,
                    "root_claim_digest": self.preparation.root_claim.claim_digest,
                    "edge_digest": request.edge.edge_digest,
                    "artifact_digests": list(
                        request.dependency_closure.artifact_digests
                    ),
                    "producer_isolation_receipt_digest": producer_receipt.digest,
                    "producer_execution_receipt_digest": producer_execution.digest,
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
        bundle, issuance = _build_and_run_bundle(
            workspace=self.workspace,
            workspace_parent=self.workspace_parent,
            preparation=self.preparation,
            loaded=self.loaded,
            route_subject=route_subject,
            candidate=candidate,
            candidate_payload=payload,
            edge=request.edge,
            dependency=request.dependency_closure,
            validations=validations,
            validation_executions=executions,
            audit=audit,
            producer_receipt=producer_receipt,
            producer_execution=producer_execution,
            producer_action=self.action,
            reproducer_lock=self.reproducer_lock,
            executor=self.validator_executor,
            timestamp=self.timestamp,
        )
        reproduction_snapshot = ReproductionExecutionSnapshot.from_issuances(
            (issuance,)
        )
        reproduction = issuance.reproduction_record
        require_reproductions(
            (reproduction,),
            route_subject=route_subject,
            problem_manifest_digest=self.manifest_digest,
            bundles={ReproductionLevel.RESULT_VERIFICATION: bundle},
            policy=self.loaded.acceptance_policy,
            registry=self.loaded.validator_registry,
            execution_resolver=reproduction_snapshot,
        )
        closure_entry = registry[_locker().CLOSURE_CAPABILITY]
        closure = ClosureRecord(
            claim_digest=self.preparation.root_claim.claim_digest,
            logical_scope=cast(Any, self.preparation.statement.logical_scope),
            acceptance_policy_digest=self.loaded.acceptance_policy.digest,
            derived_status=ClaimStatus.DISPROVED,
            supporting_edge_digest=request.edge.edge_digest,
            dependency_closure_digest=request.dependency_closure.digest,
            closure_validator_digest=closure_entry.validator_digest,
            validation_record_digests=tuple(record.digest for record in validations),
            coverage_validation_record_digests=(),
            audit_record_digests=(audit.digest,),
            reproduction_record_digests=(reproduction.digest,),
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
            reproductions=(reproduction,),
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
        self.completed = PHP54RouteEvidence(
            route_subject=route_subject,
            validations=validations,
            validation_executions=executions,
            validation_snapshot=snapshot,
            audit=audit,
            bundle=bundle,
            reproduction_issuance=issuance,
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
    preparation: PHP54CampaignPreparation,
    loaded: LoadedProblemPackage,
    route: PHP54RouteEvidence,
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
        validation_records = tuple(
            cast(
                ValidationRecord,
                reopened.load_typed_record(digest, expected_type=ValidationRecord),
            )
            for digest in route.closure.validation_record_digests
        )
        candidate_digest = next(
            record.artifact_digest
            for record in validation_records
            if record.artifact_digest != statement.artifact_digest
        )
        candidate = cast(
            Artifact,
            reopened.load_typed_record(candidate_digest, expected_type=Artifact),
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
        reproduction = cast(
            ReproductionRecord,
            reopened.load_typed_record(
                closure.reproduction_record_digests[0],
                expected_type=ReproductionRecord,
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
            AcceptancePolicy,
            reopened.load_typed_record(
                loaded.acceptance_policy.digest, expected_type=AcceptancePolicy
            ),
        )
        registry = cast(
            ValidatorRegistry,
            reopened.load_typed_record(
                loaded.validator_registry.digest, expected_type=ValidatorRegistry
            ),
        )
        bundle = verify_bundle(reopened.storage.get_bytes(route.bundle.bundle_digest))
        replay = run_and_issue_reproduction(
            bundle=bundle,
            route_subject=route_subject,
            problem_manifest_digest=route_subject.problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=reproducer_lock.entries_by_level[
                ReproductionLevel.RESULT_VERIFICATION
            ],
            output_directory=workspace_parent / "fresh-result-verification",
            timestamp=timestamp,
            executor=executor,
        )
        expected_execution = cast(
            ReproductionExecutionRecord,
            reopened.load_typed_record(
                route.reproduction_issuance.execution_record.digest,
                expected_type=ReproductionExecutionRecord,
            ),
        )
        if (
            replay.reproduction_record != reproduction
            or replay.execution_record != expected_execution
        ):
            raise _fail("fresh result verification differs from durable evidence")
        repository = ClosureRepository(
            claims=(claim,),
            edges=(edge,),
            artifacts=(statement, candidate),
            dependency_closures=(dependency,),
            validations=validation_records,
            audits=(audit,),
            reproductions=(reproduction,),
            closures=(closure,),
            route_subjects=(route_subject,),
            reproduction_bundles=(bundle,),
            problem_manifest=manifest,
            problem_manifest_digest=route_subject.problem_manifest_digest,
            validation_execution_resolver=reopened.validation_execution_snapshot(),
            reproduction_execution_resolver=ReproductionExecutionSnapshot.from_issuances(
                (replay,)
            ),
            policy=policy,
            registry=registry,
        )
        repository.require_eligible(closure)
        return derive_claim_result(closure.digest, repository)


def _runtime_only_reproduction_v2(
    *,
    workspace_parent: Path,
    preparation: PHP54CampaignPreparation,
    loaded: LoadedProblemPackage,
    route: PHP54RouteEvidence,
    candidate: Artifact,
    candidate_payload: bytes,
    cadical_path: Path,
    timestamp: str,
) -> PHP54ReproductionV2Report:
    """Rerun exact CaDiCaL output without granting core closure authority."""

    locker = _locker()
    output = ReproductionOutputSpecV2(
        role="proof",
        relative_path="candidate.lrat",
        media_type=locker.RAW_MEDIA_TYPE,
        size_bytes=len(candidate_payload),
        payload_digest=candidate.payload_digest,
    )
    argv = (
        "sealed-cadical",
        "--strict",
        "--lrat",
        "--no-binary",
        "--factor=false",
        "--seed=0",
        "instance.cnf",
        "{output:proof}",
    )
    carrier = BundleCommand.create(
        level=ReproductionLevel.BUILD_REPRODUCTION,
        argv=argv,
        executable_digest=locker.CADICAL_EXECUTABLE_DIGEST,
        cwd=".",
        expected_exit_code=20,
        timeout_seconds=30,
        memory_bytes=536_870_912,
        process_limit=1,
    )
    command = BundleCommandV2.create(
        level=ReproductionLevel.BUILD_REPRODUCTION,
        carrier_command_digest=carrier.command_digest,
        executable_alias="sealed-cadical",
        executable_digest=locker.CADICAL_EXECUTABLE_DIGEST,
        argv_template=argv,
        environment={},
        expected_exit_code=20,
        expected_stdout_digest=sha256_digest(EXPECTED_STDOUT),
        expected_stderr_digest=sha256_digest(EXPECTED_STDERR),
        outputs=(output,),
        cwd=".",
        timeout_seconds=30,
        memory_bytes=536_870_912,
        process_limit=1,
        max_stdout_bytes=1024,
        max_stderr_bytes=4096,
        max_output_file_bytes=1_048_576,
        max_aggregate_output_bytes=1_048_576,
        max_output_entries=1,
    )
    issuer = reproduction_v2_runner_implementation_digest()
    toolchain = sha256_digest(
        canonical_json_bytes(
            {
                "cadical_executable_digest": locker.CADICAL_EXECUTABLE_DIGEST,
                "issuer_implementation_digest": issuer,
                "schema_version": 1,
            }
        )
    )
    runner = sha256_digest(
        canonical_json_bytes(
            {
                "authority": "php54-runtime-only-reproduction-v2",
                "implementation_digest": issuer,
                "toolchain_digest": toolchain,
                "schema_version": 1,
            }
        )
    )
    entry = ReproducerEntry(
        level=ReproductionLevel.BUILD_REPRODUCTION,
        runner_digest=runner,
        allowed_command_digests=(command.command_digest,),
        implementation_digest=issuer,
        toolchain_digest=toolchain,
    )
    registry = ValidatorRegistry(
        validator_entries=(), reproducer_entries=(entry,)
    ).with_digest()
    policy = AcceptancePolicy(
        version="php54-runtime-only-v2-nonclosure",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(),
        minimum_trust_classification=TrustClassification.UNVERIFIED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="not-used",
        mathlib_revision="not-used",
        result_verification_required=False,
        build_reproduction_required=False,
        independent_second_check_required=False,
    ).with_digest()
    runtime_route = ClosureRouteSubject(
        problem_manifest_digest=route.route_subject.problem_manifest_digest,
        claim_digest=route.route_subject.claim_digest,
        logical_scope=route.route_subject.logical_scope,
        derived_status=ClaimStatus.DISPROVED,
        supporting_edge_digest=route.route_subject.supporting_edge_digest,
        dependency_closure_digest=route.route_subject.dependency_closure_digest,
        acceptance_policy_digest=policy.digest,
        closure_validator_digest=sha256_digest(
            b"proofgraph.php54.runtime-only-v2.nonclosure/1"
        ),
    ).with_digest()
    payloads = {"instance.cnf": preparation.statement_payload}
    manifest = ReproductionBundleManifest(
        subject_digest=runtime_route.digest,
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        problem_manifest_digest=runtime_route.problem_manifest_digest,
        problem_specification_hash=loaded.semantic_fingerprint,
        acceptance_policy_digest=policy.digest,
        toolchain_digest=toolchain,
        required_platform=current_platform_constraints(),
        files=(_bundle_file("instance.cnf", preparation.statement_payload),),
        commands=(carrier,),
        provenance={
            "authority_scope": "runtime-only-nonclosure",
            "network": "disabled",
            "reproduction_command_v2_digest": command.command_digest,
        },
        citation={"citation": loaded.manifest.source["citation"]},
        license={
            "status": "repository license not declared",
            "use": "runtime-only exact CaDiCaL output replay",
        },
    ).with_digest()
    bundle = verify_bundle(build_bundle(manifest, payloads))
    executor = BoundedLocalCampaignExecutor(
        max_stdout_bytes=command.max_stdout_bytes,
        max_stderr_bytes=command.max_stderr_bytes,
        max_output_file_bytes=command.max_output_file_bytes,
        max_aggregate_output_bytes=command.max_aggregate_output_bytes,
        max_output_entries=command.max_output_entries,
        external_executables={"sealed-cadical": cadical_path},
    )
    issuance = run_and_issue_reproduction_v2(
        bundle=bundle,
        command=command,
        route_subject=runtime_route,
        problem_manifest_digest=runtime_route.problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
        output_directory=workspace_parent / "runtime-only-v2" / "initial",
        timestamp=timestamp,
        executor=executor,
    )
    snapshot = ReproductionExecutionSnapshotV2.from_issuances((issuance,))
    require_reproduction_v2_eligible(
        issuance.reproduction_record,
        route_subject=runtime_route,
        problem_manifest_digest=runtime_route.problem_manifest_digest,
        bundle=bundle,
        command=command,
        policy=policy,
        registry=registry,
        execution_resolver=snapshot,
    )
    replay = replay_and_resolve_v2(
        issuance.reproduction_record,
        issuance.execution_record,
        bundle=bundle,
        command=command,
        route_subject=runtime_route,
        problem_manifest_digest=runtime_route.problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
        output_directory=workspace_parent / "runtime-only-v2" / "fresh-replay",
        executor=executor,
    )
    if (
        issuance.raw_exit_code != 20
        or issuance.raw_exit_status != "failed"
        or issuance.stdout != EXPECTED_STDOUT
        or issuance.stderr != EXPECTED_STDERR
        or issuance.output_items != (("proof", candidate_payload),)
    ):
        raise _fail("runtime-only V2 reproduction changed raw CaDiCaL evidence")
    return PHP54ReproductionV2Report(
        closure_authorizing=False,
        registry=registry,
        policy=policy,
        route_subject=runtime_route,
        bundle=bundle,
        command=command,
        entry=entry,
        issuance=issuance,
        snapshot=snapshot,
        replay_snapshot=replay,
    )


def run_php54_sat_lrat_campaign(
    preparation: PHP54CampaignPreparation,
    workspace_root: Path | str,
    *,
    cadical_path: Path | str,
    legacy_approval: Mapping[str, Any] | SemanticLockApproval,
    semantic_review_approval: Mapping[str, Any] | SemanticReviewApproval,
    preflight: Mapping[str, Any] | CampaignPreflightReceipt,
    activation: Mapping[str, Any] | CampaignActivationRecordV2,
) -> PHP54CampaignResult:
    """Run the exact negative calibration after caller-controlled authority."""

    if type(preparation) is not PHP54CampaignPreparation:
        raise TypeError("preparation must be exact PHP54CampaignPreparation")
    locker = _locker()
    failures = tuple(locker.check_outputs(ROOT))
    if failures:
        raise _fail("PHP54 lock preflight failed: " + "; ".join(failures))
    original_binary = Path(cadical_path)
    try:
        binary_metadata = original_binary.lstat()
        binary = original_binary.resolve(strict=True)
        binary_payload = binary.read_bytes()
    except (OSError, RuntimeError) as exc:
        raise _fail("sealed CaDiCaL executable is unavailable") from exc
    if (
        not original_binary.is_absolute()
        or original_binary.is_symlink()
        or not stat.S_ISREG(binary_metadata.st_mode)
        or binary != original_binary
        or binary_metadata.st_size != locker.CADICAL_EXECUTABLE_SIZE
        or not binary.is_file()
        or len(binary_payload) != locker.CADICAL_EXECUTABLE_SIZE
        or sha256_digest(binary_payload) != locker.CADICAL_EXECUTABLE_DIGEST
    ):
        raise _fail("sealed CaDiCaL bytes differ from the reviewed executable")
    loaded = load_problem_package(preparation.published_root, approval=legacy_approval)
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
        raise _fail("active policy differs from the reviewed policy")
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
    reproducer_lock = _parse_result_reproduction_lock(preparation, loaded)
    fixed_payloads = resolve_locked_component_payloads(validators.components, ROOT)
    validator_executor = LocalExecutor(
        additional_read_paths=(preparation.source_root, preparation.published_root)
    )
    execution_policy = preparation.profile.execution_policy
    campaign_executor = BoundedLocalCampaignExecutor(
        max_stdout_bytes=execution_policy.max_stdout_bytes,
        max_stderr_bytes=execution_policy.max_stderr_bytes,
        max_output_file_bytes=execution_policy.max_output_file_bytes,
        max_aggregate_output_bytes=execution_policy.max_aggregate_output_bytes,
        max_output_entries=execution_policy.max_output_entries,
        external_executables={"sealed-cadical": binary},
    )
    if campaign_executor.execution_policy != execution_policy:
        raise _fail("campaign executor differs from the reviewed production policy")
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
            allowed_edge_kinds=("refutes",),
        ).with_digest()
        command = preparation.command_spec
        action = CampaignCandidateAction(
            campaign_plan_digest=loaded_campaign.campaign_plan.digest,
            campaign_spec_digest=campaign.digest,
            root_claim_digest=preparation.root_claim.claim_digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=command.strategy_id,
            expected_edge_kind="refutes",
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
        if (
            route is None
            or runner_result.status is not ClaimStatus.DISPROVED
            or runner_result.closure != route.closure
            or runner.resume(prepared) != runner_result
        ):
            raise _fail("generic runner did not close the exact refutation route")
        if len(runner_result.output_bindings) != 1:
            raise _fail("campaign did not bind exactly one raw LRAT output")
        binding = runner_result.output_bindings[0]
        if binding.artifact_digest is None:
            raise _fail("raw LRAT output was not imported")
        candidate = cast(
            Artifact,
            workspace.load_typed_record(
                binding.artifact_digest, expected_type=Artifact
            ),
        )
        candidate_payload = workspace.storage.get_bytes(candidate.payload_digest)
        candidate_model = RawLRATRefutation.from_bytes(candidate_payload)
        producer_receipt, producer_execution = _exact_producer_evidence(
            workspace,
            preparation,
            attempt_id=binding.attempt_id,
            candidate=candidate,
            candidate_payload=candidate_payload,
        )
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
            raise _fail("producer received undeclared repository/work content")
        if workspace.storage.put_bytes(route.bundle.archive_bytes) != (
            route.bundle.bundle_digest
        ):
            raise _fail("result bundle CAS identity differs")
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
    reproduction_v2 = _runtime_only_reproduction_v2(
        workspace_parent=workspace_parent,
        preparation=preparation,
        loaded=loaded,
        route=route,
        candidate=candidate,
        candidate_payload=candidate_payload,
        cadical_path=binary,
        timestamp=timestamp,
    )
    if reproduction_v2.closure_authorizing:
        raise _fail("runtime-only V2 evidence crossed the closure boundary")
    loaded.reverify()
    loaded_campaign.reverify(preparation.profile_registry)
    return PHP54CampaignResult(
        preparation=preparation,
        package=loaded,
        loaded_campaign_package=loaded_campaign,
        campaign_spec=campaign,
        campaign_activation=campaign_activation,
        runner_result=runner_result,
        candidate=candidate,
        candidate_payload=candidate_payload,
        candidate_model=candidate_model,
        producer_receipt=producer_receipt,
        producer_execution_receipt=producer_execution,
        route=route,
        reproduction_v2=reproduction_v2,
        status=ClaimStatus.DISPROVED,
        semantic_result=semantic_result,
        reopened_semantic_result=reopened_result,
        policy_preflight=policy_preflight,
        runtime_root=runtime_root,
    )


def main(arguments: Sequence[str] | None = None) -> int:
    del arguments
    print(
        "Use prepare_php54_sat_lrat_campaign/run_php54_sat_lrat_campaign with "
        "caller-supplied lifecycle authority and an exact sealed CaDiCaL binary.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
