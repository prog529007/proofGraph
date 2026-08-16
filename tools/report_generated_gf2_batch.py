#!/usr/bin/env python3
"""Observe completed generated-GF(2) rehearsals without creating authority.

This module is deliberately an adapter, not a runner.  It accepts immutable
results/workspaces produced elsewhere, revalidates their durable records, and
projects them into :mod:`proofgraph.calibration_batch`'s test-only report
schema.  It never prepares or executes a campaign, supplies lifecycle
approval, persists a ProofGraph record, or treats a persisted ClosureRecord as
eligibility authority.

``CampaignObserver`` needs a cursor index.  Every observation made here puts
that non-authoritative SQLite sidecar in a temporary directory outside the
runtime workspace and deliberately omits a ``closure_repository``.  The only
semantic result projection is made separately, after the exact repository
carried by a successful ``GeneratedGF2CampaignResult`` has re-established
closure eligibility.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.calibration_batch import (  # noqa: E402
    CalibrationBatchError,
    CalibrationBatchReport,
    CalibrationCaseKey,
    CalibrationCaseReport,
    CalibrationRunObservation,
    CalibrationScenario,
    ObservationDisposition,
    RunProvenanceIdentity,
    RunRecordRef,
    RunResourceUsage,
    assemble_calibration_batch_report,
    expected_control_disposition,
    run_ledger_snapshot_digest,
)
from proofgraph.calibration_registry import (  # noqa: E402
    CalibrationRegistry,
    ImplementationLockScope,
    ProducerReceiptProtocol,
    RehearsedStatus,
    parse_calibration_registry,
)
from proofgraph.campaign import (  # noqa: E402
    AttemptOutputBinding,
    BoundedLocalCampaignExecutor,
    CampaignCandidateAction,
    CampaignExecutionReceipt,
    CampaignRunPolicy,
    CampaignSchedulingDecision,
    NodeCommandSpecV2,
    ProducerIsolationReceiptV2,
    campaign_records,
)
from proofgraph.canonical import (  # noqa: E402
    CanonicalizationError,
    canonical_json_bytes,
    require_record_digest,
    sha256_digest,
    validate_digest,
)
from proofgraph.domain_registry import DomainPackRegistry  # noqa: E402
from proofgraph.models import (  # noqa: E402
    AttemptEvent,
    AttemptRecord,
    Artifact,
    AuditRecord,
    CampaignActivationRecord,
    CampaignSpec,
    Claim,
    ClaimStatus,
    ClosureRecord,
    EvidenceEdge,
    PolicyComparisonRecord,
    ReproductionExecutionRecord,
    ReproductionRecord,
    ValidationRecord,
    ValidatorExecutionRecord,
)
from proofgraph.observation import (  # noqa: E402
    CampaignObservationSnapshot,
    CampaignObserver,
)
from proofgraph.graph import DependencyClosure  # noqa: E402
from proofgraph.result_identity import derive_claim_result  # noqa: E402
from proofgraph.runtime import RuntimeWorkspace, ValidationExecutionSnapshot  # noqa: E402
from proofgraph.manifest import SemanticLockApproval, load_problem_package  # noqa: E402
from proofgraph.onboarding import (  # noqa: E402
    ProblemProfileRegistry,
    build_campaign_package,
    load_campaign_package,
)
from proofgraph.policy import require_policy_at_least_as_strong  # noqa: E402
from proofgraph_gf2.models import (  # noqa: E402
    GF2LinearSystem,
    GF2InconsistencyCertificate,
    GF2SolutionCertificate,
)
from tools.lock_generated_gf2_package import (  # noqa: E402
    PACKAGE_RELATIVE,
    check_outputs as check_generated_gf2_outputs,
    discovery_command_spec as locked_discovery_command_spec,
    domain_registration as locked_domain_registration,
    production_profile as locked_production_profile,
    statement_artifact as locked_statement_artifact,
)
from tools.run_generated_gf2_campaign import (  # noqa: E402
    FIXED_TIMESTAMP,
    GeneratedGF2CampaignPreparation,
    GeneratedGF2CampaignResult,
)


GF2_FAMILY_ID = "generated-gf2"
GF2_CASES = ("negative", "positive")
GF2_CALIBRATION_IDS = tuple(f"generated-gf2-{case}" for case in GF2_CASES)
GF2_GENERATION_COMMITMENT_PAYLOAD_DIGEST = (
    "sha256:4668d05078c36484086f2c99d27a1e16ab8f9e8afd8d4a74b103b8dac383f003"
)
GF2_PLANNED_CONTROLS = (
    CalibrationScenario.MALFORMED_CANDIDATE,
    CalibrationScenario.OPERATION_LIMIT_EXHAUSTED,
    CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT,
    CalibrationScenario.VALIDATOR_DISAGREEMENT,
)
_REGISTRY_PATH = ROOT / "calibrations" / "registry.json"
_EXPECTED_STATUSES = {
    "negative": ClaimStatus.DISPROVED,
    "positive": ClaimStatus.PROVED,
}
_MAX_GENERATION_COMMITMENT_BYTES = 65_536
_MAX_RUNTIME_SNAPSHOT_ENTRIES = 100_000
_MAX_RUNTIME_SNAPSHOT_BYTES = 1_073_741_824


class GeneratedGF2BatchReportError(CalibrationBatchError):
    """Generated-GF(2) runtime facts cannot support the requested observation."""


def _fail(message: str) -> GeneratedGF2BatchReportError:
    return GeneratedGF2BatchReportError(message)


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _fail(f"generation commitment contains duplicate key {key!r}")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class _GenerationCommitment:
    payload_digest: str
    instances: Mapping[str, tuple[str, ClaimStatus]]


def _parse_generation_commitment(payload: bytes) -> _GenerationCommitment:
    """Parse the exact source-only commitment needed to bind a batch report."""

    if type(payload) is not bytes:
        raise TypeError("generation commitment payload must be exact bytes")
    if not payload or len(payload) > _MAX_GENERATION_COMMITMENT_BYTES:
        raise _fail("generation commitment payload has an invalid byte length")
    payload_digest = sha256_digest(payload)
    if payload_digest != GF2_GENERATION_COMMITMENT_PAYLOAD_DIGEST:
        raise _fail("generation commitment differs from the reviewed GF(2) source batch")
    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_strict_pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                _fail(f"generation commitment contains non-finite token {token!r}")
            ),
        )
    except GeneratedGF2BatchReportError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, TypeError, ValueError) as exc:
        raise _fail("generation commitment is not bounded canonical JSON") from exc
    if type(decoded) is not dict:
        raise _fail("generation commitment is not one canonical JSON object")
    try:
        canonical = canonical_json_bytes(decoded)
    except (CanonicalizationError, RecursionError, TypeError, ValueError) as exc:
        raise _fail("generation commitment is not bounded canonical JSON") from exc
    if canonical != payload:
        raise _fail("generation commitment is not one canonical JSON object")
    if set(decoded) != {
        "column_count",
        "generator_algorithm",
        "generator_implementation_digest",
        "instances",
        "private_oracle_payload_digest",
        "row_count",
        "schema_version",
        "seed_commitment",
    }:
        raise _fail("generation commitment has an unexpected top-level shape")
    if (
        type(decoded["schema_version"]) is not int
        or decoded["schema_version"] != 1
        or type(decoded["row_count"]) is not int
        or decoded["row_count"] != 17
        or type(decoded["column_count"]) is not int
        or decoded["column_count"] != 16
        or type(decoded["generator_algorithm"]) is not str
        or decoded["generator_algorithm"]
        != "shake256-planted-full-column-rank-row-permuted-v1"
    ):
        raise _fail("generation commitment differs from the GF(2) v1 contract")
    for name in (
        "generator_implementation_digest",
        "private_oracle_payload_digest",
        "seed_commitment",
    ):
        try:
            validate_digest(decoded[name])
        except Exception as exc:
            raise _fail(f"generation commitment {name} is not a digest") from exc
    raw_instances = decoded["instances"]
    if type(raw_instances) is not list or len(raw_instances) != 2:
        raise _fail("generation commitment must bind exactly two instances")
    instances: dict[str, tuple[str, ClaimStatus]] = {}
    encountered_cases: list[str] = []
    for raw in raw_instances:
        if type(raw) is not dict or set(raw) != {
            "case_id",
            "certificate_payload_digest",
            "expected_status",
            "instance_payload_digest",
        }:
            raise _fail("generation commitment instance has an unexpected shape")
        case = raw["case_id"]
        if type(case) is not str:
            raise _fail("generation commitment case_id must be a string")
        if case not in GF2_CASES or case in instances:
            raise _fail("generation commitment cases are unsupported or duplicated")
        encountered_cases.append(case)
        expected = _EXPECTED_STATUSES[case]
        if (
            type(raw["expected_status"]) is not str
            or raw["expected_status"] != expected.value
        ):
            raise _fail("generation commitment case polarity is inconsistent")
        try:
            # The reviewed commitment binds these oracle bytes, but this
            # semantic batch deliberately does not require byte-identical
            # certificates: an independently valid alternate witness remains
            # acceptable.  The producer never receives this commitment.
            validate_digest(raw["certificate_payload_digest"])
            validate_digest(raw["instance_payload_digest"])
        except Exception as exc:
            raise _fail("generation commitment instance contains an invalid digest") from exc
        instances[case] = (raw["instance_payload_digest"], expected)
    if tuple(encountered_cases) != GF2_CASES:
        raise _fail("generation commitment does not bind the exact GF(2) case pair")
    return _GenerationCommitment(
        payload_digest=payload_digest,
        instances=instances,
    )


def _require_preparation(
    preparation: GeneratedGF2CampaignPreparation,
    *,
    commitment: _GenerationCommitment | None = None,
) -> None:
    if type(preparation) is not GeneratedGF2CampaignPreparation:
        raise TypeError("preparation must be an exact GeneratedGF2CampaignPreparation")
    if (
        type(preparation.domain_registry) is not DomainPackRegistry
        or type(preparation.profile_registry) is not ProblemProfileRegistry
    ):
        raise _fail("preparation registries must use the exact reviewed implementations")
    if preparation.case not in GF2_CASES:
        raise _fail("preparation has an unsupported generated GF(2) case")
    expected_source = (ROOT / PACKAGE_RELATIVE / preparation.case).resolve(
        strict=True
    )
    if (
        preparation.source_root.resolve(strict=True) != expected_source
        or preparation.build.source_root.resolve(strict=True) != expected_source
    ):
        raise _fail("preparation does not use the exact reviewed GF(2) package")
    loaded = load_problem_package(expected_source)
    if (
        preparation.build.problem_package != loaded
        or preparation.build.profile != preparation.profile
    ):
        raise _fail("preparation package/profile differs from the reviewed source")
    preparation.root_claim.require_valid_digest()
    preparation.statement.require_valid_digest()
    preparation.profile.require_valid_digest()
    preparation.command_spec.require_valid_digest()
    try:
        decoded_instance = GF2LinearSystem.from_bytes(preparation.statement_payload)
    except Exception as exc:
        raise _fail("preparation statement is not the exact GF(2) wire form") from exc
    expected_statement = locked_statement_artifact(ROOT, preparation.case)
    expected_profile = locked_production_profile(
        ROOT,
        preparation.case,
        expected_statement,
    )
    expected_command = locked_discovery_command_spec(
        ROOT,
        preparation.case,
        expected_statement,
    )
    expected_registration = locked_domain_registration(ROOT)
    if preparation.statement.logical_scope is None:
        raise _fail("preparation statement lacks its exact logical scope")
    expected_root_claim = Claim(
        problem_version=loaded.manifest.version,
        kind=preparation.profile.root_claim_kind,
        statement_artifact_digest=expected_statement.artifact_digest,
        logical_scope=preparation.statement.logical_scope,
    ).with_digest()
    plan = preparation.build.campaign_plan
    plan.require_valid_digest()
    expected_build = build_campaign_package(
        expected_source,
        profile=expected_profile,
        campaign_id=f"generated-gf2-{preparation.case}-production",
        campaign_version="1.0.0",
        root_claim={"claim_digest": expected_root_claim.claim_digest},
        budget=plan.budget,
        stop_policy=plan.stop_policy,
        requested_by=preparation.build.semantic_review_request.requested_by,
        requested_at=preparation.build.semantic_review_request.requested_at,
    )
    trusted_profile_registry = ProblemProfileRegistry((expected_profile,)).freeze()
    published = load_campaign_package(
        preparation.published_root,
        registry=trusted_profile_registry,
    )
    expected_manifest_digest = sha256_digest(
        canonical_json_bytes(loaded.manifest.to_dict())
    )
    if (
        type(preparation.instance) is not GF2LinearSystem
        or preparation.instance != decoded_instance
        or preparation.statement != expected_statement
        or preparation.profile != expected_profile
        or preparation.command_spec != expected_command
        or len(preparation.domain_registry.registrations) != 1
        or preparation.domain_registry.registrations[0].domain_pack_and_version
        != expected_registration.domain_pack_and_version
        or preparation.domain_registry.registrations[0].registration_digest
        != expected_registration.registration_digest
        or preparation.profile_registry.frozen is not True
        or preparation.profile_registry.profiles() != (expected_profile,)
        or preparation.build != expected_build
        or published.problem_package.manifest != loaded.manifest
        or published.problem_package.acceptance_policy
        != loaded.acceptance_policy
        or published.problem_package.validator_registry
        != loaded.validator_registry
        or published.problem_package.semantic_fingerprint
        != loaded.semantic_fingerprint
        or published.profile != expected_profile
        or published.campaign_plan != expected_build.campaign_plan
        or published.package_lock_root != expected_build.package_lock_root
        or published.semantic_review_request
        != expected_build.semantic_review_request
        or published.approval is not None
        or published.preflight is not None
        or published.activation is not None
        or preparation.root_claim != expected_root_claim
        or preparation.root_claim.statement_artifact_digest
        != preparation.statement.artifact_digest
        or preparation.root_claim.problem_version
        != preparation.build.problem_package.manifest.version
        or sha256_digest(preparation.statement_payload)
        != preparation.statement.payload_digest
        or plan.campaign_id
        != f"generated-gf2-{preparation.case}-production"
        or plan.version != "1.0.0"
        or plan.problem_id != loaded.manifest.id
        or plan.problem_version != loaded.manifest.version
        or plan.profile_id != preparation.profile.profile_id
        or plan.profile_version != preparation.profile.profile_version
        or plan.problem_profile_digest != preparation.profile.digest
        or plan.semantic_fingerprint != loaded.semantic_fingerprint
        or plan.problem_manifest_digest != expected_manifest_digest
        or plan.root_claim != {"claim_digest": expected_root_claim.claim_digest}
        or plan.strategy_ids != preparation.profile.strategy_ids
        or plan.budget.max_attempts != 1
        or plan.budget.max_wall_time_seconds != 20
        or plan.budget.max_retries_per_action != 0
        or plan.stop_policy.stop_on_first_eligible_route is not True
        or plan.stop_policy.budget_exhaustion_outcome != "unresolved"
        or plan.stop_policy.strategy_exhaustion_outcome != "unresolved"
        or plan.execution_policy != preparation.profile.execution_policy
        or plan.acceptance_policy_digest != loaded.acceptance_policy.digest
        or plan.validator_registry_digest != loaded.validator_registry.digest
        or plan.network_policy != "disabled"
    ):
        raise _fail("preparation no longer binds its exact root statement")
    if commitment is not None:
        instance_digest, _ = commitment.instances[preparation.case]
        if preparation.statement.payload_digest != instance_digest:
            raise _fail("preparation statement differs from the generation commitment")


def generated_gf2_case_key(
    preparation: GeneratedGF2CampaignPreparation,
    *,
    generation_commitment_payload: bytes | None = None,
) -> CalibrationCaseKey:
    """Project a status-free case key from an already-published preparation."""

    commitment = (
        None
        if generation_commitment_payload is None
        else _parse_generation_commitment(generation_commitment_payload)
    )
    _require_preparation(preparation, commitment=commitment)
    manifest = preparation.build.problem_package.manifest
    return CalibrationCaseKey(
        calibration_id=f"generated-gf2-{preparation.case}",
        problem_manifest_digest=sha256_digest(canonical_json_bytes(manifest.to_dict())),
        claim_digest=preparation.root_claim.claim_digest,
        logical_scope=preparation.root_claim.logical_scope,
    ).with_digest()


@dataclass(frozen=True, slots=True)
class _ProducerTerminalFact:
    digest: str
    attempt_id: str
    execution_receipt_digest: str
    raw_exit_status: str
    raw_exit_code: int | None
    expected_exit_code: int
    timed_out: bool


@dataclass(frozen=True, slots=True)
class _ExecutionTerminalFact:
    digest: str
    attempt_id: str
    exit_status: str
    output_count: int


@dataclass(frozen=True, slots=True)
class _DurableFailureFacts:
    producer_terminals: tuple[_ProducerTerminalFact, ...]
    execution_terminals: tuple[_ExecutionTerminalFact, ...]
    timed_out_valid_output_count: int
    output_binding_facts: tuple[tuple[str, str, str | None], ...]
    validation_results_by_artifact: tuple[tuple[str, tuple[bool | str, ...]], ...]
    candidate_count: int
    closure_count: int
    reproduction_count: int
    reproduction_execution_count: int


def _derive_failure_classification(
    facts: _DurableFailureFacts,
) -> tuple[str, ObservationDisposition]:
    """Classify only stable ledger facts; never exception or stderr text."""

    if any(
        count
        for count in (
            facts.closure_count,
            facts.reproduction_count,
            facts.reproduction_execution_count,
        )
    ):
        return (
            "unexpected-authority-records",
            ObservationDisposition.QUARANTINED_NON_AUTHORIZING,
        )

    if len(facts.producer_terminals) != 1 or len(facts.execution_terminals) != 1:
        return (
            "unclassified-failure",
            ObservationDisposition.QUARANTINED_NON_AUTHORIZING,
        )
    producer = facts.producer_terminals[0]
    execution = facts.execution_terminals[0]
    no_validations = not facts.validation_results_by_artifact
    matches: list[tuple[str, ObservationDisposition]] = []
    if (
        producer.raw_exit_status == "failed"
        and producer.raw_exit_code == 3
        and producer.expected_exit_code == 0
        and producer.timed_out is False
        and execution.exit_status == "failed"
        and execution.output_count == 0
        and facts.output_binding_facts
        == (("rejected", "unexpected_exit_code", None),)
        and facts.candidate_count == 0
        and no_validations
        and facts.timed_out_valid_output_count == 0
    ):
        matches.append(
            (
                CalibrationScenario.OPERATION_LIMIT_EXHAUSTED.value,
                ObservationDisposition.UNRESOLVED_RESULT,
            )
        )
    malformed_binding = (
        facts.output_binding_facts[0]
        if len(facts.output_binding_facts) == 1
        else None
    )
    if (
        producer.raw_exit_status == "succeeded"
        and producer.raw_exit_code == 0
        and producer.expected_exit_code == 0
        and producer.timed_out is False
        and execution.exit_status == "succeeded"
        and execution.output_count == 1
        and malformed_binding is not None
        and malformed_binding[:2] == ("rejected", "artifact_schema")
        and malformed_binding[2] is not None
        and facts.candidate_count == 0
        and no_validations
        and facts.timed_out_valid_output_count == 0
    ):
        matches.append(
            (
                CalibrationScenario.MALFORMED_CANDIDATE.value,
                ObservationDisposition.REJECTED_NON_AUTHORIZING,
            )
        )
    if (
        producer.raw_exit_status == "timed_out"
        and producer.raw_exit_code is not None
        and producer.raw_exit_code < 0
        and producer.expected_exit_code == 0
        and producer.timed_out is True
        and execution.exit_status == "timed_out"
        and execution.output_count == 1
        and facts.output_binding_facts == (("rejected", "timed_out", None),)
        and facts.candidate_count == 0
        and no_validations
        and facts.timed_out_valid_output_count == 1
    ):
        matches.append(
            (
                CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT.value,
                ObservationDisposition.UNRESOLVED_RESULT,
            )
        )
    disagreement = (
        len(facts.validation_results_by_artifact) == 2
        and all(
            {value for value in results if type(value) is bool} == {False, True}
            for _artifact, results in facts.validation_results_by_artifact
        )
    )
    if (
        producer.raw_exit_status == "succeeded"
        and producer.raw_exit_code == 0
        and producer.expected_exit_code == 0
        and producer.timed_out is False
        and execution.exit_status == "succeeded"
        and execution.output_count == 1
        and not facts.output_binding_facts
        and facts.candidate_count == 1
        and disagreement
        and facts.timed_out_valid_output_count == 0
    ):
        matches.append(
            (
                CalibrationScenario.VALIDATOR_DISAGREEMENT.value,
                ObservationDisposition.REJECTED_NON_AUTHORIZING,
            )
        )
    if len(matches) == 1:
        return matches[0]

    return (
        "unclassified-failure",
        ObservationDisposition.QUARANTINED_NON_AUTHORIZING,
    )


@dataclass(frozen=True, slots=True)
class _ObservedWorkspace:
    snapshot: CampaignObservationSnapshot
    provenance: RunProvenanceIdentity
    campaign_spec: CampaignSpec
    approvals: tuple[SemanticLockApproval, ...]
    policy_comparisons: tuple[PolicyComparisonRecord, ...]
    activations: tuple[CampaignActivationRecord, ...]
    commands: tuple[NodeCommandSpecV2, ...]
    run_policies: tuple[CampaignRunPolicy, ...]
    actions: tuple[CampaignCandidateAction, ...]
    decisions: tuple[CampaignSchedulingDecision, ...]
    attempt_records: tuple[AttemptRecord, ...]
    attempt_events: tuple[AttemptEvent, ...]
    artifacts: tuple[Artifact, ...]
    audits: tuple[AuditRecord, ...]
    closures: tuple[ClosureRecord, ...]
    reproductions: tuple[ReproductionRecord, ...]
    reproduction_executions: tuple[ReproductionExecutionRecord, ...]
    producer_receipts: tuple[ProducerIsolationReceiptV2, ...]
    execution_receipts: tuple[CampaignExecutionReceipt, ...]
    output_bindings: tuple[AttemptOutputBinding, ...]
    validations: tuple[ValidationRecord, ...]
    validator_executions: tuple[ValidatorExecutionRecord, ...]
    validation_snapshot: ValidationExecutionSnapshot
    captured_output_payloads: tuple[tuple[str, bytes], ...]
    captured_channel_payloads: tuple[tuple[str, bytes], ...]
    record_payloads: tuple[tuple[str, str, bytes], ...]


def _runtime_workspace_manifest(
    root: Path,
) -> tuple[tuple[str, str, int, str], ...]:
    """Return a no-follow content manifest after enforcing observation caps."""

    root_stat = root.lstat()
    if not stat.S_ISDIR(root_stat.st_mode) or root.is_symlink():
        raise _fail("runtime root must be a real directory, not a link")
    entry_count = 0
    payload_bytes = 0
    manifest: list[tuple[str, str, int, str]] = []
    for raw_directory, directory_names, file_names in os.walk(
        root, topdown=True, followlinks=False
    ):
        directory_names.sort()
        file_names.sort()
        directory = Path(raw_directory)
        for name in (*directory_names, *file_names):
            entry_count += 1
            if entry_count > _MAX_RUNTIME_SNAPSHOT_ENTRIES:
                raise _fail("runtime workspace exceeds the snapshot entry cap")
            item = directory / name
            item_stat = item.lstat()
            if stat.S_ISLNK(item_stat.st_mode):
                raise _fail("runtime workspace contains a symbolic link")
            if stat.S_ISREG(item_stat.st_mode):
                payload_bytes += item_stat.st_size
                if payload_bytes > _MAX_RUNTIME_SNAPSHOT_BYTES:
                    raise _fail("runtime workspace exceeds the snapshot byte cap")
                flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                flags |= getattr(os, "O_NOFOLLOW", 0)
                try:
                    descriptor = os.open(item, flags)
                except OSError as exc:
                    raise _fail(
                        "runtime workspace file could not be opened without following links"
                    ) from exc
                try:
                    opened = os.fstat(descriptor)
                    if (
                        not stat.S_ISREG(opened.st_mode)
                        or (opened.st_dev, opened.st_ino, opened.st_size)
                        != (item_stat.st_dev, item_stat.st_ino, item_stat.st_size)
                    ):
                        raise _fail("runtime workspace changed during snapshotting")
                    hasher = hashlib.sha256()
                    while True:
                        chunk = os.read(descriptor, 1_048_576)
                        if not chunk:
                            break
                        hasher.update(chunk)
                    if os.fstat(descriptor).st_size != opened.st_size:
                        raise _fail("runtime workspace changed during snapshotting")
                finally:
                    os.close(descriptor)
                manifest.append(
                    (
                        item.relative_to(root).as_posix(),
                        "file",
                        item_stat.st_size,
                        f"sha256:{hasher.hexdigest()}",
                    )
                )
            elif not stat.S_ISDIR(item_stat.st_mode):
                raise _fail("runtime workspace contains a special filesystem entry")
            else:
                manifest.append(
                    (item.relative_to(root).as_posix(), "directory", 0, "")
                )
    final_root_stat = root.lstat()
    if (
        not stat.S_ISDIR(final_root_stat.st_mode)
        or (final_root_stat.st_dev, final_root_stat.st_ino)
        != (root_stat.st_dev, root_stat.st_ino)
    ):
        raise _fail("runtime root changed during snapshotting")
    return tuple(manifest)


def _copy_runtime_workspace(source: Path, destination: Path) -> None:
    """Copy one closed runtime tree without following links or touching source bytes."""

    source_before = _runtime_workspace_manifest(source)
    try:
        shutil.copytree(source, destination, symlinks=True)
    except (OSError, shutil.Error) as exc:
        raise _fail("runtime workspace could not be snapshotted safely") from exc
    source_after = _runtime_workspace_manifest(source)
    destination_manifest = _runtime_workspace_manifest(destination)
    if source_before != source_after or source_before != destination_manifest:
        raise _fail("runtime workspace changed while its snapshot was copied")


def _resource_usage(snapshot: CampaignObservationSnapshot) -> RunResourceUsage:
    usage = snapshot.resource_usage
    if set(usage) != {
        "attempt_count",
        "terminal_attempt_count",
        "telemetry_count",
        "token_cost",
        "compute_cost",
        "wall_time_seconds",
        "peak_memory_bytes",
    }:
        raise _fail("campaign observer returned an unexpected resource summary")
    return RunResourceUsage(
        attempt_count=usage["attempt_count"],
        terminal_attempt_count=usage["terminal_attempt_count"],
        telemetry_count=usage["telemetry_count"],
        token_cost=usage["token_cost"],
        compute_cost=usage["compute_cost"],
        wall_time_seconds=usage["wall_time_seconds"],
        peak_memory_bytes=usage["peak_memory_bytes"],
    )


def _parse_attempt_projection(
    workspace: RuntimeWorkspace,
) -> tuple[tuple[AttemptRecord, ...], tuple[AttemptEvent, ...]]:
    """Reparse the ledger's indexed attempt projection into strict core models."""

    attempts: list[AttemptRecord] = []
    events: list[AttemptEvent] = []
    for indexed_attempt in workspace.ledger.attempts():
        payload = indexed_attempt.record.canonical_bytes
        try:
            value = json.loads(
                payload.decode("utf-8", errors="strict"),
                object_pairs_hook=_strict_pairs,
                parse_constant=lambda token: (_ for _ in ()).throw(
                    _fail(f"attempt record contains non-finite token {token!r}")
                ),
            )
            parsed_attempt = AttemptRecord.from_dict(value)
        except GeneratedGF2BatchReportError:
            raise
        except Exception as exc:
            raise _fail("workspace AttemptRecord is not canonical") from exc
        if (
            type(value) is not dict
            or canonical_json_bytes(value) != payload
            or parsed_attempt.attempt_id != indexed_attempt.attempt_id
        ):
            raise _fail("workspace AttemptRecord differs from its ledger projection")
        attempts.append(parsed_attempt)
        for indexed_event in workspace.ledger.events(indexed_attempt.attempt_id):
            event_payload = indexed_event.canonical_bytes
            try:
                event_value = json.loads(
                    event_payload.decode("utf-8", errors="strict"),
                    object_pairs_hook=_strict_pairs,
                    parse_constant=lambda token: (_ for _ in ()).throw(
                        _fail(
                            "attempt event contains non-finite token "
                            f"{token!r}"
                        )
                    ),
                )
                parsed_event = AttemptEvent.from_dict(event_value)
                parsed_event.require_valid_digest()
            except GeneratedGF2BatchReportError:
                raise
            except Exception as exc:
                raise _fail("workspace AttemptEvent is not canonical") from exc
            if (
                type(event_value) is not dict
                or canonical_json_bytes(event_value) != event_payload
                or parsed_event.attempt_id != indexed_event.attempt_id
                or parsed_event.sequence_number != indexed_event.sequence
                or parsed_event.event_type != indexed_event.event_type
                or parsed_event.digest != indexed_event.event_id
            ):
                raise _fail("workspace AttemptEvent differs from its ledger projection")
            events.append(parsed_event)
    return tuple(attempts), tuple(events)


def _observe_workspace(
    runtime_root: Path | str,
    *,
    expected_campaign_spec_digest: str | None = None,
    expected_campaign_plan_digest: str,
) -> _ObservedWorkspace:
    supplied = Path(runtime_root)
    if supplied.is_symlink():
        raise _fail("runtime root must not be a symbolic link")
    configured = supplied.resolve(strict=True)
    if not (configured / "v1" / "ledger.sqlite3").is_file():
        raise _fail("runtime root is not an existing ProofGraph v1 workspace")
    with tempfile.TemporaryDirectory(prefix="proofgraph-gf2-observation-") as raw:
        temporary_root = Path(raw)
        replay_root = temporary_root / "runtime"
        _copy_runtime_workspace(configured, replay_root)
        with RuntimeWorkspace(replay_root) as workspace:
            workspace.validate_integrity()
            campaigns = workspace.typed_records(CampaignSpec)
            if len(campaigns) != 1:
                raise _fail("reportable workspace must contain exactly one CampaignSpec")
            campaign = campaigns[0]
            if (
                expected_campaign_spec_digest is not None
                and campaign.digest != expected_campaign_spec_digest
            ):
                raise _fail("workspace CampaignSpec differs from the completed result")

            sidecar = Path(raw) / "observation.sqlite3"
            snapshot = CampaignObserver(
                workspace.ledger,
                campaign_spec_digest=campaign.digest,
                closure_repository=None,
                observation_index_path=sidecar,
            ).snapshot()
            records_by_id = {item.record_id: item for item in snapshot.records}
            plan_link_source_kinds = {
                "AttemptOutputBinding",
                "CampaignCandidateAction",
                "CampaignSchedulingDecision",
            }
            expected_missing_plan_sources = {
                item.record_id
                for item in snapshot.records
                if item.kind in plan_link_source_kinds
            }
            source_kind_counts = {
                kind: sum(item.kind == kind for item in snapshot.records)
                for kind in plan_link_source_kinds
            }
            if (
                source_kind_counts["CampaignCandidateAction"] != 1
                or source_kind_counts["CampaignSchedulingDecision"] != 1
                or source_kind_counts["AttemptOutputBinding"] > 1
            ):
                raise _fail(
                    "campaign observation has an unexpected plan-link source inventory"
                )
            missing_plan_sources: set[str] = set()
            for blocker in snapshot.blockers:
                source = records_by_id.get(blocker.source_record_id)
                if (
                    source is None
                    or blocker.code != "relationship.target_missing"
                    or blocker.relation != "belongs_to"
                    or blocker.target_kind != "CampaignPlan"
                    or blocker.target_id != expected_campaign_plan_digest
                    or source.kind not in plan_link_source_kinds
                    or source.record_id in missing_plan_sources
                ):
                    raise _fail(
                        "campaign observation contains an unexpected unresolved "
                        "record linkage"
                    )
                missing_plan_sources.add(source.record_id)
            if missing_plan_sources != expected_missing_plan_sources:
                raise _fail(
                    "campaign observation does not expose the exact expected "
                    "non-persisted CampaignPlan links"
                )

            refs = tuple(
                sorted(
                    (
                        RunRecordRef(
                            record_id=item.record_id,
                            kind=item.kind,
                            envelope_digest=item.envelope_digest,
                            identity_field=item.identity_field,
                        )
                        for item in snapshot.records
                    ),
                    key=lambda item: (
                        item.record_id,
                        item.kind,
                        item.envelope_digest,
                        item.identity_field or "",
                    ),
                )
            )
            attempts = tuple(sorted(item.attempt_id for item in snapshot.attempts))
            producer_receipts = campaign_records(
                workspace, ProducerIsolationReceiptV2
            )
            output_bindings = campaign_records(workspace, AttemptOutputBinding)
            if any(
                item.campaign_spec_digest != campaign.digest
                for item in (*producer_receipts, *output_bindings)
            ):
                raise _fail("workspace contains records for another campaign")
            attempt_ids = set(attempts)
            if any(
                item.attempt_id not in attempt_ids
                for item in (*producer_receipts, *output_bindings)
            ):
                raise _fail("campaign receipt refers to an unobserved attempt")
            expected_execution_digests = {
                item.execution_receipt_digest
                for item in (*producer_receipts, *output_bindings)
            }
            execution_receipts = campaign_records(
                workspace, CampaignExecutionReceipt
            )
            if {
                item.digest for item in execution_receipts
            } != expected_execution_digests:
                raise _fail(
                    "campaign execution receipts differ from their durable references"
                )
            for receipt in execution_receipts:
                linked_plan_digests = {
                    item.campaign_plan_digest
                    for item in (*producer_receipts, *output_bindings)
                    if item.execution_receipt_digest == receipt.digest
                }
                linked_attempt_ids = {
                    item.attempt_id
                    for item in (*producer_receipts, *output_bindings)
                    if item.execution_receipt_digest == receipt.digest
                }
                if (
                    receipt.attempt_id not in attempt_ids
                    or linked_plan_digests != {receipt.campaign_plan_digest}
                    or linked_attempt_ids != {receipt.attempt_id}
                ):
                    raise _fail(
                        "campaign execution receipt differs from its attempt linkage"
                    )
            captured_output_payloads: list[tuple[str, bytes]] = []
            for digest in sorted(
                {
                    output_digest
                    for receipt in execution_receipts
                    for output_digest in receipt.output_digests
                }
            ):
                try:
                    payload = workspace.storage.get_quarantined(digest)
                except Exception as exc:
                    raise _fail(
                        "campaign execution receipt names unavailable output bytes"
                    ) from exc
                if sha256_digest(payload) != digest:
                    raise _fail("captured output bytes differ from their receipt digest")
                captured_output_payloads.append((digest, payload))
            captured_channel_payloads: list[tuple[str, bytes]] = []
            for digest in sorted(
                {
                    channel_digest
                    for receipt in execution_receipts
                    for channel_digest in (
                        receipt.stdout_digest,
                        receipt.stderr_digest,
                    )
                }
            ):
                try:
                    payload = workspace.storage.get_quarantined(digest)
                except Exception as exc:
                    raise _fail(
                        "campaign execution receipt names unavailable channel bytes"
                    ) from exc
                if sha256_digest(payload) != digest:
                    raise _fail("captured channel bytes differ from their receipt digest")
                captured_channel_payloads.append((digest, payload))
            provenance = RunProvenanceIdentity(
                campaign_spec_digest=campaign.digest,
                ledger_snapshot_digest=run_ledger_snapshot_digest(refs),
                attempt_ids=attempts,
                record_refs=refs,
                resource_usage=_resource_usage(snapshot),
            ).with_digest()
            attempt_records, attempt_events = _parse_attempt_projection(workspace)
            return _ObservedWorkspace(
                snapshot=snapshot,
                provenance=provenance,
                campaign_spec=campaign,
                approvals=workspace.typed_records(SemanticLockApproval),
                policy_comparisons=workspace.typed_records(PolicyComparisonRecord),
                activations=workspace.typed_records(CampaignActivationRecord),
                commands=campaign_records(workspace, NodeCommandSpecV2),
                run_policies=campaign_records(workspace, CampaignRunPolicy),
                actions=campaign_records(workspace, CampaignCandidateAction),
                decisions=campaign_records(workspace, CampaignSchedulingDecision),
                attempt_records=attempt_records,
                attempt_events=attempt_events,
                artifacts=workspace.typed_records(Artifact),
                audits=workspace.typed_records(AuditRecord),
                closures=workspace.typed_records(ClosureRecord),
                reproductions=workspace.typed_records(ReproductionRecord),
                reproduction_executions=workspace.typed_records(
                    ReproductionExecutionRecord
                ),
                producer_receipts=producer_receipts,
                execution_receipts=execution_receipts,
                output_bindings=output_bindings,
                validations=workspace.typed_records(ValidationRecord),
                validator_executions=workspace.typed_records(
                    ValidatorExecutionRecord
                ),
                validation_snapshot=workspace.validation_execution_snapshot(),
                captured_output_payloads=tuple(captured_output_payloads),
                captured_channel_payloads=tuple(captured_channel_payloads),
                record_payloads=tuple(
                    (
                        record.content_id,
                        record.kind,
                        record.canonical_bytes,
                    )
                    for record in workspace.ledger.records()
                ),
            )


def _candidate_payload_is_valid(
    preparation: GeneratedGF2CampaignPreparation,
    payload: bytes,
) -> bool:
    command = preparation.command_spec
    trusted_registry = DomainPackRegistry((locked_domain_registration(ROOT),))
    try:
        decoded = trusted_registry.decode_artifact(
            command.node_spec.domain_pack_and_version,
            command.outputs[0].artifact_kind,
            payload,
        )
    except Exception:
        return False
    instance = preparation.instance
    if preparation.case == "positive":
        if (
            type(decoded) is not GF2SolutionCertificate
            or decoded.instance_payload_digest != preparation.statement.payload_digest
            or len(decoded.solution_bits) != instance.column_count
        ):
            return False
        assignment = tuple(int(bit) for bit in decoded.solution_bits)
        return all(
            sum(
                assignment[column]
                for column, coefficient in enumerate(row)
                if coefficient == "1"
            )
            % 2
            == int(rhs)
            for row, rhs in zip(instance.rows, instance.rhs, strict=True)
        )
    if (
        type(decoded) is not GF2InconsistencyCertificate
        or decoded.instance_payload_digest != preparation.statement.payload_digest
        or len(decoded.row_combination_bits) != instance.row_count
    ):
        return False
    combined_row = 0
    combined_rhs = 0
    for selected, row, rhs in zip(
        decoded.row_combination_bits,
        instance.rows,
        instance.rhs,
        strict=True,
    ):
        if selected == "1":
            combined_row ^= int(row, 2)
            combined_rhs ^= int(rhs)
    return combined_row == 0 and combined_rhs == 1


def _candidate_payload_decodes(
    preparation: GeneratedGF2CampaignPreparation,
    payload: bytes,
) -> bool:
    """Return whether bytes satisfy the exact domain codec, without semantics."""

    command = preparation.command_spec
    trusted_registry = DomainPackRegistry((locked_domain_registration(ROOT),))
    try:
        trusted_registry.decode_artifact(
            command.node_spec.domain_pack_and_version,
            command.outputs[0].artifact_kind,
            payload,
        )
    except Exception:
        return False
    return True


def _record_mapping(
    observed: _ObservedWorkspace,
    record_id: str,
    expected_kind: str,
) -> Mapping[str, Any]:
    matches = tuple(
        payload
        for candidate_id, kind, payload in observed.record_payloads
        if candidate_id == record_id and kind == expected_kind
    )
    if len(matches) != 1:
        raise _fail(f"workspace lacks exact {expected_kind} record bytes")
    payload = matches[0]
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_strict_pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                _fail(f"record contains non-finite token {token!r}")
            ),
        )
    except GeneratedGF2BatchReportError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, TypeError, ValueError) as exc:
        raise _fail(f"workspace {expected_kind} record is not canonical JSON") from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        raise _fail(f"workspace {expected_kind} record is not canonical JSON")
    return value


def _require_campaign_binding(
    observed: _ObservedWorkspace,
    preparation: GeneratedGF2CampaignPreparation,
) -> ProducerIsolationReceiptV2:
    campaign = observed.campaign_spec
    package = preparation.build.problem_package
    plan = preparation.build.campaign_plan
    if len(observed.approvals) != 1:
        raise _fail("workspace must contain one exact legacy semantic approval")
    approval = observed.approvals[0]
    approval.require_valid_digest()
    if (
        approval.problem_id != package.manifest.id
        or approval.problem_version != package.manifest.version
        or approval.semantic_fingerprint != package.semantic_fingerprint
        or approval.acceptance_policy_digest != package.acceptance_policy.digest
        or approval.validator_registry_digest != package.validator_registry.digest
    ):
        raise _fail("workspace semantic approval differs from its package")
    expected_policy_comparison = require_policy_at_least_as_strong(
        package.acceptance_policy,
        package.acceptance_policy,
    )
    if observed.policy_comparisons != (expected_policy_comparison,):
        raise _fail("workspace policy comparison is not the exact equality record")
    if (
        campaign.campaign_id != plan.campaign_id
        or campaign.version != plan.version
        or campaign.problem_version != package.manifest.version
        or campaign.root_claim
        != {"claim_digest": preparation.root_claim.claim_digest}
        or campaign.knowledge_snapshot
        != {"semantic_fingerprint": package.semantic_fingerprint}
        or campaign.budget != {"attempts": plan.budget.max_attempts}
        or campaign.stop_policy != {"on_root_closure": True}
        or campaign.acceptance_policy_digest != package.acceptance_policy.digest
        or campaign.tool_and_model_policy != {"models": ()}
        or campaign.network_policy != {"mode": "forbidden"}
        or campaign.human_approval_policy != {"approval_digest": approval.digest}
        or campaign.publication_policy != {"release": False}
    ):
        raise _fail("workspace CampaignSpec differs from its preparation")
    command = preparation.command_spec
    expected_edge_kind = preparation.profile.strategy_command_bindings[
        0
    ].expected_edge_kind
    expected_run_policy = CampaignRunPolicy.from_campaign_plan(
        plan,
        allowed_edge_kinds=(expected_edge_kind,),
    ).with_digest()
    expected_action = CampaignCandidateAction(
        campaign_plan_digest=plan.digest,
        campaign_spec_digest=campaign.digest,
        root_claim_digest=preparation.root_claim.claim_digest,
        command_spec_digest=command.digest,
        node_spec_digest=command.node_spec_digest,
        strategy_id=command.strategy_id,
        expected_edge_kind=expected_edge_kind,
        root_leverage=1,
        probability_of_progress=1,
        checkability=1,
        information_gain=1,
        reuse_value=1,
        diversity_bonus=0,
        expected_cost=1,
        correlation_penalty=0,
    ).with_digest()
    expected_attempt_id = (
        f"campaign-{campaign.digest[7:19]}-0000-"
        f"{expected_action.action_digest[7:19]}"
    )
    if (
        observed.commands != (command,)
        or observed.run_policies != (expected_run_policy,)
        or observed.actions != (expected_action,)
        or len(observed.decisions) != 1
    ):
        raise _fail("workspace producer plan graph differs from its preparation")
    decision = observed.decisions[0]
    if (
        decision.campaign_plan_digest != plan.digest
        or decision.campaign_spec_digest != campaign.digest
        or decision.run_policy_digest != expected_run_policy.digest
        or decision.attempt_ordinal != 0
        or decision.attempt_id != expected_attempt_id
        or decision.candidate_action_digests != (expected_action.action_digest,)
        or decision.selected_action_digest != expected_action.action_digest
        or decision.selection_probability != 1
    ):
        raise _fail("workspace scheduling decision differs from its exact frontier")
    if len(observed.producer_receipts) != 1:
        raise _fail("workspace must contain one exact producer receipt")
    producer = observed.producer_receipts[0]
    statement_refs = tuple(
        ref
        for ref in observed.provenance.record_refs
        if ref.kind == "Artifact"
        and ref.record_id == preparation.statement.artifact_digest
    )
    if len(statement_refs) != 1:
        raise _fail("workspace provenance omits its exact statement Artifact")
    input_spec = command.declared_problem_inputs[0]
    input_binding = producer.declared_problem_inputs[0]
    if (
        producer.campaign_plan_digest != plan.digest
        or producer.campaign_spec_digest != campaign.digest
        or producer.command_spec_digest != command.digest
        or producer.node_spec_digest != command.node_spec_digest
        or producer.execution_policy_digest
        != preparation.profile.execution_policy.digest
        or producer.executor_authority_digest
        != preparation.profile.execution_policy.executor_authority_digest
        or producer.input_artifact_digests
        != (preparation.statement.artifact_digest,)
        or len(producer.declared_problem_inputs) != 1
        or input_binding.role != input_spec.role
        or input_binding.artifact_kind != input_spec.artifact_kind
        or input_binding.artifact_digest != input_spec.artifact_digest
        or input_binding.artifact_envelope_digest
        != statement_refs[0].envelope_digest
        or input_binding.payload_digest != preparation.statement.payload_digest
        or input_binding.relative_path != input_spec.relative_path
        or producer.executable_source != command.executable_source
        or producer.executable_alias != command.executable_alias
        or producer.executable_digest != command.executable_digest
        or producer.resolved_executable_path
        != str(Path(sys.executable).resolve(strict=True))
        or producer.expected_exit_code != command.expected_exit_code
        or producer.tool_and_model_policy_digest
        != sha256_digest(canonical_json_bytes(campaign.tool_and_model_policy))
    ):
        raise _fail("producer receipt differs from its reviewed GF(2) command")
    if (
        decision.attempt_id != producer.attempt_id
        or decision.scheduled_at != producer.issued_at
    ):
        raise _fail("producer receipt differs from its scheduling decision")
    if len(observed.activations) != 1:
        raise _fail("workspace must contain one campaign activation record")
    activation = observed.activations[0]
    manifest_digest = sha256_digest(canonical_json_bytes(package.manifest.to_dict()))
    if (
        activation.campaign_spec_digest != campaign.digest
        or activation.problem_manifest_digest != manifest_digest
        or activation.semantic_approval_digest != approval.digest
        or activation.acceptance_policy_digest != package.acceptance_policy.digest
        or activation.validator_registry_digest != package.validator_registry.digest
        or activation.policy_comparison_digest != expected_policy_comparison.digest
        or activation.activated_at != producer.issued_at
    ):
        raise _fail("workspace campaign activation differs from its package chain")
    producer_attempt_records = tuple(
        item
        for item in observed.attempt_records
        if item.attempt_id == producer.attempt_id
    )
    if len(producer_attempt_records) != 1:
        raise _fail("workspace lacks one exact producer AttemptRecord")
    attempt_record = producer_attempt_records[0]
    expected_configuration = {
        "campaign_plan_digest": plan.digest,
        "command": list(command.argv),
        "command_spec_digest": command.digest,
        "producer_execution": {
            "classification": "declared_problem_input",
            "executable_alias": command.executable_alias,
            "executable_digest": command.executable_digest,
            "executable_source": command.executable_source,
            "expected_exit_code": command.expected_exit_code,
            "input_bindings": [
                item.to_dict() for item in producer.declared_problem_inputs
            ],
            "schema_version": 1,
        },
        "selected_action_digest": expected_action.action_digest,
    }
    actual_configuration = _record_mapping(
        observed,
        attempt_record.configuration_digest,
        "RuntimeConfiguration",
    )
    actual_environment = _record_mapping(
        observed,
        attempt_record.environment_digest,
        "RuntimeEnvironment",
    )
    attempt_mismatches = tuple(
        label
        for label, mismatch in (
            ("campaign-id", attempt_record.campaign_id != campaign.campaign_id),
            (
                "campaign-spec",
                attempt_record.campaign_spec_digest != campaign.digest,
            ),
            (
                "activation",
                attempt_record.campaign_activation_digest != activation.digest,
            ),
            ("parents", bool(attempt_record.parent_attempt_ids)),
            ("node", attempt_record.node_spec_digest != command.node_spec_digest),
            (
                "inputs",
                attempt_record.input_artifact_digests
                != (preparation.statement.artifact_digest,),
            ),
            ("scheduled-at", attempt_record.scheduled_at != decision.scheduled_at),
            (
                "configuration",
                actual_configuration
                != {
                    "configuration": expected_configuration,
                    "record_type": "RuntimeConfiguration",
                    "schema_version": 1,
                },
            ),
            (
                "environment",
                actual_environment
                != {
                    "environment": dict(command.environment),
                    "record_type": "RuntimeEnvironment",
                    "schema_version": 1,
                },
            ),
        )
        if mismatch
    )
    if attempt_mismatches:
        raise _fail(
            "producer AttemptRecord differs from its reviewed command: "
            + ", ".join(attempt_mismatches)
        )
    attempt_views = tuple(
        item
        for item in observed.snapshot.attempts
        if item.attempt_id == producer.attempt_id
    )
    if (
        len(attempt_views) != 1
        or attempt_views[0].campaign_spec_digest != campaign.digest
        or attempt_views[0].node_spec_digest != command.node_spec_digest
        or attempt_views[0].input_artifact_digests
        != (preparation.statement.artifact_digest,)
    ):
        raise _fail("producer attempt view differs from its reviewed command")
    attempt_view = attempt_views[0]
    if len(observed.execution_receipts) != 1:
        raise _fail("workspace must contain one exact producer execution receipt")
    execution = observed.execution_receipts[0]
    if (
        producer.execution_receipt_digest != execution.digest
        or execution.campaign_plan_digest != plan.digest
        or execution.attempt_id != producer.attempt_id
        or execution.terminal_event_digest != attempt_view.terminal_event_digest
        or execution.execution_policy_digest
        != preparation.profile.execution_policy.digest
        or execution.executor_authority_digest
        != preparation.profile.execution_policy.executor_authority_digest
        or execution.executor_authority_digest
        != BoundedLocalCampaignExecutor.authority_digest()
        or execution.executor_interface_version
        != BoundedLocalCampaignExecutor.interface_version
        or execution.isolation_backend
        != BoundedLocalCampaignExecutor.isolation_backend
        or execution.exit_status != producer.raw_exit_status
        or execution.issued_at != producer.issued_at
        or execution.cache_hit
        or attempt_view.cache_hit
    ):
        raise _fail("producer execution receipt differs from its terminal attempt")
    terminals = tuple(
        item
        for item in observed.attempt_events
        if item.digest == execution.terminal_event_digest
    )
    if len(terminals) != 1:
        raise _fail("producer execution receipt lacks its terminal AttemptEvent")
    terminal = terminals[0]
    usage = terminal.resource_usage
    channel_payloads = dict(observed.captured_channel_payloads)
    output_payloads = dict(observed.captured_output_payloads)
    if (
        terminal.attempt_id != producer.attempt_id
        or terminal.timestamp != producer.issued_at
        or terminal.event_type != execution.exit_status
        or terminal.exit_status != execution.exit_status
        or terminal.output_blob_digests != execution.output_digests
        or terminal.diagnostic_blob_digests
        != (execution.stdout_digest, execution.stderr_digest)
        or not isinstance(usage, Mapping)
        or frozenset(usage)
        != frozenset(
            {
                "cache_hit",
                "exit_code",
                "isolation_backend",
                "peak_memory_bytes",
                "telemetry_record_digest",
                "timed_out",
                "wall_time_seconds",
            }
        )
        or usage.get("exit_code") != producer.raw_exit_code
        or usage.get("timed_out") is not producer.timed_out
        or usage.get("cache_hit") is not False
        or usage.get("isolation_backend") != execution.isolation_backend
        or len(channel_payloads.get(execution.stdout_digest, b""))
        != execution.stdout_byte_length
        or len(channel_payloads.get(execution.stderr_digest, b""))
        != execution.stderr_byte_length
        or tuple(len(output_payloads[item]) for item in execution.output_digests)
        != execution.output_byte_lengths
        or sum(execution.output_byte_lengths) != execution.aggregate_output_bytes
    ):
        raise _fail("producer terminal channels differ from their durable receipt")
    telemetry_digest = usage.get("telemetry_record_digest")
    try:
        validate_digest(telemetry_digest)
    except Exception as exc:
        raise _fail("producer terminal lacks a valid telemetry identity") from exc
    if sum(
        ref.kind == "AttemptTelemetry" and ref.record_id == telemetry_digest
        for ref in observed.provenance.record_refs
    ) != 1:
        raise _fail("producer terminal telemetry is absent from run provenance")
    output_spec = command.outputs[0]
    for binding in observed.output_bindings:
        if (
            binding.campaign_plan_digest != plan.digest
            or binding.campaign_spec_digest != campaign.digest
            or binding.attempt_id != producer.attempt_id
            or binding.action_digest != expected_action.action_digest
            or binding.execution_receipt_digest != execution.digest
            or binding.output_role != output_spec.role
            or binding.source_path != output_spec.relative_path
            or binding.artifact_kind != output_spec.artifact_kind
            or binding.bound_at != producer.issued_at
            or (
                binding.quarantined_payload_digest is not None
                and binding.quarantined_payload_digest not in execution.output_digests
            )
        ):
            raise _fail("output binding differs from its reviewed producer action")
    expected_output_paths = (
        (output_spec.relative_path,) if execution.output_digests else ()
    )
    if execution.output_relative_paths != expected_output_paths:
        raise _fail("execution receipt output paths differ from the reviewed command")
    return producer


def _require_validation_chains(
    observed: _ObservedWorkspace,
    preparation: GeneratedGF2CampaignPreparation,
) -> tuple[ValidatorExecutionRecord, ...]:
    """Revalidate every durable ValidationRecord through its exact runtime chain."""

    package = preparation.build.problem_package
    artifacts = {item.artifact_digest: item for item in observed.artifacts}
    if len(artifacts) != len(observed.artifacts):
        raise _fail("workspace repeats one Artifact identity")
    entries_by_validator: dict[str, list[Any]] = {}
    for entry in package.validator_registry.validator_entries:
        entries_by_validator.setdefault(entry.validator_digest, []).append(entry)
    manifest_digest = sha256_digest(canonical_json_bytes(package.manifest.to_dict()))
    executions: list[ValidatorExecutionRecord] = []
    for validation in observed.validations:
        artifact = artifacts.get(validation.artifact_digest)
        entries = entries_by_validator.get(validation.validator_digest, [])
        if artifact is None or len(entries) != 1:
            raise _fail("validation record does not resolve to its package authority")
        entry = entries[0]
        try:
            chain = observed.validation_snapshot.require_chain(
                validation,
                artifact,
                entry.capability,
                package.acceptance_policy,
                package.validator_registry,
                entry,
                manifest_digest,
            )
        except Exception as exc:
            raise _fail("validation runtime authority chain did not replay") from exc
        executions.extend(chain)
    if (
        len({item.digest for item in executions}) != len(executions)
        or {item.digest for item in executions}
        != {item.digest for item in observed.validator_executions}
    ):
        raise _fail("validator execution inventory differs from validation chains")
    producer_attempt_ids = {item.attempt_id for item in observed.producer_receipts}
    expected_attempt_ids = producer_attempt_ids | {
        item.attempt_id for item in executions
    }
    if expected_attempt_ids != {
        item.attempt_id for item in observed.snapshot.attempts
    }:
        raise _fail("workspace attempt inventory differs from producer/validator chains")
    return tuple(executions)


def _expected_candidate_artifact(
    observed: _ObservedWorkspace,
    preparation: GeneratedGF2CampaignPreparation,
    payload_digest: str,
) -> Artifact:
    """Rebuild the exact runner-owned candidate envelope from reviewed facts."""

    command = preparation.command_spec
    output = command.outputs[0]
    producer = observed.producer_receipts[0]
    action = observed.actions[0]
    return Artifact(
        payload_digest=payload_digest,
        kind=output.artifact_kind,
        problem_version=preparation.build.problem_package.manifest.version,
        domain_pack_and_version=command.node_spec.domain_pack_and_version,
        logical_scope=preparation.root_claim.logical_scope,
        producer_attempt=producer.attempt_id,
        parent_artifact_digests=tuple(
            item.artifact_digest for item in command.declared_problem_inputs
        ),
        declared_trust_requirements={
            "required_validation_capabilities": list(
                command.node_spec.required_validation_capabilities
            )
        },
        provenance={
            "campaign_plan_digest": preparation.build.campaign_plan.digest,
            "command_spec_digest": command.digest,
            "producer_attempt": producer.attempt_id,
            "node_spec_digest": action.node_spec_digest,
            "quarantined_payload_digest": payload_digest,
            "selected_action_digest": action.action_digest,
            "output_role": output.role,
        },
        media_type=output.media_type,
    ).with_digest()


def _failure_facts(
    observed: _ObservedWorkspace,
    preparation: GeneratedGF2CampaignPreparation,
) -> _DurableFailureFacts:
    statement_records = tuple(
        item
        for item in observed.artifacts
        if item.artifact_digest == preparation.statement.artifact_digest
    )
    if statement_records != (preparation.statement,):
        raise _fail("failure workspace does not contain its exact statement Artifact")
    command = preparation.command_spec
    expected_output_kind = command.outputs[0].artifact_kind
    expected_parent_digests = tuple(
        item.artifact_digest for item in command.declared_problem_inputs
    )
    producer = _require_campaign_binding(observed, preparation)
    _require_validation_chains(observed, preparation)
    producer_attempt_ids = {producer.attempt_id}
    candidate_records = tuple(
        item
        for item in observed.artifacts
        if item.artifact_digest != preparation.statement.artifact_digest
        and item.kind == expected_output_kind
        and item.producer_attempt in producer_attempt_ids
        and item.parent_artifact_digests == expected_parent_digests
        and item.problem_version
        == preparation.build.problem_package.manifest.version
        and item.logical_scope == preparation.root_claim.logical_scope
    )
    if len(candidate_records) > 1:
        raise _fail("failure workspace imported more than one candidate Artifact")
    if candidate_records:
        expected_candidate = _expected_candidate_artifact(
            observed,
            preparation,
            candidate_records[0].payload_digest,
        )
        if candidate_records != (expected_candidate,):
            raise _fail("failure candidate Artifact differs from its producer envelope")
    producer_attempt = next(
        item
        for item in observed.snapshot.attempts
        if item.attempt_id == producer.attempt_id
    )
    if candidate_records and producer_attempt.imported_artifact_digests != (
        candidate_records[0].artifact_digest,
    ):
        raise _fail("candidate Artifact differs from the producer attempt import event")
    if not candidate_records and producer_attempt.imported_artifact_digests:
        raise _fail("producer attempt imports an unrecognized candidate Artifact")
    if candidate_records:
        candidate = candidate_records[0]
        execution = observed.execution_receipts[0]
        captured_payload = dict(observed.captured_output_payloads).get(
            candidate.payload_digest
        )
        if (
            execution.output_digests != (candidate.payload_digest,)
            or captured_payload is None
            or sha256_digest(captured_payload) != candidate.payload_digest
        ):
            raise _fail("candidate Artifact is not bound to the captured producer output")
    known_artifact_digests = {
        preparation.statement.artifact_digest,
        *(item.artifact_digest for item in candidate_records),
    }
    if any(
        item.artifact_digest not in known_artifact_digests
        for item in observed.artifacts
    ):
        raise _fail("failure workspace contains an unrelated Artifact")
    candidate_artifacts = {
        item.artifact_digest for item in candidate_records
    }
    bound_candidate_artifacts = {
        item.artifact_digest
        for item in observed.output_bindings
        if item.disposition == "imported" and item.artifact_digest is not None
    }
    if not bound_candidate_artifacts <= candidate_artifacts:
        raise _fail("output binding names an unrelated candidate Artifact")
    allowed_artifacts = {preparation.statement.artifact_digest, *candidate_artifacts}
    package = preparation.build.problem_package
    capability_digests = {
        item.capability: item.validator_digest
        for item in package.validator_registry.validator_entries
    }
    expected_validators_by_kind: dict[str, set[str]] = {}
    for requirement in package.acceptance_policy.artifact_validation_requirements:
        try:
            expected_validators_by_kind[requirement.artifact_kind] = {
                capability_digests[capability]
                for capability in requirement.required_capabilities
            }
        except KeyError as exc:
            raise _fail("package validation requirement has no registry entry") from exc
    grouped: dict[str, list[bool | str]] = {}
    seen_validation_routes: set[tuple[str, str]] = set()
    for validation in observed.validations:
        artifact_kind = (
            preparation.statement.kind
            if validation.artifact_digest == preparation.statement.artifact_digest
            else expected_output_kind
        )
        if (
            validation.artifact_digest not in allowed_artifacts
            or validation.acceptance_policy_digest
            != observed.campaign_spec.acceptance_policy_digest
            or validation.logical_scope != preparation.root_claim.logical_scope
            or type(validation.result) is not bool
            or validation.validator_digest
            not in expected_validators_by_kind.get(artifact_kind, set())
        ):
            raise _fail("failure workspace contains an unrelated validation record")
        route_key = (validation.artifact_digest, validation.validator_digest)
        if route_key in seen_validation_routes:
            raise _fail("failure workspace repeats one artifact-validator route")
        seen_validation_routes.add(route_key)
        grouped.setdefault(validation.artifact_digest, []).append(validation.result)
    if seen_validation_routes:
        expected_validation_routes = {
            (artifact_digest, validator_digest)
            for artifact_digest, artifact_kind in (
                (
                    preparation.statement.artifact_digest,
                    preparation.statement.kind,
                ),
                *(
                    (item.artifact_digest, expected_output_kind)
                    for item in candidate_records
                ),
            )
            for validator_digest in expected_validators_by_kind[artifact_kind]
        }
        if seen_validation_routes != expected_validation_routes:
            raise _fail("failure workspace validation route inventory is incomplete")
    captured_payloads = dict(observed.captured_output_payloads)
    executions_by_digest = {
        item.digest: item for item in observed.execution_receipts
    }
    timed_out_valid_output_count = 0
    for producer in observed.producer_receipts:
        if not producer.timed_out:
            continue
        execution = executions_by_digest[producer.execution_receipt_digest]
        if len(execution.output_digests) != 1:
            continue
        payload = captured_payloads.get(execution.output_digests[0])
        if payload is not None and _candidate_payload_is_valid(preparation, payload):
            timed_out_valid_output_count += 1
    output_binding_facts: list[tuple[str, str, str | None]] = []
    for binding in observed.output_bindings:
        diagnostic = binding.diagnostic_class
        if binding.disposition == "rejected" and diagnostic == "artifact_schema":
            payload = (
                None
                if binding.quarantined_payload_digest is None
                else captured_payloads.get(binding.quarantined_payload_digest)
            )
            if payload is None:
                diagnostic = "artifact-schema-bytes-unavailable"
            elif _candidate_payload_decodes(preparation, payload):
                diagnostic = "artifact-schema-decodable-output"
        output_binding_facts.append(
            (
                binding.disposition,
                diagnostic,
                binding.quarantined_payload_digest,
            )
        )
    return _DurableFailureFacts(
        producer_terminals=tuple(
            _ProducerTerminalFact(
                digest=item.digest,
                attempt_id=item.attempt_id,
                execution_receipt_digest=item.execution_receipt_digest,
                raw_exit_status=item.raw_exit_status,
                raw_exit_code=item.raw_exit_code,
                expected_exit_code=item.expected_exit_code,
                timed_out=item.timed_out,
            )
            for item in observed.producer_receipts
        ),
        execution_terminals=tuple(
            _ExecutionTerminalFact(
                digest=item.digest,
                attempt_id=item.attempt_id,
                exit_status=item.exit_status,
                output_count=len(item.output_digests),
            )
            for item in observed.execution_receipts
        ),
        timed_out_valid_output_count=timed_out_valid_output_count,
        output_binding_facts=tuple(sorted(output_binding_facts)),
        validation_results_by_artifact=tuple(
            (artifact, tuple(results)) for artifact, results in sorted(grouped.items())
        ),
        candidate_count=len(candidate_records),
        closure_count=len(observed.closures),
        reproduction_count=len(observed.reproductions),
        reproduction_execution_count=len(observed.reproduction_executions),
    )


def observe_completed_generated_gf2_run(
    result: GeneratedGF2CampaignResult,
    *,
    ordinal: int,
    scenario: CalibrationScenario = CalibrationScenario.ORDINARY,
) -> CalibrationRunObservation:
    """Observe one successful run after independently rechecking eligibility."""

    if type(result) is not GeneratedGF2CampaignResult:
        raise TypeError("result must be an exact GeneratedGF2CampaignResult")
    if type(scenario) is not CalibrationScenario:
        raise TypeError("scenario must be an exact CalibrationScenario")
    _require_preparation(result.preparation)
    case_key = generated_gf2_case_key(result.preparation)
    repository = result.route.repository
    closure = repository.require_eligible(result.route.closure)
    semantic = derive_claim_result(closure, repository)
    if not (
        semantic
        == result.route.semantic_result
        == result.semantic_result
        == result.reopened_semantic_result
        and semantic.derived_status
        is result.status
        is result.runner_result.status
        and result.runner_result.closure == closure
        and semantic.problem_manifest_digest == case_key.problem_manifest_digest
        and semantic.claim_digest == case_key.claim_digest
        and semantic.logical_scope == case_key.logical_scope
    ):
        raise _fail("completed result does not replay to one exact semantic identity")

    observed = _observe_workspace(
        result.runtime_root,
        expected_campaign_spec_digest=result.campaign_spec.digest,
        expected_campaign_plan_digest=(
            result.preparation.build.campaign_plan.digest
        ),
    )
    trusted_profile_registry = ProblemProfileRegistry(
        (result.preparation.profile,)
    ).freeze()
    try:
        result.package.reverify()
        result.loaded_campaign_package.reverify(trusted_profile_registry)
    except Exception as exc:
        raise _fail("completed result package views no longer reverify") from exc
    source_package = result.preparation.build.problem_package
    loaded_campaign = result.loaded_campaign_package
    if (
        observed.campaign_spec != result.campaign_spec
        or result.package.manifest != source_package.manifest
        or result.package.acceptance_policy != source_package.acceptance_policy
        or result.package.validator_registry != source_package.validator_registry
        or result.package.semantic_fingerprint != source_package.semantic_fingerprint
        or result.package.approval != observed.approvals[0]
        or result.package.eligible_for_search is not True
        or loaded_campaign.problem_package.manifest != source_package.manifest
        or loaded_campaign.profile != result.preparation.profile
        or loaded_campaign.campaign_plan
        != result.preparation.build.campaign_plan
        or loaded_campaign.package_lock_root
        != result.preparation.build.package_lock_root
        or loaded_campaign.semantic_review_request
        != result.preparation.build.semantic_review_request
        or loaded_campaign.execution_ready is not True
        or loaded_campaign.activation is None
        or result.policy_preflight != observed.policy_comparisons[0]
    ):
        raise _fail("completed result package/lifecycle views differ from its workspace")
    producer = _require_campaign_binding(observed, result.preparation)
    assert loaded_campaign.activation is not None
    expected_run_timestamp = max(
        (
            FIXED_TIMESTAMP,
            result.package.approval.approved_at,
            loaded_campaign.activation.activated_at,
        ),
        key=lambda value: datetime.fromisoformat(
            value.removesuffix("Z") + "+00:00"
        ),
    )
    if (
        producer != result.producer_receipt
        or observed.activations != (result.campaign_activation,)
        or producer.issued_at != expected_run_timestamp
        or producer.raw_exit_status != "succeeded"
        or producer.raw_exit_code != 0
        or producer.expected_exit_code != 0
        or producer.timed_out is not False
    ):
        raise _fail("completed result producer/activation differs from its workspace")
    validation_executions = _require_validation_chains(
        observed,
        result.preparation,
    )
    if {item.digest for item in validation_executions} != {
        receipt.digest
        for evidence in result.route.validation_executions
        for receipt in evidence.receipts
    }:
        raise _fail("workspace validator execution chains differ from the eligible route")
    if {item.digest for item in observed.closures} != {closure.digest}:
        raise _fail("workspace closure inventory differs from the eligible result")
    expected_candidate = _expected_candidate_artifact(
        observed,
        result.preparation,
        result.candidate.payload_digest,
    )
    expected_edge = EvidenceEdge(
        kind=result.preparation.profile.strategy_command_bindings[
            0
        ].expected_edge_kind,
        parent_claim_digest=result.preparation.root_claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(expected_candidate.artifact_digest,),
    ).with_digest()
    expected_dependency = DependencyClosure(
        root_claim_digest=result.preparation.root_claim.claim_digest,
        claim_digests=(result.preparation.root_claim.claim_digest,),
        edge_digests=(expected_edge.edge_digest,),
        artifact_digests=tuple(
            sorted(
                {
                    result.preparation.statement.artifact_digest,
                    expected_candidate.artifact_digest,
                    *(
                        item.artifact_digest
                        for item in result.preparation.command_spec.declared_problem_inputs
                    ),
                }
            )
        ),
        child_closure_digests=(),
    ).with_digest()
    if (
        result.candidate != expected_candidate
        or result.route.repository.edges != (expected_edge,)
        or result.route.repository.dependency_closures != (expected_dependency,)
        or result.route.route_subject.supporting_edge_digest
        != expected_edge.edge_digest
        or result.route.route_subject.dependency_closure_digest
        != expected_dependency.digest
        or closure.supporting_edge_digest != expected_edge.edge_digest
        or closure.dependency_closure_digest != expected_dependency.digest
    ):
        raise _fail("eligible result does not use the exact producer candidate route")
    if (
        {item.digest for item in observed.output_bindings}
        != {item.digest for item in result.runner_result.output_bindings}
        or len(observed.output_bindings) != 1
        or observed.output_bindings[0].diagnostic_class != "eligible"
        or observed.output_bindings[0].quarantined_payload_digest
        != expected_candidate.payload_digest
        or observed.output_bindings[0].artifact_digest
        != expected_candidate.artifact_digest
        or observed.output_bindings[0].edge_digest != expected_edge.edge_digest
        or observed.output_bindings[0].dependency_closure_digest
        != expected_dependency.digest
        or observed.output_bindings[0].closure_record_digest != closure.digest
        or observed.output_bindings[0].disposition != "imported"
    ):
        raise _fail("workspace output binding differs from the eligible result")
    if {item.artifact_digest for item in observed.artifacts} != {
        result.preparation.statement.artifact_digest,
        expected_candidate.artifact_digest,
    } or expected_candidate not in observed.artifacts:
        raise _fail("workspace Artifact inventory differs from the eligible result")
    producer_attempt = next(
        item
        for item in observed.snapshot.attempts
        if item.attempt_id == producer.attempt_id
    )
    if producer_attempt.imported_artifact_digests != (
        expected_candidate.artifact_digest,
    ):
        raise _fail("producer attempt did not import the exact eligible candidate")
    candidate_payload = dict(observed.captured_output_payloads).get(
        result.candidate.payload_digest
    )
    trusted_domain_registry = DomainPackRegistry((locked_domain_registration(ROOT),))
    if candidate_payload is None or (
        trusted_domain_registry.decode_artifact(
            result.candidate.domain_pack_and_version,
            result.candidate.kind,
            candidate_payload,
        )
        != result.certificate
    ):
        raise _fail("workspace candidate bytes differ from the eligible result")
    if tuple(sorted(result.runner_result.attempt_ids)) != tuple(
        sorted(item.attempt_id for item in observed.producer_receipts)
    ):
        raise _fail("workspace producer-attempt inventory differs from the eligible result")
    if {item.digest for item in observed.validations} != {
        item.digest for item in result.route.validations
    }:
        raise _fail("workspace validation inventory differs from the eligible route")
    expected_reproductions = {
        item.reproduction_record.digest
        for item in result.route.reproduction_issuances
    }
    expected_reproduction_executions = {
        item.execution_record.digest
        for item in result.route.reproduction_issuances
    }
    if (
        {item.digest for item in observed.reproductions} != expected_reproductions
        or {
            item.digest for item in observed.reproduction_executions
        }
        != expected_reproduction_executions
    ):
        raise _fail("workspace reproduction inventory differs from the eligible route")
    if observed.audits != (result.route.audit,):
        raise _fail("workspace audit inventory differs from the eligible route")
    root_views = tuple(observed.snapshot.claims)
    if (
        len(root_views) != 1
        or root_views[0].claim_digest != semantic.claim_digest
        or root_views[0].truth_status is not ClaimStatus.UNRESOLVED
    ):
        raise _fail("authority-inert observer unexpectedly inferred claim status")

    return CalibrationRunObservation(
        ordinal=ordinal,
        case_key_digest=case_key.digest,
        scenario=scenario,
        observed_classification="eligible-closure-observed",
        disposition=ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED,
        observed_status=semantic.derived_status,
        result_identity=semantic,
        closure_record_digest=closure.digest,
        producer_receipt_digest=result.producer_receipt.digest,
        provenance=observed.provenance,
    )


def observe_failed_generated_gf2_workspace(
    preparation: GeneratedGF2CampaignPreparation,
    runtime_root: Path | str,
    *,
    scenario: CalibrationScenario,
    ordinal: int,
) -> CalibrationRunObservation:
    """Observe one failed rehearsal under its caller-declared treatment scenario."""

    _require_preparation(preparation)
    case_key = generated_gf2_case_key(preparation)
    if type(scenario) is not CalibrationScenario:
        raise TypeError("scenario must be an exact CalibrationScenario")
    observed = _observe_workspace(
        runtime_root,
        expected_campaign_plan_digest=preparation.build.campaign_plan.digest,
    )
    root = observed.campaign_spec.root_claim.get("claim_digest")
    if (
        root != preparation.root_claim.claim_digest
        or observed.campaign_spec.problem_version
        != preparation.build.problem_package.manifest.version
    ):
        raise _fail("failure workspace belongs to another GF(2) preparation")
    observed_classification, disposition = _derive_failure_classification(
        _failure_facts(observed, preparation)
    )
    if len(observed.producer_receipts) > 1:
        raise _fail("failure workspace contains more than one producer receipt")
    producer_digest = (
        None
        if not observed.producer_receipts
        else observed.producer_receipts[0].digest
    )
    return CalibrationRunObservation(
        ordinal=ordinal,
        case_key_digest=case_key.digest,
        scenario=scenario,
        observed_classification=observed_classification,
        disposition=disposition,
        observed_status=ClaimStatus.UNRESOLVED,
        result_identity=None,
        closure_record_digest=None,
        producer_receipt_digest=producer_digest,
        provenance=observed.provenance,
    )


def _strict_lock_record(path: Path) -> Mapping[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise _fail("registry-bound package lock is not a regular file")
    payload = path.read_bytes()
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_strict_pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                _fail(f"package lock contains non-finite token {token!r}")
            ),
        )
    except GeneratedGF2BatchReportError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, TypeError, ValueError) as exc:
        raise _fail("registry-bound package lock is not canonical JSON") from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        raise _fail("registry-bound package lock is not canonical JSON")
    try:
        require_record_digest(value)
    except Exception as exc:
        raise _fail("registry-bound package lock has an invalid record digest") from exc
    return value


def _require_registry_binding(
    registry: CalibrationRegistry,
    preparations: tuple[GeneratedGF2CampaignPreparation, ...],
    commitment: _GenerationCommitment,
) -> tuple[CalibrationScenario, ...]:
    if type(registry) is not CalibrationRegistry:
        raise TypeError("registry must be an exact CalibrationRegistry")
    require_record_digest(registry)
    try:
        checked_registry = parse_calibration_registry(_REGISTRY_PATH.read_bytes())
    except Exception as exc:
        raise _fail("checked calibration registry cannot be revalidated") from exc
    if registry != checked_registry:
        raise _fail("batch registry must equal the exact checked-in registry")
    for entry in registry.entries:
        try:
            entry.require_valid_digest()
        except Exception as exc:
            raise _fail("calibration registry contains an invalid entry digest") from exc
    lock_failures = tuple(check_generated_gf2_outputs(ROOT))
    if lock_failures:
        raise _fail("generated GF(2) package locks are not current")
    entries = tuple(entry for entry in registry.entries if entry.family_id == GF2_FAMILY_ID)
    if tuple(entry.calibration_id for entry in entries) != GF2_CALIBRATION_IDS:
        raise _fail("registry does not contain the exact generated GF(2) case pair")
    registered_control_sets: list[tuple[CalibrationScenario, ...]] = []
    by_case = {item.case: item for item in preparations}
    if tuple(sorted(by_case)) != GF2_CASES or len(by_case) != len(preparations):
        raise _fail("preparations must contain the exact generated GF(2) case pair")
    for entry in entries:
        case = entry.calibration_id.removeprefix("generated-gf2-")
        preparation = by_case[case]
        _require_preparation(preparation, commitment=commitment)
        package = preparation.build.problem_package
        binding = entry.package_binding
        expected_source = (ROOT / PACKAGE_RELATIVE / case).resolve(strict=True)
        if (
            binding.package_path
            != f"{PACKAGE_RELATIVE.as_posix()}/{case}"
            or preparation.source_root.resolve(strict=True) != expected_source
            or binding.package_id != package.manifest.id
            or binding.package_version != package.manifest.version
            or binding.semantic_fingerprint != package.semantic_fingerprint
            or binding.acceptance_policy_digest != package.acceptance_policy.digest
            or binding.validator_registry_digest != package.validator_registry.digest
            or binding.implementation_lock_scope
            is not ImplementationLockScope.TRANSITIVE_LOCAL_IMPORT_CLOSED
        ):
            raise _fail("registry package identity differs from preparation")
        file_bindings = {item.role: item for item in binding.files}
        if any(
            item.payload_digest
            != sha256_digest((expected_source / item.relative_path).read_bytes())
            for item in file_bindings.values()
        ):
            raise _fail("registry authority-file binding differs from package bytes")
        validator_lock = _strict_lock_record(
            expected_source / file_bindings["validator_lock"].relative_path
        )
        reproduction_lock = _strict_lock_record(
            expected_source / file_bindings["reproduction_lock"].relative_path
        )
        if (
            binding.validator_lock_digest != validator_lock["digest"]
            or binding.reproduction_lock_digest != reproduction_lock["digest"]
        ):
            raise _fail("registry lock identity differs from package lock records")
        expected_auxiliary = {
            "declared_input_artifact": preparation.statement.artifact_digest,
            "declared_input_payload": preparation.statement.payload_digest,
            "locker_payload": sha256_digest(
                (ROOT / "tools" / "lock_generated_gf2_package.py").read_bytes()
            ),
            "producer_command": preparation.command_spec.digest,
            "production_profile": preparation.profile.digest,
        }
        if {
            item.name: item.digest for item in binding.auxiliary_bindings
        } != expected_auxiliary:
            raise _fail("registry auxiliary bindings differ from preparation")
        boundary = entry.producer_boundary
        if (
            boundary.receipt_protocol
            is not ProducerReceiptProtocol.PRODUCER_ISOLATION_V2
            or boundary.declared_artifact_input_count
            != len(preparation.command_spec.declared_problem_inputs)
            or boundary.expected_process_result != "succeeded/0"
            or boundary.network_mode
            != preparation.command_spec.node_spec.network_policy["mode"]
            or boundary.process_limit
            != preparation.command_spec.node_spec.resource_limits["process_limit"]
            or boundary.repository_package_withheld is not True
            or boundary.ambient_runtime_content_frozen is not False
            or boundary.originality_claimed is not False
        ):
            raise _fail("registry producer boundary differs from preparation")
        policy = package.acceptance_policy
        if (
            entry.validation.minimum_trust_classification
            != policy.minimum_trust_classification.value
            or entry.validation.independent_second_check_required
            is not policy.independent_second_check_required
            or entry.validation.native_decide != policy.native_decide.value
            or entry.validation.validator_capabilities
            != tuple(
                sorted(
                    item.capability
                    for item in package.validator_registry.validator_entries
                )
            )
            or entry.reproduction.closure_required_levels
            != tuple(
                sorted(
                    item.level.value
                    for item in package.validator_registry.reproducer_entries
                )
            )
            or entry.reproduction.non_authorizing_levels
        ):
            raise _fail("registry validation/reproduction summary differs from package")
        if entry.rehearsed_status.value != _EXPECTED_STATUSES[case].value:
            raise _fail("registry expected status differs from the GF(2) case polarity")
        try:
            registered_controls = tuple(
                CalibrationScenario(item.control_id)
                for item in entry.failure_controls
            )
        except ValueError as exc:
            raise _fail("registry contains an unsupported GF(2) failure control") from exc
        if (
            registered_controls != GF2_PLANNED_CONTROLS
            or CalibrationScenario.ORDINARY in registered_controls
            or any(
                item.disposition.value
                != expected_control_disposition(scenario).value
                for item, scenario in zip(
                    entry.failure_controls,
                    registered_controls,
                    strict=True,
                )
            )
        ):
            raise _fail(
                "registry GF(2) failure-control contract differs from the planned batch"
            )
        registered_control_sets.append(registered_controls)
    if len(set(registered_control_sets)) != 1:
        raise _fail("GF(2) registry entries disagree on required failure controls")
    return registered_control_sets[0]


def assemble_generated_gf2_batch_report(
    *,
    registry: CalibrationRegistry,
    generation_commitment_payload: bytes,
    preparations: tuple[GeneratedGF2CampaignPreparation, ...],
    runs_by_case: Mapping[str, tuple[CalibrationRunObservation, ...]],
    ordinary_repetitions: int = 2,
) -> CalibrationBatchReport:
    """Bind existing observations to the reviewed registry and source commitment."""

    if type(preparations) is not tuple:
        raise TypeError("preparations must be an exact tuple")
    if type(runs_by_case) is not dict:
        raise TypeError("runs_by_case must be an exact dict")
    if tuple(sorted(runs_by_case)) != GF2_CASES:
        raise _fail("runs_by_case must contain exactly negative and positive")
    commitment = _parse_generation_commitment(generation_commitment_payload)
    required_controls = _require_registry_binding(
        registry,
        preparations,
        commitment,
    )
    by_case = {item.case: item for item in preparations}
    cases: list[CalibrationCaseReport] = []
    for case in GF2_CASES:
        runs = runs_by_case[case]
        if type(runs) is not tuple or any(
            type(item) is not CalibrationRunObservation for item in runs
        ):
            raise TypeError("each runs_by_case value must be an exact observation tuple")
        cases.append(
            CalibrationCaseReport(
                case_key=generated_gf2_case_key(
                    by_case[case],
                    generation_commitment_payload=generation_commitment_payload,
                ),
                declared_expected_status=_EXPECTED_STATUSES[case],
                runs=runs,
            )
        )
    return assemble_calibration_batch_report(
        registry_digest=registry.registry_digest,
        family_id=GF2_FAMILY_ID,
        generation_commitment_payload_digest=commitment.payload_digest,
        cases=tuple(cases),
        ordinary_repetitions=ordinary_repetitions,
        required_controls=required_controls,
    )


def main(arguments: Sequence[str] | None = None) -> int:
    """Refuse standalone execution: authority and existing runs are required."""

    del arguments
    print(
        "This authority-inert adapter consumes in-memory completed run objects; "
        "it does not execute campaigns or mint lifecycle authority.",
        file=sys.stderr,
    )
    return 2


__all__ = [
    "GF2_CALIBRATION_IDS",
    "GF2_CASES",
    "GF2_FAMILY_ID",
    "GF2_PLANNED_CONTROLS",
    "GeneratedGF2BatchReportError",
    "assemble_generated_gf2_batch_report",
    "generated_gf2_case_key",
    "observe_completed_generated_gf2_run",
    "observe_failed_generated_gf2_workspace",
]


if __name__ == "__main__":
    raise SystemExit(main())
