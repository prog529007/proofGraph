#!/usr/bin/env python3
"""Run the approved C5 calibration through the public ProofGraph stack.

This module is deliberately graph-package orchestration rather than core
logic.  It requires an explicit, digest-valid semantic approval and never
creates or discovers one.  Every executable validator and reproducer is
resolved from the package locks; the producer remains untrusted.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import platform
import sys
import tempfile
from typing import Any, Mapping, Sequence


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
from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.closure import ClosureRepository  # noqa: E402
from proofgraph.errors import IntegrityError  # noqa: E402
from proofgraph.executor import LocalExecutor  # noqa: E402
from proofgraph.graph import ClaimGraph, DependencyClosure  # noqa: E402
from proofgraph.interfaces import ExecutionResult  # noqa: E402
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
    CampaignTraceBlobRef,
    CampaignTraceIndex,
    CampaignTraceRecordRef,
    Claim,
    ClaimStatus,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    NodeSpec,
    PolicyComparison,
    PolicyComparisonRecord,
    ReproductionLevel,
    ReproductionRecord,
    ReproductionExecutionRecord,
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorResultChannel,
    ValidatorStorageClass,
    ValidatorWorkflowSpec,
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
    AttemptRunResult,
    CandidateImportResult,
    RuntimeWorkspace,
    TelemetryContext,
    ValidationExecutionSnapshot,
    ValidatorStageRun,
)
from proofgraph_graphs.c5 import c5_counterexample_evidence  # noqa: E402
from proofgraph_graphs.domain_pack import DOMAIN_PACK_AND_VERSION  # noqa: E402
from proofgraph_graphs.models import C5Counterexample  # noqa: E402
from proofgraph_graphs.scope import FiniteSimpleGraphScope  # noqa: E402
from tools.campaign_runtime_support import (  # noqa: E402
    ArtifactValidationEvidence,
    execute_artifact_validation,
    execution_timestamp,
    make_execution_request,
    parse_reproduction_lock,
    parse_validator_workflow_lock,
    recompute_leaf_route_subject,
    resolve_locked_component_payloads,
    resolve_pinned_lean,
    strict_json_object_bytes,
    strict_json_object_file,
)
from tools.lock_graph_c5_package import check_outputs  # noqa: E402


PACKAGE_DIRECTORY = "graph_c5_calibration"
PACKAGE_ID = "proofgraph.graphs.calibration.c5-triangle-free-bipartite"
PACKAGE_LOCK_INTERFACE = "proofgraph.package-lock/2"
FIXED_TIMESTAMP = "2026-08-12T12:00:00Z"

SEMANTIC_CAPABILITY = "proofgraph.graphs.c5.semantic_triangle.external"
PRIMARY_CAPABILITY = "proofgraph.graphs.c5.counterexample.primary"
INDEPENDENT_CAPABILITY = "proofgraph.graphs.c5.counterexample.independent"
LEAN_CAPABILITY = "proofgraph.graphs.c5.claim.lean_kernel"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"
ARTIFACT_CAPABILITIES = (
    SEMANTIC_CAPABILITY,
    PRIMARY_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
)

STATEMENT_KIND = "core/FormalStatement@1"
CANDIDATE_KIND = "proofgraph.graphs/C5Counterexample@1"
THEOREM_NAME = "ProofGraphC5Calibration.not_target"
THEOREM_TYPE = "¬ProofGraphC5Calibration.Target"


class GraphC5CampaignError(IntegrityError):
    """The calibration campaign failed an exact locked precondition."""


@dataclass(frozen=True, slots=True)
class LeanBuildEvidence:
    audit_status: AuditStatus
    build_log: bytes
    verification_output: bytes
    source_digests: Mapping[str, str]
    executable_path: Path
    executable_digest: str
    version_output: str


@dataclass(frozen=True, slots=True)
class SanityEvidence:
    execution: ExecutionResult
    report: Mapping[str, Any]
    result_envelope: bytes


@dataclass(frozen=True, slots=True)
class PersistedWorkspaceEvidence:
    runtime_root: Path
    trace_index: CampaignTraceIndex

    @property
    def records(self) -> tuple[CampaignTraceRecordRef, ...]:
        return self.trace_index.record_refs

    @property
    def blobs(self) -> tuple[CampaignTraceBlobRef, ...]:
        return self.trace_index.blob_refs

    def record(self, label: str) -> CampaignTraceRecordRef:
        matches = tuple(item for item in self.records if item.label == label)
        if len(matches) != 1:
            raise GraphC5CampaignError(
                f"persisted workspace has {len(matches)} records labeled {label!r}"
            )
        return matches[0]

    def blob(self, label: str) -> CampaignTraceBlobRef:
        matches = tuple(item for item in self.blobs if item.label == label)
        if len(matches) != 1:
            raise GraphC5CampaignError(
                f"persisted workspace has {len(matches)} blobs labeled {label!r}"
            )
        return matches[0]

    def reverify(self) -> "PersistedWorkspaceEvidence":
        with RuntimeWorkspace(self.runtime_root) as workspace:
            workspace.validate_integrity()
            observed = workspace.load_typed_record(
                self.trace_index.digest, expected_type=CampaignTraceIndex
            )
            if observed != self.trace_index:
                raise GraphC5CampaignError("persisted campaign trace index drifted")
            for expected in self.records:
                indexed = workspace.ledger.get_record(expected.record_id)
                if (
                    indexed.kind != expected.kind
                    or indexed.envelope_digest != expected.envelope_digest
                    or workspace.storage.get_bytes(indexed.envelope_digest)
                    != indexed.canonical_bytes
                ):
                    raise GraphC5CampaignError(
                        f"persisted record drifted: {expected.label}"
                    )
            for expected in self.blobs:
                payload = workspace.storage.get_bytes(expected.digest)
                if sha256_digest(payload) != expected.digest:
                    raise GraphC5CampaignError(
                        f"persisted blob drifted: {expected.label}"
                    )
        return self


@dataclass(frozen=True, slots=True)
class GraphC5CampaignResult:
    package: LoadedProblemPackage
    campaign_spec: CampaignSpec
    campaign_activation: CampaignActivationRecord
    discovery_attempt: AttemptRunResult
    checker_attempt: AttemptRunResult
    imported_candidate: CandidateImportResult
    statement_artifact: Artifact
    claim: Claim
    edge: EvidenceEdge
    dependency: DependencyClosure
    route_subject: ClosureRouteSubject
    validations: tuple[ValidationRecord, ...]
    validation_executions: tuple[ArtifactValidationEvidence, ...]
    validation_execution_snapshot: ValidationExecutionSnapshot
    audit: AuditRecord
    bundle: VerifiedReproductionBundle
    bundle_runs: Mapping[ReproductionLevel, ReproductionIssuance]
    reproductions: tuple[ReproductionRecord, ...]
    reproduction_executions: tuple[ReproductionExecutionRecord, ...]
    reproduction_execution_snapshot: ReproductionExecutionSnapshot
    closure: ClosureRecord
    repository: ClosureRepository
    status: ClaimStatus
    dossier: CampaignDossier
    lean: LeanBuildEvidence
    candidate_payload: bytes
    policy_preflight: PolicyComparisonRecord
    workspace_evidence: PersistedWorkspaceEvidence
    sanity: SanityEvidence


def _fail(message: str) -> GraphC5CampaignError:
    return GraphC5CampaignError(message)


def _executor(package_root: Path, lean_executable: Path) -> LocalExecutor:
    return LocalExecutor(
        additional_read_paths=(package_root,),
        executable_overrides={"lean": lean_executable},
    )


def _canonical_line(payload: bytes, *, label: str) -> dict[str, Any]:
    if not payload.endswith(b"\n") or b"\n" in payload[:-1]:
        raise _fail(f"{label} must be one canonical JSON line")
    try:
        value = strict_json_object_bytes(payload[:-1], label=label)
    except Exception as exc:
        raise _fail(f"{label} is invalid: {exc}") from exc
    if canonical_json_bytes(value) + b"\n" != payload:
        raise _fail(f"{label} is not an exact canonical JSON line")
    return value


def _scope(loaded: LoadedProblemPackage) -> ScopeRef:
    target = loaded.manifest.parameters.get("target_region")
    expected_target = {
        "minimum_vertex_count": 0,
        "scope_type": "finite-simple-undirected-order-interval-v1",
    }
    if target != expected_target:
        raise _fail("problem target region is not the exact unbounded graph scope")
    normalized = FiniteSimpleGraphScope(minimum_vertex_count=0)
    return ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=normalized.payload_digest,
        scope_payload=normalized.to_dict(),
    )


def _campaign_spec(loaded: LoadedProblemPackage, claim: Claim) -> CampaignSpec:
    assert loaded.approval is not None
    return CampaignSpec(
        campaign_id="graph-c5-calibration:canonical-c5",
        version="phase2-c5-calibration-v1",
        problem_version=loaded.manifest.version,
        root_claim={"claim_digest": claim.claim_digest},
        knowledge_snapshot={"semantic_fingerprint": loaded.semantic_fingerprint},
        budget={"attempts": 2, "candidate_vertex_count": 5},
        stop_policy={"on_checked_counterexample": True},
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        tool_and_model_policy={"llm": "forbidden", "stochastic": False},
        network_policy={"mode": "forbidden"},
        human_approval_policy={"approval_digest": loaded.approval.digest},
        publication_policy={"release_approval": False},
    ).with_digest()


def _telemetry(
    *,
    loaded: LoadedProblemPackage,
    claim: Claim,
    strategy: str,
    validator_digest: str,
    action_digest: str,
    random_seed: int,
) -> TelemetryContext:
    return TelemetryContext(
        problem_version=loaded.manifest.version,
        claim_digest=claim.claim_digest,
        problem_features={"family": "finite_simple_graph", "calibration": "C5"},
        problem_feature_extractor_digest=sha256_digest(b"graph-c5-features-v1"),
        claim_features={"root": True, "polarity": "universal"},
        claim_feature_extractor_digest=sha256_digest(b"graph-c5-claim-features-v1"),
        representation_ids=("proofgraph.graphs/C5Counterexample@1",),
        strategy_id=strategy,
        scheduler_policy_digest=sha256_digest(b"graph-c5-fixed-scheduler-v1"),
        candidate_action_digests=(action_digest,),
        selected_action_digest=action_digest,
        selection_probability=1.0,
        budget_state_before={"attempts_remaining": 1},
        budget_state_after={"attempts_remaining": 0},
        tool_and_model_versions={
            "python": platform.python_version(),
            "network": "disabled",
            "domain_pack": DOMAIN_PACK_AND_VERSION,
        },
        validator_digest=validator_digest,
        random_seed=random_seed,
        diagnostic_class="none",
        diagnostic_classifier_digest=sha256_digest(b"graph-c5-diagnostic-v1"),
        coverage_delta={"canonical_c5": 1},
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0.0,
        peak_memory_bytes=0,
    )


def _check_definition(package_root: Path, loaded: LoadedProblemPackage) -> None:
    expected = {
        "id": PACKAGE_ID,
        "kind": CANDIDATE_KIND,
        "module": "ProofGraphC5Calibration",
        "theorem": THEOREM_NAME,
        "executable": "executable_model.py",
        "lean": "reproduction/Verification.lean",
    }
    observed = {
        "id": loaded.manifest.id,
        "kind": strict_json_object_file(
            package_root / "problem.source.json", label="C5 problem source"
        ).get("evidence_artifact_kind"),
        "module": loaded.manifest.formal_target.get("module"),
        "theorem": loaded.manifest.formal_target.get("theorem"),
        "executable": loaded.manifest.models.get("executable"),
        "lean": loaded.manifest.models.get("lean"),
    }
    if package_root.name != PACKAGE_DIRECTORY or observed != expected:
        raise _fail("package is not the exact locked C5 calibration definition")


def _probe_lean(
    executor: LocalExecutor,
    lean_path: Path,
    expected_version: str,
) -> tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="proofgraph-c5-lean-version-") as raw:
        request = make_execution_request(Path(raw), ("lean", "--version"))
        result = executor.execute(request)
    if result.exit_status != "succeeded" or result.exit_code != 0:
        raise _fail("pinned Lean version probe failed")
    try:
        output = (result.stdout + result.stderr).decode("utf-8", errors="strict").strip()
    except UnicodeError as exc:
        raise _fail("pinned Lean version output is not UTF-8") from exc
    if f"version {expected_version}" not in output:
        raise _fail("pinned Lean version differs from the acceptance policy")
    return sha256_digest(lean_path.read_bytes()), output


def _run_model(package_root: Path, executor: LocalExecutor) -> ExecutionResult:
    with tempfile.TemporaryDirectory(prefix="proofgraph-c5-model-") as raw:
        request = make_execution_request(
            Path(raw),
            ("python3", str(package_root / "executable_model.py")),
            memory_bytes=268_435_456,
            timeout_seconds=10,
        )
        request = replace(request, input_paths=(package_root,))
        result = executor.execute(request)
    if (
        result.exit_status != "failed"
        or result.exit_code != 1
        or result.stdout != b""
        or result.stderr != b""
    ):
        raise _fail("C5 executable model did not report the locked false target")
    return result


def _run_sanity(package_root: Path, executor: LocalExecutor) -> SanityEvidence:
    suite_path = package_root / "sanity" / "examples.json"
    suite_payload = suite_path.read_bytes()
    suite = strict_json_object_bytes(suite_payload, label="C5 sanity suite")
    with tempfile.TemporaryDirectory(prefix="proofgraph-c5-sanity-") as raw:
        request = make_execution_request(
            Path(raw),
            (
                "python3",
                str(package_root / "executable_model.py"),
                "--sanity",
                str(suite_path),
            ),
            memory_bytes=268_435_456,
            timeout_seconds=10,
        )
        request = replace(request, input_paths=(package_root,))
        result = executor.execute(request)
    if (
        result.exit_status != "succeeded"
        or result.exit_code != 0
        or result.stderr != b""
    ):
        raise _fail("C5 executable sanity suite failed")
    report = _canonical_line(result.stdout, label="C5 sanity report")
    if set(report) != {
        "all_passed",
        "cases",
        "exact_negation",
        "schema_version",
        "suite_digest",
    } or (
        report["schema_version"] != 1
        or type(report["schema_version"]) is not int
        or report["all_passed"] is not True
        or report["exact_negation"] != "triangle-free-and-non-bipartite-v1"
        or report["suite_digest"] != sha256_digest(suite_payload)
    ):
        raise _fail("C5 sanity report has invalid exact bindings")
    expected_cases = [
        (polarity, expected, case)
        for polarity, expected in (("positive", True), ("negative", False))
        for case in suite[polarity]
    ]
    cases = report["cases"]
    if type(cases) is not list or len(cases) != len(expected_cases):
        raise _fail("C5 sanity report does not cover the frozen suite")
    for observed, (polarity, expected, source) in zip(
        cases, expected_cases, strict=True
    ):
        if (
            type(observed) is not dict
            or set(observed)
            != {
                "expected",
                "id",
                "mutation",
                "observed",
                "passed",
                "polarity",
                "reason",
            }
            or observed["id"] != source["id"]
            or observed["mutation"] != source["mutation"]
            or observed["polarity"] != polarity
            or observed["expected"] is not expected
            or observed["observed"] is not expected
            or observed["passed"] is not True
            or type(observed["reason"]) is not str
            or not observed["reason"]
        ):
            raise _fail("C5 sanity report case differs from its frozen polarity")
    envelope = canonical_json_bytes(
        {
            "exit_code": result.exit_code,
            "exit_status": result.exit_status,
            "schema_version": 1,
            "stderr_digest": sha256_digest(result.stderr),
            "stdout_digest": sha256_digest(result.stdout),
            "suite_digest": sha256_digest(suite_payload),
        }
    )
    return SanityEvidence(execution=result, report=report, result_envelope=envelope)


def _build_and_audit_lean(
    *,
    package_root: Path,
    loaded: LoadedProblemPackage,
    executor: LocalExecutor,
    lean_path: Path,
    lean_digest: str,
    version_output: str,
) -> tuple[Any, LeanBuildEvidence]:
    source_root = package_root / "reproduction"
    verification = source_root / "Verification.lean"
    audit_source = source_root / "Audit.lean"
    declared = package_root / str(loaded.manifest.models["lean"])
    if declared != verification or not verification.is_file() or not audit_source.is_file():
        raise _fail("locked Lean model is not the self-contained reproduction source")
    if b"import ProofGraphGraphs" in verification.read_bytes():
        raise _fail("locked Lean model is not self-contained")
    expected_digests = {
        path.relative_to(source_root).as_posix(): sha256_digest(path.read_bytes())
        for path in sorted(source_root.rglob("*.lean"))
    }
    if set(expected_digests) != {"Audit.lean", "Verification.lean"}:
        raise _fail("C5 reproduction Lean source closure is not exact")

    with tempfile.TemporaryDirectory(prefix="proofgraph-c5-lean-") as raw:
        temporary = Path(raw)
        build = make_execution_request(
            temporary / "build",
            ("lean", "-j", "1", "-o", "../output/Verification.olean", "Verification.lean"),
            environment={"LEAN_NUM_THREADS": "1"},
        )
        (build.working_directory / "Verification.lean").write_bytes(
            verification.read_bytes()
        )
        compiled = executor.execute(build)
        compiled_path = build.output_directory / "Verification.olean"
        if (
            compiled.exit_status != "succeeded"
            or compiled.exit_code != 0
            or compiled.stderr != b""
            or not compiled_path.is_file()
        ):
            raise _fail("direct self-contained C5 Lean compilation failed")

        audit_request = make_execution_request(
            temporary / "audit",
            ("lean", "-j", "1", "Audit.lean"),
            environment={"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."},
        )
        (audit_request.working_directory / "Verification.olean").write_bytes(
            compiled_path.read_bytes()
        )
        (audit_request.working_directory / "Audit.lean").write_bytes(
            audit_source.read_bytes()
        )
        audited = executor.execute(audit_request)
    if (
        audited.exit_status != "succeeded"
        or audited.exit_code != 0
        or audited.stderr != b""
    ):
        raise _fail("trusted C5 Lean audit wrapper failed")
    expected_output = (
        f"{THEOREM_NAME} : {THEOREM_TYPE}\n"
        f"'{THEOREM_NAME}' does not depend on any axioms\n"
    ).encode("utf-8")
    if audited.stdout != expected_output:
        raise _fail("trusted C5 Lean audit output is not the exact theorem/axiom report")
    audit_result = audit_lean_sources(
        source_root=source_root,
        expected_source_digests=expected_digests,
        theorem_names=(THEOREM_NAME,),
        build_log=audited.stdout,
        policy=loaded.acceptance_policy,
        expected_theorem_types={THEOREM_NAME: THEOREM_TYPE},
    )
    if audit_result.status is not AuditStatus.AUDITED:
        raise _fail(f"C5 Lean source audit failed: {audit_result.findings!r}")
    build_log = compiled.stdout + compiled.stderr + audited.stdout + audited.stderr
    return audit_result, LeanBuildEvidence(
        audit_status=audit_result.status,
        build_log=build_log,
        verification_output=audited.stdout,
        source_digests=expected_digests,
        executable_path=lean_path,
        executable_digest=lean_digest,
        version_output=version_output,
    )


_LEAN_BINDER_COMMAND = {
    "argv": [
        "python3",
        "lean_artifact_validator.py",
        "artifact.json",
        "payload.bin",
        "Verification.lean",
        "build-output.bin",
        "context.json",
    ],
    "memory_bytes": 268_435_456,
    "network_policy": "disabled",
    "process_limit": 1,
    "schema_version": 1,
    "timeout_seconds": 10,
}


def _lean_provenance(
    loaded: LoadedProblemPackage, lean: LeanBuildEvidence
) -> Mapping[str, Any]:
    spec_path = loaded.package_root / str(loaded.manifest.models["lean"])
    return {
        "schema_version": 1,
        "locked_spec_digest": sha256_digest(spec_path.read_bytes()),
        "theorem_name": THEOREM_NAME,
        "theorem_type": THEOREM_TYPE,
        "build_output_digest": sha256_digest(lean.verification_output),
        "command_digest": sha256_digest(canonical_json_bytes(_LEAN_BINDER_COMMAND)),
    }


def _lean_context(
    *,
    artifact_role: str,
    artifact: Artifact,
    payload: bytes,
    loaded: LoadedProblemPackage,
    lean: LeanBuildEvidence,
    validator_entry: Any,
) -> bytes:
    if artifact_role not in {"statement", "candidate"}:
        raise _fail("unsupported C5 Lean artifact role")
    if artifact.provenance.get("semantic_fingerprint") != loaded.semantic_fingerprint:
        raise _fail("artifact omits the locked semantic fingerprint")
    if sha256_digest(payload) != artifact.payload_digest:
        raise _fail("Lean context payload differs from its Artifact")
    if artifact_role == "statement":
        declaration = str(loaded.manifest.source["statement_snapshot"])
        entries = tuple(
            entry
            for entry in loaded.inventory
            if entry.path == declaration and "source.statement_snapshot" in entry.roles
        )
        if len(entries) != 1 or entries[0].digest != artifact.payload_digest:
            raise _fail("statement Artifact differs from the package inventory")
        expected_payload_value: str | None = None
    else:
        expected_payload_value = artifact.payload_digest
    provenance = artifact.provenance.get("lean_validation")
    if not isinstance(provenance, Mapping) or provenance != _lean_provenance(
        loaded, lean
    ):
        raise _fail("artifact Lean provenance differs from the locked build")
    return canonical_json_bytes(
        {
            "artifact_role": artifact_role,
            "build_output_digest": provenance["build_output_digest"],
            "command_digest": provenance["command_digest"],
            "expected_artifact_kind": artifact.kind,
            "expected_payload_digest": artifact.payload_digest,
            "expected_payload_value": expected_payload_value,
            "locked_spec_digest": provenance["locked_spec_digest"],
            "policy_digest": loaded.acceptance_policy.digest,
            "schema_version": 1,
            "semantic_fingerprint": loaded.semantic_fingerprint,
            "theorem_name": provenance["theorem_name"],
            "theorem_type": provenance["theorem_type"],
            "toolchain_digest": validator_entry.toolchain_digest,
            "validator_digest": validator_entry.validator_digest,
            "validator_implementation_digest": validator_entry.implementation_digest,
        }
    )


def _validate_lock_shapes(validators: Any, reproductions: Any) -> None:
    stages = {
        capability: tuple(
            validators.command_specs[digest].stage
            for digest in validators.workflows_by_capability[
                capability
            ].command_spec_digests
        )
        for capability in ARTIFACT_CAPABILITIES
    }
    expected = {
        SEMANTIC_CAPABILITY: ("artifact_binding",),
        PRIMARY_CAPABILITY: ("artifact_binding",),
        INDEPENDENT_CAPABILITY: ("artifact_binding",),
        LEAN_CAPABILITY: ("lean_build", "lean_audit", "artifact_binding"),
    }
    if stages != expected:
        raise _fail("C5 validator workflows do not have the exact frozen stage split")
    component_paths = {item.path for item in validators.components}
    reproduction_paths = {
        path
        for paths in reproductions.paths_by_level.values()
        for path in (*paths.implementation_paths, *paths.toolchain_paths)
    }
    if not reproduction_paths <= component_paths:
        raise _fail("reproducer dependency paths escape the locked component closure")


def _validate_artifacts(
    *,
    runtime_root: Path,
    activation: CampaignActivationRecord,
    loaded: LoadedProblemPackage,
    claim: Claim,
    statement: Artifact,
    statement_payload: bytes,
    candidate: Artifact,
    candidate_payload: bytes,
    validators: Any,
    fixed_payloads: Mapping[str, bytes],
    lean: LeanBuildEvidence,
    executor: LocalExecutor,
    timestamp: str,
    manifest_digest: str,
) -> tuple[
    tuple[ArtifactValidationEvidence, ...], ValidationExecutionSnapshot
]:
    registry = {
        entry.capability: entry
        for entry in loaded.validator_registry.validator_entries
    }
    evidence: list[ArtifactValidationEvidence] = []
    with RuntimeWorkspace(
        runtime_root, timestamp_factory=lambda: timestamp
    ) as workspace:
        for spec in validators.command_specs.values():
            workspace.persist_typed_record(spec)
        for workflow in validators.workflows_by_capability.values():
            workspace.persist_typed_record(workflow)
        for artifact_role, artifact, payload in (
            ("statement", statement, statement_payload),
            ("candidate", candidate, candidate_payload),
        ):
            required = resolve_required_validators(
                loaded.acceptance_policy,
                loaded.validator_registry,
                artifact.kind,
            )
            expected_capabilities = (
                {SEMANTIC_CAPABILITY, LEAN_CAPABILITY}
                if artifact_role == "statement"
                else {PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY, LEAN_CAPABILITY}
            )
            if {entry.capability for entry in required} != expected_capabilities:
                raise _fail(f"{artifact_role} policy does not require exact C5 validators")
            for entry in required:
                workflow = validators.workflows_by_capability.get(entry.capability)
                if workflow is None:
                    raise _fail(f"missing locked workflow for {entry.capability}")
                dynamic = (
                    {
                        "validator_context": _lean_context(
                            artifact_role=artifact_role,
                            artifact=artifact,
                            payload=payload,
                            loaded=loaded,
                            lean=lean,
                            validator_entry=entry,
                        )
                    }
                    if entry.capability == LEAN_CAPABILITY
                    else {}
                )
                observed = execute_artifact_validation(
                    workspace=workspace,
                    activation=activation,
                    artifact=artifact,
                    artifact_payload=payload,
                    capability=entry.capability,
                    workflow=workflow,
                    command_specs=validators.command_specs,
                    fixed_payloads=fixed_payloads,
                    dynamic_payloads=dynamic,
                    executor=executor,
                    telemetry_factory=lambda spec, index, entry=entry: _telemetry(
                        loaded=loaded,
                        claim=claim,
                        strategy=f"authoritative-validator:{entry.capability}:{spec.stage}",
                        validator_digest=entry.validator_digest,
                        action_digest=spec.digest,
                        random_seed=index,
                    ),
                    attempt_id_prefix=(
                        "graph-c5-validator-"
                        + artifact_role
                        + "-"
                        + entry.capability.rsplit(".", 1)[-1]
                    ),
                    scheduled_at=timestamp,
                )
                if entry.capability == LEAN_CAPABILITY:
                    require_lean_artifact_verifier_output(
                        observed.validation.result,
                        artifact=artifact,
                        entry=registry[LEAN_CAPABILITY],
                        policy=loaded.acceptance_policy,
                    )
                evidence.append(observed)
        snapshot = workspace.validation_execution_snapshot()
        records = tuple(item.validation for item in evidence)
        for artifact in (statement, candidate):
            require_artifact_validations(
                artifact,
                tuple(
                    record
                    for record in records
                    if record.artifact_digest == artifact.artifact_digest
                ),
                policy=loaded.acceptance_policy,
                registry=loaded.validator_registry,
                execution_resolver=snapshot,
                problem_manifest_digest=manifest_digest,
            )
        workspace.validate_integrity()
    if len(evidence) != 5:
        raise _fail("C5 campaign did not execute exactly five validator workflows")
    return tuple(evidence), snapshot


def _validator_trace_payloads(
    runtime_root: Path,
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    snapshot: ValidationExecutionSnapshot,
    policy_preflight: PolicyComparisonRecord,
) -> Mapping[str, bytes]:
    """Materialize the complete validator receipt closure for offline replay."""

    payloads: dict[str, bytes] = {}
    records: dict[str, dict[str, Any]] = {}
    blobs: dict[str, bytes] = {}
    chains: list[dict[str, Any]] = []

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
            raise _fail("validator trace blob digest differs")
        prior = blobs.get(digest)
        if prior is not None and prior != payload:
            raise _fail("validator trace blob identity conflicts")
        blobs[digest] = payload
        payloads[f"validator-trace/blobs/{digest[7:]}.bin"] = payload

    with RuntimeWorkspace(runtime_root) as workspace:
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
            for receipt, stage_run in zip(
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
                attempt = type(stage_run.attempt_run.attempt).from_dict(
                    json.loads(indexed_attempt.canonical_bytes)
                )
                related = (
                    receipt.terminal_event_digest,
                    attempt.node_spec_digest,
                    attempt.configuration_digest,
                    attempt.environment_digest,
                    stage_run.attempt_run.telemetry_record_digest,
                    attempt.campaign_activation_digest,
                    attempt.campaign_spec_digest,
                )
                for record_id in related:
                    indexed = workspace.ledger.get_record(record_id)
                    add_record(
                        indexed.kind,
                        indexed.record_id,
                        indexed.canonical_bytes,
                    )
                for binding in receipt.input_bindings:
                    value = (
                        workspace.storage.get(binding.blob_digest)
                        if binding.storage_class is ValidatorStorageClass.ORDINARY
                        else workspace.storage.get_quarantined(binding.blob_digest)
                    )
                    add_blob(binding.blob_digest, value)
                add_blob(
                    receipt.stdout_digest,
                    stage_run.attempt_run.execution.stdout,
                )
                add_blob(
                    receipt.stderr_digest,
                    stage_run.attempt_run.execution.stderr,
                )
                result_payload = (
                    stage_run.attempt_run.execution.stdout
                    if command.result_channel is ValidatorResultChannel.STDOUT
                    else stage_run.attempt_run.execution.stderr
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
            "records": [records[key] for key in sorted(records)],
            "policy_comparison_digest": policy_preflight.digest,
            "schema_version": 1,
            "validation_chains": sorted(
                chains, key=lambda item: item["validation_record_digest"]
            ),
        }
    )
    return payloads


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


def _build_and_run_bundle(
    *,
    package_root: Path,
    loaded: LoadedProblemPackage,
    reproducer_lock: Any,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    statement: Artifact,
    statement_payload: bytes,
    candidate: Artifact,
    candidate_payload: bytes,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    validations: tuple[ValidationRecord, ...],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    validation_snapshot: ValidationExecutionSnapshot,
    audit: AuditRecord,
    policy_preflight: PolicyComparisonRecord,
    validators: Any,
    fixed_payloads: Mapping[str, bytes],
    executor: LocalExecutor,
    runtime_root: Path,
    output_root: Path,
    timestamp: str,
) -> tuple[
    VerifiedReproductionBundle,
    Mapping[ReproductionLevel, ReproductionIssuance],
]:
    verifier_path = ROOT / "tools" / "verify_graph_c5_result.py"
    independent_path = package_root / "verify_counterexample_independent.py"
    verification_path = package_root / "reproduction" / "Verification.lean"
    if not verifier_path.is_file():
        raise _fail("locked C5 offline verifier source is unavailable")
    payloads: dict[str, bytes] = {
        "Verification.lean": verification_path.read_bytes(),
        "acceptance-policy.json": canonical_json_bytes(
            loaded.acceptance_policy.to_dict()
        ),
        "artifact-candidate.json": canonical_json_bytes(candidate.to_dict()),
        "artifact-statement.json": canonical_json_bytes(statement.to_dict()),
        "candidate.json": candidate_payload,
        "claim.json": canonical_json_bytes(claim.to_dict()),
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        "edge.json": canonical_json_bytes(edge.to_dict()),
        "lean-toolchain": (package_root / "lean-toolchain").read_bytes(),
        "problem-manifest.json": canonical_json_bytes(loaded.manifest.to_dict()),
        "policy-comparison.json": canonical_json_bytes(policy_preflight.to_dict()),
        "reproduction_commands.lock.json": (
            package_root / "reproduction_commands.lock.json"
        ).read_bytes(),
        "route-subject.json": canonical_json_bytes(route_subject.to_dict()),
        "semantic-approval.json": canonical_json_bytes(loaded.approval.to_dict()),
        "statement.md": statement_payload,
        "toolchain.lock.json": (package_root / "toolchain.lock.json").read_bytes(),
        "validator_implementations.lock.json": (
            package_root / "validator_implementations.lock.json"
        ).read_bytes(),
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
        "verify_counterexample.py": (
            package_root / "verify_counterexample.py"
        ).read_bytes(),
        "verify_counterexample_independent.py": independent_path.read_bytes(),
        "verify_result.py": verifier_path.read_bytes(),
    }
    graph_module_root = ROOT / "src" / "proofgraph_graphs"
    for graph_source in sorted(graph_module_root.glob("*.py")):
        payloads[f"proofgraph_graphs/{graph_source.name}"] = graph_source.read_bytes()
    package_files = {
        "problem.yaml",
        "acceptance_policy.yaml",
        "validator_registry.yaml",
        "validator_implementations.lock.json",
        "reproduction_commands.lock.json",
        "toolchain.lock.json",
        "problem.source.json",
        "executable_model.py",
        "lean_artifact_validator.py",
        "discover.py",
        "verify_counterexample.py",
        "verify_counterexample_independent.py",
        "statement.md",
        "exact_negation.md",
        "counterexample.schema.json",
        "literature.md",
        "lean-toolchain",
    }
    for relative in sorted(package_files):
        path = package_root / relative
        if not path.is_file():
            raise _fail(f"referee package input is unavailable: {relative}")
        payloads[f"referee/package/{relative}"] = path.read_bytes()
    payloads["referee/package/sanity/examples.json"] = (
        package_root / "sanity" / "examples.json"
    ).read_bytes()
    for path in sorted((package_root / "reproduction").glob("*.lean")):
        payloads[
            "referee/package/reproduction/" + path.name
        ] = path.read_bytes()
    for path in sorted((package_root / "lean").rglob("*.lean")):
        relative = path.relative_to(package_root).as_posix()
        payloads[f"referee/package/{relative}"] = path.read_bytes()
    proof_records: tuple[tuple[str, Any], ...] = (
        ("route-subject.json", route_subject),
        ("artifact-statement.json", statement),
        ("artifact-candidate.json", candidate),
        ("claim.json", claim),
        ("edge.json", edge),
        ("dependency-closure.json", dependency),
        ("audit.json", audit),
        ("policy-comparison.json", policy_preflight),
        ("external-semantic-approval.json", loaded.approval),
    )
    for name, record in proof_records:
        if record is None:
            raise _fail("bundle cannot omit the external semantic approval")
        payloads[f"referee/evidence/{name}"] = canonical_json_bytes(record.to_dict())
    for index, validation in enumerate(
        sorted(validations, key=lambda value: value.digest)
    ):
        payloads[f"referee/evidence/validation-{index:02d}.json"] = (
            canonical_json_bytes(validation.to_dict())
        )
    payloads.update(
        _validator_trace_payloads(
            runtime_root,
            validation_executions,
            validation_snapshot,
            policy_preflight,
        )
    )
    for component in validators.components:
        component_payload = fixed_payloads.get(component.digest)
        if (
            type(component_payload) is not bytes
            or len(component_payload) != component.byte_length
            or sha256_digest(component_payload) != component.digest
        ):
            raise _fail(f"locked component bytes are unavailable: {component.path}")
        mirror_path = f"referee/repository/{component.path}"
        prior = payloads.get(mirror_path)
        if prior is not None and prior != component_payload:
            raise _fail(f"locked component mirror path conflicts: {component.path}")
        payloads[mirror_path] = component_payload
    files = tuple(
        sorted(
            (_bundle_file(path, payload) for path, payload in payloads.items()),
            key=lambda item: item.path,
        )
    )
    lock_value = strict_json_object_file(
        package_root / "reproduction_commands.lock.json",
        label="C5 reproduction command lock",
    )
    manifest = ReproductionBundleManifest(
        subject_digest=route_subject.digest,
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        problem_manifest_digest=route_subject.problem_manifest_digest,
        problem_specification_hash=loaded.semantic_fingerprint,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        toolchain_digest=reproducer_lock.toolchain_digest,
        required_platform=current_platform_constraints(),
        files=files,
        commands=tuple(
            sorted(
                reproducer_lock.commands,
                key=lambda item: item.command_digest,
            )
        ),
        provenance={
            "approval_digest": loaded.approval.digest if loaded.approval else None,
            "network": "disabled",
            "package_reproduction_lock_digest": lock_value["digest"],
        },
        citation={"citation": loaded.manifest.source["citation"]},
        license={
            "status": "repository license not declared",
            "use": "C5 calibration",
        },
    ).with_digest()
    bundle = verify_bundle(build_bundle(manifest, payloads))
    if any(
        entry.toolchain_digest != bundle.manifest.toolchain_digest
        for entry in reproducer_lock.entries_by_level.values()
    ):
        raise _fail("C5 bundle toolchain is not registry-bound")
    issuances: dict[ReproductionLevel, ReproductionIssuance] = {}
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
            output_directory=output_root / level.value,
            timestamp=timestamp,
            environment=(
                {"LEAN_NUM_THREADS": "1"}
                if level is ReproductionLevel.BUILD_REPRODUCTION
                else None
            ),
            executor=executor,
        )
        if issuance.execution_record.exit_status != "succeeded" or (
            issuance.execution_record.exit_code != 0
        ):
            raise _fail(f"authoritative {level.value} reproduction failed")
        issuances[level] = issuance
    build = issuances[ReproductionLevel.BUILD_REPRODUCTION]
    if build.stdout != b"" or build.stderr != b"":
        raise _fail("direct flattened Lean reproduction was not silent")
    result = issuances[ReproductionLevel.RESULT_VERIFICATION]
    if result.stderr != b"":
        raise _fail("offline C5 result verifier emitted stderr")
    report = _canonical_line(result.stdout, label="offline C5 result report")
    if report.get("accepted") is not True:
        raise _fail("offline C5 result verifier rejected the capsule")
    return bundle, issuances


def require_bundle_binding(
    bundle: VerifiedReproductionBundle,
    *,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    statement: Artifact,
    statement_payload: bytes,
    candidate: Artifact,
    candidate_payload: bytes,
    validations: tuple[ValidationRecord, ...],
    package: LoadedProblemPackage,
    policy_preflight: PolicyComparisonRecord,
    validators: Any,
    fixed_payloads: Mapping[str, bytes],
    reproducer_lock: Any,
) -> None:
    """Recompute the route and compare every closure-bearing capsule input."""

    if type(bundle) is not VerifiedReproductionBundle:
        raise _fail("C5 reproduction bundle must be an exact verified bundle")
    independently_verified = verify_bundle(bundle.archive_bytes)
    if independently_verified != bundle:
        raise _fail("C5 reproduction bundle differs under module-level verification")
    expected_route = recompute_leaf_route_subject(
        claim, edge, dependency, ClaimStatus.DISPROVED, package
    )
    if route_subject != expected_route or bundle.manifest.subject_digest != (
        expected_route.digest
    ):
        raise _fail("C5 reproduction bundle has a different closure route")
    manifest = bundle.manifest
    expected_manifest = {
        "problem_id": package.manifest.id,
        "problem_version": package.manifest.version,
        "problem_manifest_digest": sha256_digest(
            canonical_json_bytes(package.manifest.to_dict())
        ),
        "problem_specification_hash": package.semantic_fingerprint,
        "acceptance_policy_digest": package.acceptance_policy.digest,
    }
    if {
        name: getattr(manifest, name) for name in expected_manifest
    } != expected_manifest:
        raise _fail("C5 bundle differs from the live problem/policy snapshot")
    exact = {
        "Verification.lean": (
            package.package_root / str(package.manifest.models["lean"])
        ).read_bytes(),
        "acceptance-policy.json": canonical_json_bytes(
            package.acceptance_policy.to_dict()
        ),
        "artifact-candidate.json": canonical_json_bytes(candidate.to_dict()),
        "artifact-statement.json": canonical_json_bytes(statement.to_dict()),
        "candidate.json": candidate_payload,
        "claim.json": canonical_json_bytes(claim.to_dict()),
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        "edge.json": canonical_json_bytes(edge.to_dict()),
        "problem-manifest.json": canonical_json_bytes(package.manifest.to_dict()),
        "policy-comparison.json": canonical_json_bytes(policy_preflight.to_dict()),
        "reproduction_commands.lock.json": (
            package.package_root / "reproduction_commands.lock.json"
        ).read_bytes(),
        "route-subject.json": canonical_json_bytes(expected_route.to_dict()),
        "semantic-approval.json": canonical_json_bytes(package.approval.to_dict()),
        "statement.md": statement_payload,
        "toolchain.lock.json": (
            package.package_root / "toolchain.lock.json"
        ).read_bytes(),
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
            package.validator_registry.to_dict()
        ),
        "validator_implementations.lock.json": (
            package.package_root / "validator_implementations.lock.json"
        ).read_bytes(),
    }
    for path, payload in exact.items():
        if bundle.payloads.get(path) != payload:
            raise _fail(f"C5 bundle exact route input differs: {path}")
    expected_referee_package: dict[str, bytes] = {}
    package_files = {
        "problem.yaml",
        "acceptance_policy.yaml",
        "validator_registry.yaml",
        "validator_implementations.lock.json",
        "reproduction_commands.lock.json",
        "toolchain.lock.json",
        "problem.source.json",
        "executable_model.py",
        "lean_artifact_validator.py",
        "discover.py",
        "verify_counterexample.py",
        "verify_counterexample_independent.py",
        "statement.md",
        "exact_negation.md",
        "counterexample.schema.json",
        "literature.md",
        "lean-toolchain",
    }
    for relative in sorted(package_files):
        expected_referee_package[f"referee/package/{relative}"] = (
            package.package_root / relative
        ).read_bytes()
    expected_referee_package["referee/package/sanity/examples.json"] = (
        package.package_root / "sanity" / "examples.json"
    ).read_bytes()
    for path in sorted((package.package_root / "reproduction").glob("*.lean")):
        expected_referee_package[
            "referee/package/reproduction/" + path.name
        ] = path.read_bytes()
    for path in sorted((package.package_root / "lean").rglob("*.lean")):
        expected_referee_package[
            "referee/package/" + path.relative_to(package.package_root).as_posix()
        ] = path.read_bytes()
    observed_referee_package = {
        path: payload
        for path, payload in bundle.payloads.items()
        if path.startswith("referee/package/")
    }
    if observed_referee_package != expected_referee_package:
        raise _fail("C5 referee package mirror differs from the exact package bytes")
    if bundle.payloads.get("referee/evidence/policy-comparison.json") != (
        canonical_json_bytes(policy_preflight.to_dict())
    ):
        raise _fail("C5 referee evidence omits the exact policy comparison")

    component_by_path = {item.path: item for item in validators.components}
    if len(component_by_path) != len(validators.components):
        raise _fail("C5 locked component inventory repeats a path")
    expected_mirrors = {
        f"referee/repository/{path}" for path in component_by_path
    }
    observed_mirrors = {
        path
        for path in bundle.payloads
        if path.startswith("referee/repository/")
    }
    if observed_mirrors != expected_mirrors:
        raise _fail("C5 referee repository mirror is not the exact lock closure")
    for path, component in component_by_path.items():
        payload = fixed_payloads.get(component.digest)
        if (
            type(payload) is not bytes
            or len(payload) != component.byte_length
            or sha256_digest(payload) != component.digest
            or bundle.payloads.get(f"referee/repository/{path}") != payload
        ):
            raise _fail(f"C5 bundle locked component differs: {path}")

    top_level_components = {
        "Verification.lean": (
            "problems/graph_c5_calibration/reproduction/Verification.lean"
        ),
        "verify_counterexample.py": (
            "problems/graph_c5_calibration/verify_counterexample.py"
        ),
        "verify_counterexample_independent.py": (
            "problems/graph_c5_calibration/verify_counterexample_independent.py"
        ),
        "verify_result.py": "tools/verify_graph_c5_result.py",
    }
    for bundle_path, component_path in top_level_components.items():
        component = component_by_path.get(component_path)
        if component is None or bundle.payloads.get(bundle_path) != fixed_payloads.get(
            component.digest
        ):
            raise _fail(f"C5 top-level trust-bearing file is not lock-bound: {bundle_path}")

    expected_commands = tuple(
        sorted(reproducer_lock.commands, key=lambda item: item.command_digest)
    )
    if bundle.manifest.commands != expected_commands:
        raise _fail("C5 bundle commands differ from the resolved reproduction lock")
    for command in expected_commands:
        entry = reproducer_lock.entries_by_level.get(command.level)
        if entry is None or entry.allowed_command_digests != (
            command.command_digest,
        ):
            raise _fail("C5 bundle command is not exactly registry-authorized")
    lock_value = strict_json_object_file(
        package.package_root / "reproduction_commands.lock.json",
        label="C5 reproduction command lock",
    )
    if bundle.manifest.provenance.get("package_reproduction_lock_digest") != (
        lock_value["digest"]
    ):
        raise _fail("C5 bundle provenance differs from its reproduction lock")
    if (
        sha256_digest(statement_payload) != statement.payload_digest
        or sha256_digest(candidate_payload) != candidate.payload_digest
        or C5Counterexample.from_bytes(candidate_payload).to_bytes()
        != candidate_payload
        or claim.statement_artifact_digest != statement.artifact_digest
        or edge.kind != "refutes"
        or edge.evidence_artifact_digests != (candidate.artifact_digest,)
        or edge.child_claim_digests
        or dependency.artifact_digests
        != tuple(sorted((statement.artifact_digest, candidate.artifact_digest)))
        or len(validations) != 5
        or "validator-trace.json" not in bundle.payloads
    ):
        raise _fail("C5 bundle artifact, edge, or validator bindings differ")


def _dossier(
    *,
    campaign: CampaignSpec,
    loaded: LoadedProblemPackage,
    claim: Claim,
    closure: ClosureRecord,
    reproductions: tuple[ReproductionRecord, ...],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    timestamp: str,
) -> CampaignDossier:
    levels = tuple(record.level for record in reproductions)
    required_levels = (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    )
    if levels != required_levels:
        raise _fail("C5 dossier reproduction levels are not exact")
    stage_count = sum(len(item.stage_runs) for item in validation_executions)
    root = ClaimAssessment(
        claim_digest=claim.claim_digest,
        logical_scope=claim.logical_scope,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        status=ClaimStatus.DISPROVED,
        trust_classification=TrustClassification.LEAN_KERNEL_VERIFIED,
        audit_status=AuditStatus.AUDITED,
        reproduction_levels=levels,
        eligible_closure_digest=closure.digest,
        stale=False,
    )
    return CampaignDossier(
        campaign_spec_digest=campaign.digest,
        problem_version=loaded.manifest.version,
        root=root,
        accepted_descendants=(),
        reportable_descendant_digests=(),
        outcome=CampaignOutcome.DISPROVED,
        remaining_frontier=(),
        blockers=(),
        resource_usage={
            "attempts": 2,
            "validator_stages": stage_count,
            "validator_workflows": len(validation_executions),
        },
        generated_at=timestamp,
    ).with_digest()


def _runtime_attempt_trace_blobs(
    workspace: RuntimeWorkspace,
    *,
    label: str,
    run: AttemptRunResult,
    expected_event_types: tuple[str, ...],
) -> tuple[list[tuple[str, bytes]], Mapping[str, Any]]:
    """Copy one complete non-validator attempt transcript into durable CAS."""

    indexed_attempt = workspace.ledger.get_attempt(run.attempt.attempt_id).record
    if (
        indexed_attempt.canonical_bytes
        != canonical_json_bytes(run.attempt.to_dict())
        or workspace.storage.get_bytes(indexed_attempt.envelope_digest)
        != indexed_attempt.canonical_bytes
    ):
        raise _fail(f"{label} attempt envelope is not its exact CAS mirror")
    related = {
        "attempt": indexed_attempt,
        "node_spec": workspace.ledger.get_record(run.attempt.node_spec_digest),
        "configuration": workspace.ledger.get_record(
            run.attempt.configuration_digest
        ),
        "environment": workspace.ledger.get_record(run.attempt.environment_digest),
        "telemetry": workspace.ledger.get_record(run.telemetry_record_digest),
    }
    if workspace.load_telemetry(run.telemetry_record_digest) != run.telemetry:
        raise _fail(f"{label} telemetry differs from its exact runtime envelope")
    blobs: list[tuple[str, bytes]] = []
    index: dict[str, Any] = {
        "attempt_id": run.attempt.attempt_id,
        "records": {},
        "events": [],
    }
    for role, record in related.items():
        if workspace.storage.get_bytes(record.envelope_digest) != record.canonical_bytes:
            raise _fail(f"{label} {role} envelope is not its exact CAS mirror")
        blob_label = f"runtime:{label}:record:{role}"
        blobs.append((blob_label, record.canonical_bytes))
        index["records"][role] = {
            "blob_label": blob_label,
            "envelope_digest": record.envelope_digest,
            "kind": record.kind,
            "record_id": record.content_id,
        }

    events = workspace.ledger.events(run.attempt.attempt_id)
    if tuple(item.event_type for item in events) != expected_event_types:
        raise _fail(f"{label} runtime event stream is not exact")
    for event in events:
        if workspace.storage.get_bytes(
            event.record.envelope_digest
        ) != event.record.canonical_bytes:
            raise _fail(f"{label} event envelope is not its exact CAS mirror")
        blob_label = f"runtime:{label}:event:{event.sequence:02d}:{event.event_type}"
        blobs.append((blob_label, event.record.canonical_bytes))
        index["events"].append(
            {
                "blob_label": blob_label,
                "envelope_digest": event.record.envelope_digest,
                "event_digest": event.event_id,
                "event_type": event.event_type,
                "sequence_number": event.sequence,
            }
        )
    if run.terminal_event.digest not in {item.event_id for item in events}:
        raise _fail(f"{label} terminal event is absent from its event stream")
    return blobs, index


def _persist_campaign_trace(
    *,
    runtime_root: Path,
    loaded: LoadedProblemPackage,
    policy_preflight: PolicyComparisonRecord,
    campaign: CampaignSpec,
    activation: CampaignActivationRecord,
    statement: Artifact,
    statement_payload: bytes,
    candidate: Artifact,
    candidate_payload: bytes,
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    route_subject: ClosureRouteSubject,
    validations: tuple[ValidationRecord, ...],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    validation_snapshot: ValidationExecutionSnapshot,
    audit: AuditRecord,
    bundle: VerifiedReproductionBundle,
    bundle_runs: Mapping[ReproductionLevel, ReproductionIssuance],
    reproductions: tuple[ReproductionRecord, ...],
    reproduction_executions: tuple[ReproductionExecutionRecord, ...],
    closure: ClosureRecord,
    dossier: CampaignDossier,
    lean: LeanBuildEvidence,
    model_result: ExecutionResult,
    sanity: SanityEvidence,
    discovery_run: AttemptRunResult,
    checker_run: AttemptRunResult,
    imported_candidate: CandidateImportResult,
    validators: Any,
    reproducer_lock: Any,
    fixed_payloads: Mapping[str, bytes],
    executor: LocalExecutor,
    timestamp: str,
) -> PersistedWorkspaceEvidence:
    if loaded.approval is None:
        raise _fail("durable C5 trace cannot omit semantic approval")
    require_bundle_binding(
        bundle,
        route_subject=route_subject,
        claim=claim,
        edge=edge,
        dependency=dependency,
        statement=statement,
        statement_payload=statement_payload,
        candidate=candidate,
        candidate_payload=candidate_payload,
        validations=validations,
        package=loaded,
        policy_preflight=policy_preflight,
        validators=validators,
        fixed_payloads=fixed_payloads,
        reproducer_lock=reproducer_lock,
    )
    dossier_bytes = canonical_json_bytes(dossier.to_dict())
    record_specs: list[tuple[str, str, Any, str | None]] = [
        ("problem_manifest", "ProblemManifest", loaded.manifest, None),
        ("semantic_approval", "SemanticLockApproval", loaded.approval, "digest"),
        ("acceptance_policy", "AcceptancePolicy", loaded.acceptance_policy, "digest"),
        ("validator_registry", "ValidatorRegistry", loaded.validator_registry, "digest"),
        ("policy_preflight", "PolicyComparisonRecord", policy_preflight, "digest"),
        ("campaign", "CampaignSpec", campaign, "digest"),
        ("campaign_activation", "CampaignActivationRecord", activation, "digest"),
        ("statement", "Artifact", statement, "artifact_digest"),
        ("candidate", "Artifact", candidate, "artifact_digest"),
        ("claim", "Claim", claim, "claim_digest"),
        ("edge", "EvidenceEdge", edge, "edge_digest"),
        ("dependency", "DependencyClosure", dependency, "digest"),
        ("route_subject", "ClosureRouteSubject", route_subject, "digest"),
    ]
    record_specs.extend(
        (f"validation:{index:02d}", "ValidationRecord", value, "digest")
        for index, value in enumerate(validations)
    )
    for index, digest in enumerate(
        sorted(
            {
                receipt.command_spec_digest
                for item in validation_executions
                for receipt in item.receipts
            }
        )
    ):
        record_specs.append(
            (
                f"validator_command:{index:02d}",
                "ValidatorCommandSpec",
                validation_snapshot.command_spec(digest),
                "digest",
            )
        )
    for index, digest in enumerate(
        sorted(
            {
                receipt.workflow_spec_digest
                for item in validation_executions
                for receipt in item.receipts
            }
        )
    ):
        record_specs.append(
            (
                f"validator_workflow:{index:02d}",
                "ValidatorWorkflowSpec",
                validation_snapshot.workflow(digest),
                "digest",
            )
        )
    record_specs.extend(
        (
            f"validator_execution:{validation_index:02d}:{stage_index:02d}",
            "ValidatorExecutionRecord",
            receipt,
            "digest",
        )
        for validation_index, item in enumerate(validation_executions)
        for stage_index, receipt in enumerate(item.receipts)
    )
    record_specs.extend(
        (
            ("audit", "AuditRecord", audit, "digest"),
            (
                "bundle_manifest",
                "ReproductionBundleManifest",
                bundle.manifest,
                "digest",
            ),
        )
    )
    record_specs.extend(
        (
            f"reproduction:{record.level.value}",
            "ReproductionRecord",
            record,
            "digest",
        )
        for record in reproductions
    )
    record_specs.extend(
        (
            f"reproduction_execution:{record.level.value}",
            "ReproductionExecutionRecord",
            record,
            "digest",
        )
        for record in reproduction_executions
    )
    record_specs.append(("closure", "ClosureRecord", closure, "digest"))

    blob_payloads: list[tuple[str, bytes]] = [
        ("statement_payload", statement_payload),
        ("candidate_payload", candidate_payload),
        ("campaign_dossier", dossier_bytes),
        ("reproduction_bundle", bundle.archive_bytes),
        ("lean_build_log", lean.build_log),
        ("lean_verification_output", lean.verification_output),
        ("model_stdout", model_result.stdout),
        ("model_stderr", model_result.stderr),
        ("sanity_stdout", sanity.execution.stdout),
        ("sanity_stderr", sanity.execution.stderr),
        ("sanity_execution_result", sanity.result_envelope),
        ("discovery_stdout", discovery_run.execution.stdout),
        ("discovery_stderr", discovery_run.execution.stderr),
        ("checker_stdout", checker_run.execution.stdout),
        ("checker_stderr", checker_run.execution.stderr),
    ]
    blob_payloads.extend(
        (
            f"package:{entry.path}",
            (loaded.package_root / entry.resolved_path).read_bytes(),
        )
        for entry in loaded.inventory
    )
    for index, component in enumerate(validators.components):
        payload = fixed_payloads.get(component.digest)
        if type(payload) is not bytes:
            raise _fail("locked validator component cannot be traced")
        blob_payloads.append((f"locked_component:{index:03d}", payload))
    with RuntimeWorkspace(runtime_root) as workspace:
        discovery_blobs, discovery_index = _runtime_attempt_trace_blobs(
            workspace,
            label="discovery",
            run=discovery_run,
            expected_event_types=("started", "succeeded", "candidate_imported"),
        )
        checker_blobs, checker_index = _runtime_attempt_trace_blobs(
            workspace,
            label="checker",
            run=checker_run,
            expected_event_types=("started", "succeeded"),
        )
        artifact_record = workspace.ledger.get_record(
            imported_candidate.artifact_record_digest
        )
        expected_envelope = canonical_json_bytes(candidate.to_dict())
        if (
            imported_candidate.artifact != candidate
            or imported_candidate.artifact_record_digest
            != candidate.artifact_digest
            or imported_candidate.payload_digest != candidate.payload_digest
            or artifact_record.envelope_digest
            != imported_candidate.artifact_envelope_digest
            or artifact_record.canonical_bytes != expected_envelope
            or workspace.storage.get_bytes(candidate.payload_digest)
            != candidate_payload
            or workspace.storage.get_quarantined(
                imported_candidate.quarantined_payload_digest
            )
            != candidate_payload
            or workspace.storage.get_quarantined(
                imported_candidate.quarantined_envelope_digest
            )
            != expected_envelope
        ):
            raise _fail("C5 candidate import promotion transcript differs")
        discovery_state = workspace.derive_attempt_state(
            discovery_run.attempt.attempt_id
        )
        if discovery_state.imported_artifact_digests != (
            candidate.artifact_digest,
        ):
            raise _fail("C5 discovery import event does not name the candidate")
        import_events = [
            item
            for item in workspace.ledger.events(discovery_run.attempt.attempt_id)
            if item.event_type == "candidate_imported"
        ]
        if len(import_events) != 1:
            raise _fail("C5 candidate import event is not unique")
        import_receipt = canonical_json_bytes(
            {
                "artifact_digest": candidate.artifact_digest,
                "artifact_envelope_digest": (
                    imported_candidate.artifact_envelope_digest
                ),
                "artifact_record_digest": imported_candidate.artifact_record_digest,
                "discovery_attempt_id": discovery_run.attempt.attempt_id,
                "import_event_digest": import_events[0].event_id,
                "payload_digest": imported_candidate.payload_digest,
                "quarantined_envelope_digest": (
                    imported_candidate.quarantined_envelope_digest
                ),
                "quarantined_payload_digest": (
                    imported_candidate.quarantined_payload_digest
                ),
                "schema_version": 1,
            }
        )
        runtime_index = canonical_json_bytes(
            {
                "attempts": {
                    "checker": checker_index,
                    "discovery": discovery_index,
                },
                "candidate_import_receipt_digest": sha256_digest(import_receipt),
                "schema_version": 1,
            }
        )
        blob_payloads.extend(discovery_blobs)
        blob_payloads.extend(checker_blobs)
        blob_payloads.extend(
            (
                ("runtime:candidate_import:receipt", import_receipt),
                ("runtime:candidate_import:artifact_envelope", expected_envelope),
                ("runtime:candidate_import:payload", candidate_payload),
                ("runtime:attempt_trace_index", runtime_index),
            )
        )
    for validation_index, evidence in enumerate(validation_executions):
        for stage_index, (receipt, stage) in enumerate(
            zip(evidence.receipts, evidence.stage_runs, strict=True)
        ):
            prefix = f"validator:{validation_index:02d}:{stage_index:02d}"
            with RuntimeWorkspace(runtime_root) as workspace:
                for binding in receipt.input_bindings:
                    payload = (
                        workspace.storage.get(binding.blob_digest)
                        if binding.storage_class is ValidatorStorageClass.ORDINARY
                        else workspace.storage.get_quarantined(binding.blob_digest)
                    )
                    blob_payloads.append((f"{prefix}:input:{binding.role}", payload))
            blob_payloads.extend(
                (
                    (f"{prefix}:stdout", stage.attempt_run.execution.stdout),
                    (f"{prefix}:stderr", stage.attempt_run.execution.stderr),
                )
            )
    for level in (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    ):
        issuance = bundle_runs[level]
        blob_payloads.extend(
            (
                (f"reproduction_log:{level.value}", issuance.log_bytes),
                (f"reproduction_stdout:{level.value}", issuance.stdout),
                (f"reproduction_stderr:{level.value}", issuance.stderr),
                (f"reproduction_environment:{level.value}", issuance.environment_bytes),
                (f"reproduction_executable:{level.value}", issuance.executable_bytes),
                (
                    f"reproduction_output_manifest:{level.value}",
                    canonical_reproduction_output_manifest(issuance.output_items),
                ),
            )
        )
        blob_payloads.extend(
            (f"reproduction_output:{level.value}:{path}", payload)
            for path, payload in issuance.output_items
        )

    record_refs: list[CampaignTraceRecordRef] = []
    blob_refs: list[CampaignTraceBlobRef] = []
    exact_records: dict[str, bytes] = {}
    exact_blobs: dict[str, bytes] = {}
    with RuntimeWorkspace(runtime_root) as workspace:
        seen_record_ids: set[str] = set()
        for label, kind, value, identity_field in record_specs:
            payload = canonical_json_bytes(value.to_dict())
            expected_id = (
                sha256_digest(payload)
                if identity_field is None
                else str(getattr(value, identity_field))
            )
            observed_id = workspace.persist_typed_record(value)
            if observed_id != expected_id:
                raise _fail(f"typed record identity mismatch for {label}")
            if observed_id in seen_record_ids:
                continue
            seen_record_ids.add(observed_id)
            indexed = workspace.ledger.get_record(observed_id)
            if indexed.kind != kind or indexed.canonical_bytes != payload:
                raise _fail(f"typed record envelope mismatch for {label}")
            record_refs.append(
                CampaignTraceRecordRef(
                    label=label,
                    kind=kind,
                    record_id=observed_id,
                    envelope_digest=indexed.envelope_digest,
                )
            )
            exact_records[label] = payload
        for label, payload in blob_payloads:
            if label in exact_blobs:
                raise _fail(f"duplicate durable C5 blob label {label!r}")
            digest = workspace.storage.put_bytes(payload)
            blob_refs.append(CampaignTraceBlobRef(label=label, digest=digest))
            exact_blobs[label] = payload
        trace = CampaignTraceIndex(
            campaign_spec_digest=campaign.digest,
            semantic_approval_digest=loaded.approval.digest,
            record_refs=tuple(record_refs),
            blob_refs=tuple(blob_refs),
            created_at=timestamp,
        ).with_digest()
        if workspace.persist_typed_record(trace) != trace.digest:
            raise _fail("C5 campaign trace index identity mismatch")
        workspace.validate_integrity()
        workspace.rebuild_derived_indexes()
        workspace.validate_integrity()

    evidence = PersistedWorkspaceEvidence(runtime_root=runtime_root, trace_index=trace)
    with RuntimeWorkspace(runtime_root) as reopened:
        reopened.validate_integrity()
        if reopened.load_typed_record(
            trace.digest, expected_type=CampaignTraceIndex
        ) != trace:
            raise _fail("reopened C5 trace index differs")
        for reference in evidence.records:
            indexed = reopened.ledger.get_record(reference.record_id)
            if indexed.canonical_bytes != exact_records[reference.label]:
                raise _fail(f"reopened C5 record differs: {reference.label}")
        for reference in evidence.blobs:
            if reopened.storage.get_bytes(reference.digest) != exact_blobs[
                reference.label
            ]:
                raise _fail(f"reopened C5 blob differs: {reference.label}")
        reopened_attempt_indexes: dict[str, Mapping[str, Any]] = {}
        for label, run, event_types in (
            (
                "discovery",
                discovery_run,
                ("started", "succeeded", "candidate_imported"),
            ),
            ("checker", checker_run, ("started", "succeeded")),
        ):
            copied, attempt_index = _runtime_attempt_trace_blobs(
                reopened,
                label=label,
                run=run,
                expected_event_types=event_types,
            )
            reopened_attempt_indexes[label] = attempt_index
            for copied_label, copied_payload in copied:
                if exact_blobs.get(copied_label) != copied_payload:
                    raise _fail(
                        f"reopened {label} runtime transcript differs: {copied_label}"
                    )
        reopened_import_state = reopened.derive_attempt_state(
            discovery_run.attempt.attempt_id
        )
        if reopened_import_state.imported_artifact_digests != (
            candidate.artifact_digest,
        ):
            raise _fail("reopened C5 candidate import provenance differs")
        expected_runtime_index = canonical_json_bytes(
            {
                "attempts": {
                    "checker": reopened_attempt_indexes["checker"],
                    "discovery": reopened_attempt_indexes["discovery"],
                },
                "candidate_import_receipt_digest": sha256_digest(
                    exact_blobs["runtime:candidate_import:receipt"]
                ),
                "schema_version": 1,
            }
        )
        if exact_blobs["runtime:attempt_trace_index"] != expected_runtime_index:
            raise _fail("reopened C5 attempt trace index differs")
        reopened_import_record = reopened.ledger.get_record(
            imported_candidate.artifact_record_digest
        )
        if (
            reopened_import_record.canonical_bytes
            != exact_blobs["runtime:candidate_import:artifact_envelope"]
            or reopened.storage.get_bytes(imported_candidate.payload_digest)
            != exact_blobs["runtime:candidate_import:payload"]
            or reopened.storage.get_quarantined(
                imported_candidate.quarantined_envelope_digest
            )
            != exact_blobs["runtime:candidate_import:artifact_envelope"]
            or reopened.storage.get_quarantined(
                imported_candidate.quarantined_payload_digest
            )
            != exact_blobs["runtime:candidate_import:payload"]
        ):
            raise _fail("reopened C5 candidate import copy differs")
        reopened_bundle = verify_bundle(
            reopened.storage.get_bytes(evidence.blob("reproduction_bundle").digest)
        )
        reopened_claim = reopened.load_typed_record(
            claim.claim_digest, expected_type=Claim
        )
        reopened_edge = reopened.load_typed_record(
            edge.edge_digest, expected_type=EvidenceEdge
        )
        reopened_dependency = reopened.load_typed_record(
            dependency.digest, expected_type=DependencyClosure
        )
        reopened_route = reopened.load_typed_record(
            route_subject.digest, expected_type=ClosureRouteSubject
        )
        reopened_statement = reopened.load_typed_record(
            statement.artifact_digest, expected_type=Artifact
        )
        reopened_candidate = reopened.load_typed_record(
            candidate.artifact_digest, expected_type=Artifact
        )
        reopened_validations = tuple(
            reopened.load_typed_record(item.digest, expected_type=ValidationRecord)
            for item in validations
        )
        require_bundle_binding(
            reopened_bundle,
            route_subject=reopened_route,
            claim=reopened_claim,
            edge=reopened_edge,
            dependency=reopened_dependency,
            statement=reopened_statement,
            statement_payload=reopened.storage.get_bytes(statement.payload_digest),
            candidate=reopened_candidate,
            candidate_payload=reopened.storage.get_bytes(candidate.payload_digest),
            validations=reopened_validations,
            package=loaded,
            policy_preflight=policy_preflight,
            validators=validators,
            fixed_payloads=fixed_payloads,
            reproducer_lock=reproducer_lock,
        )
        parsed_dossier = CampaignDossier.from_dict(
            json.loads(
                reopened.storage.get_bytes(
                    evidence.blob("campaign_dossier").digest
                )
            )
        )
        if parsed_dossier != dossier:
            raise _fail("reopened C5 campaign dossier differs")
        replayed: list[ReproductionIssuance] = []
        reopened_registry = reopened.load_typed_record(
            loaded.validator_registry.digest,
            expected_type=type(loaded.validator_registry),
        )
        reopened_policy = reopened.load_typed_record(
            loaded.acceptance_policy.digest,
            expected_type=type(loaded.acceptance_policy),
        )
        for record, expected_receipt in zip(
            reproductions, reproduction_executions, strict=True
        ):
            entries = tuple(
                entry
                for entry in reopened_registry.reproducer_entries
                if entry.level is record.level
                and entry.runner_digest == record.runner_digest
                and record.command_digest in entry.allowed_command_digests
            )
            if len(entries) != 1:
                raise _fail("reopened C5 reproducer does not resolve exactly once")
            replay = run_and_issue_reproduction(
                bundle=reopened_bundle,
                route_subject=reopened_route,
                problem_manifest_digest=reopened_route.problem_manifest_digest,
                policy=reopened_policy,
                registry=reopened_registry,
                entry=entries[0],
                output_directory=(
                    runtime_root / "fresh-replay" / record.level.value
                ),
                timestamp=record.timestamp,
                environment=(
                    {"LEAN_NUM_THREADS": "1"}
                    if record.level is ReproductionLevel.BUILD_REPRODUCTION
                    else None
                ),
                executor=executor,
            )
            if (
                replay.reproduction_record != record
                or replay.execution_record != expected_receipt
            ):
                raise _fail("fresh C5 reproduction differs from durable evidence")
            replayed.append(replay)
        replay_snapshot = ReproductionExecutionSnapshot.from_issuances(replayed)
        reopened_closure = reopened.load_typed_record(
            closure.digest, expected_type=ClosureRecord
        )
        reopened_repository = ClosureRepository(
            claims=(reopened_claim,),
            edges=(reopened_edge,),
            artifacts=(reopened_statement, reopened_candidate),
            dependency_closures=(reopened_dependency,),
            validations=reopened_validations,
            audits=(
                reopened.load_typed_record(audit.digest, expected_type=AuditRecord),
            ),
            reproductions=tuple(
                reopened.load_typed_record(item.digest, expected_type=ReproductionRecord)
                for item in reproductions
            ),
            closures=(reopened_closure,),
            route_subjects=(reopened_route,),
            reproduction_bundles=(reopened_bundle,),
            problem_manifest=reopened.load_typed_record(
                sha256_digest(canonical_json_bytes(loaded.manifest.to_dict())),
                expected_type=type(loaded.manifest),
            ),
            problem_manifest_digest=route_subject.problem_manifest_digest,
            validation_execution_resolver=reopened.validation_execution_snapshot(),
            reproduction_execution_resolver=replay_snapshot,
            policy=reopened_policy,
            registry=reopened_registry,
        )
        reopened_repository.require_eligible(reopened_closure)
        if reopened_repository.claim_status(
            reopened_claim, reopened_claim.logical_scope, reopened_policy
        ) is not ClaimStatus.DISPROVED:
            raise _fail("reopened C5 graph does not derive disproved")
    return evidence


def run_graph_c5_campaign(
    package_root: Path | str,
    workspace_root: Path | str,
    *,
    approval: Mapping[str, Any] | SemanticLockApproval,
    lean_executable: Path | str | None = None,
) -> GraphC5CampaignResult:
    """Run one explicitly approved, locked C5 calibration campaign offline."""

    lock_failures = check_outputs(ROOT)
    if lock_failures:
        raise _fail(
            "C5 package lock preflight failed before approval loading: "
            + "; ".join(lock_failures)
        )
    package_path = Path(package_root).resolve(strict=True)
    loaded = load_problem_package(package_path, approval=approval)
    if not loaded.eligible_for_search or loaded.approval is None:
        raise _fail("an explicit package-bound semantic approval is required")
    _check_definition(package_path, loaded)
    loaded.reverify()
    timestamp = execution_timestamp(loaded.approval, FIXED_TIMESTAMP)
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
        raise _fail("C5 active policy failed exact activation preflight")
    validators = parse_validator_workflow_lock(
        package_path,
        loaded,
        repository_root=ROOT,
        required_capabilities=ARTIFACT_CAPABILITIES,
        expected_interface_version=PACKAGE_LOCK_INTERFACE,
    )
    reproducer_lock = parse_reproduction_lock(
        package_path,
        loaded,
        repository_root=ROOT,
        expected_interface_version=PACKAGE_LOCK_INTERFACE,
    )
    _validate_lock_shapes(validators, reproducer_lock)
    fixed_payloads = resolve_locked_component_payloads(validators.components, ROOT)
    lean_path = resolve_pinned_lean(
        package_path / "lean-toolchain", supplied=lean_executable
    )
    executor = _executor(package_path, lean_path)
    lean_digest, version_output = _probe_lean(
        executor, lean_path, loaded.acceptance_policy.lean_version
    )
    model_result = _run_model(package_path, executor)
    sanity = _run_sanity(package_path, executor)
    audit_result, lean = _build_and_audit_lean(
        package_root=package_path,
        loaded=loaded,
        executor=executor,
        lean_path=lean_path,
        lean_digest=lean_digest,
        version_output=version_output,
    )
    lean_provenance = _lean_provenance(loaded, lean)

    logical_scope = _scope(loaded)
    statement_path = package_path / str(
        loaded.manifest.source["statement_snapshot"]
    )
    statement_payload = statement_path.read_bytes()
    statement = Artifact(
        payload_digest=sha256_digest(statement_payload),
        kind=STATEMENT_KIND,
        problem_version=loaded.manifest.version,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=logical_scope,
        producer_attempt="semantic-lock",
        parent_artifact_digests=(),
        declared_trust_requirements={
            "policy_digest": loaded.acceptance_policy.digest
        },
        provenance={
            "approval_digest": loaded.approval.digest,
            "model_exit_code": model_result.exit_code,
            "sanity_report_digest": sha256_digest(sanity.execution.stdout),
            "semantic_fingerprint": loaded.semantic_fingerprint,
            "lean_validation": lean_provenance,
        },
        media_type="text/markdown",
    ).with_digest()
    claim = Claim(
        problem_version=loaded.manifest.version,
        kind="RootConjecture",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=logical_scope,
    ).with_digest()
    campaign = _campaign_spec(loaded, claim)
    manifest_digest = sha256_digest(canonical_json_bytes(loaded.manifest.to_dict()))
    registry = {
        entry.capability: entry
        for entry in loaded.validator_registry.validator_entries
    }
    if set(ARTIFACT_CAPABILITIES) - set(registry) or (
        CLOSURE_CAPABILITY not in registry or AUDIT_CAPABILITY not in registry
    ):
        raise _fail("C5 registry omits an exact campaign capability")

    workspace_path = Path(workspace_root)
    workspace_path.mkdir(parents=True, exist_ok=True)
    runtime_root = workspace_path / "runtime"
    with RuntimeWorkspace(
        runtime_root, timestamp_factory=lambda: timestamp
    ) as workspace:
        if workspace.storage.put_bytes(statement_payload) != statement.payload_digest:
            raise _fail("statement payload CAS identity mismatch")
        for prerequisite in (
            loaded.approval,
            loaded.manifest,
            loaded.acceptance_policy,
            loaded.validator_registry,
            policy_preflight,
            statement,
            claim,
            campaign,
        ):
            workspace.persist_typed_record(prerequisite)
        activation = workspace.activate_campaign(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=manifest_digest,
            semantic_approval_digest=loaded.approval.digest,
            policy_comparison_digest=policy_preflight.digest,
            activated_at=timestamp,
        )
        workspace.validate_integrity()

        producer = package_path / "discover.py"
        producer_bytes = producer.read_bytes()
        discovery_node = NodeSpec(
            id="graph-c5-calibration.discovery",
            version="1",
            implementation_digest=sha256_digest(producer_bytes),
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            input_types=(),
            output_types=(CANDIDATE_KIND,),
            deterministic=True,
            resource_limits={
                "wall_seconds": 10,
                "memory_bytes": 268_435_456,
                "process_limit": 1,
            },
            network_policy={"mode": "forbidden"},
            required_validation_capabilities=(
                PRIMARY_CAPABILITY,
                INDEPENDENT_CAPABILITY,
                LEAN_CAPABILITY,
            ),
            retry_policy={"max_attempts": 1},
            toolchain_digest=registry[PRIMARY_CAPABILITY].toolchain_digest,
        )
        discovery_attempt = workspace.schedule_attempt(
            attempt_id="graph-c5-calibration-discovery",
            campaign_id=campaign.campaign_id,
            campaign_activation_digest=activation.digest,
            node_spec=discovery_node,
            configuration={"command": ["python3", str(producer)]},
            environment={},
            scheduled_at=timestamp,
        )
        discovery_run = workspace.run_attempt(
            discovery_attempt.attempt_id,
            executor,
            _telemetry(
                loaded=loaded,
                claim=claim,
                strategy="deterministic-c5-calibration-producer",
                validator_digest=registry[PRIMARY_CAPABILITY].validator_digest,
                action_digest=sha256_digest(producer_bytes),
                random_seed=0,
            ),
        )
        if (
            discovery_run.execution.exit_status != "succeeded"
            or discovery_run.execution.exit_code != 0
            or len(discovery_run.quarantined_output_digests) != 1
        ):
            raise _fail("C5 discovery did not emit exactly one candidate")
        candidate_payload = workspace.storage.get_quarantined(
            discovery_run.quarantined_output_digests[0]
        )
        try:
            candidate_value = C5Counterexample.from_bytes(candidate_payload)
        except Exception as exc:
            raise _fail(f"C5 discovery emitted invalid graph evidence: {exc}") from exc
        if (
            candidate_value.to_bytes() != candidate_payload
            or candidate_value != c5_counterexample_evidence()
        ):
            raise _fail("C5 producer output differs from the canonical calibration evidence")
        candidate = Artifact(
            payload_digest=sha256_digest(candidate_payload),
            kind=CANDIDATE_KIND,
            problem_version=loaded.manifest.version,
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            logical_scope=logical_scope,
            producer_attempt=discovery_attempt.attempt_id,
            parent_artifact_digests=(),
            declared_trust_requirements={
                "policy_digest": loaded.acceptance_policy.digest
            },
            provenance={
                "node_spec_digest": discovery_attempt.node_spec_digest,
                "producer_attempt": discovery_attempt.attempt_id,
                "quarantined_payload_digest": sha256_digest(candidate_payload),
                "semantic_fingerprint": loaded.semantic_fingerprint,
                "lean_validation": lean_provenance,
            },
            media_type="application/json",
        ).with_digest()
        imported = workspace.import_candidate(candidate, candidate_payload)

        checker = package_path / "verify_counterexample_independent.py"
        checker_bytes = checker.read_bytes()
        checker_node = NodeSpec(
            id="graph-c5-calibration.independent-checker",
            version="1",
            implementation_digest=sha256_digest(checker_bytes),
            domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
            input_types=(CANDIDATE_KIND,),
            output_types=(),
            deterministic=True,
            resource_limits={
                "wall_seconds": 10,
                "memory_bytes": 268_435_456,
                "process_limit": 1,
            },
            network_policy={"mode": "forbidden"},
            required_validation_capabilities=(INDEPENDENT_CAPABILITY,),
            retry_policy={"max_attempts": 1},
            toolchain_digest=registry[INDEPENDENT_CAPABILITY].toolchain_digest,
        )
        input_name = f"../inputs/0000-{candidate.payload_digest[7:]}.bin"
        checker_attempt = workspace.schedule_attempt(
            attempt_id="graph-c5-calibration-checker",
            campaign_id=campaign.campaign_id,
            campaign_activation_digest=activation.digest,
            node_spec=checker_node,
            configuration={
                "command": ["python3", str(checker), input_name]
            },
            environment={},
            input_artifact_digests=(candidate.artifact_digest,),
            parent_attempt_ids=(discovery_attempt.attempt_id,),
            scheduled_at=timestamp,
        )
        checker_run = workspace.run_attempt(
            checker_attempt.attempt_id,
            executor,
            _telemetry(
                loaded=loaded,
                claim=claim,
                strategy="independent-c5-evidence-check",
                validator_digest=registry[INDEPENDENT_CAPABILITY].validator_digest,
                action_digest=sha256_digest(checker_bytes),
                random_seed=0,
            ),
        )
        checker_report = _canonical_line(
            checker_run.execution.stdout, label="independent C5 checker output"
        )
        if (
            checker_run.execution.exit_status != "succeeded"
            or checker_run.execution.exit_code != 0
            or checker_run.execution.stderr != b""
            or set(checker_report) != {"accepted", "reason", "schema_version"}
            or checker_report["accepted"] is not True
            or checker_report["schema_version"] != 1
        ):
            raise _fail("independent C5 checker rejected the discovered evidence")
        workspace.validate_integrity()

    edge = EvidenceEdge(
        kind="refutes",
        parent_claim_digest=claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(candidate.artifact_digest,),
    ).with_digest()
    dependency = ClaimGraph((claim,), (edge,)).dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    route_subject = recompute_leaf_route_subject(
        claim, edge, dependency, ClaimStatus.DISPROVED, loaded
    )
    validation_executions, validation_snapshot = _validate_artifacts(
        runtime_root=runtime_root,
        activation=activation,
        loaded=loaded,
        claim=claim,
        statement=statement,
        statement_payload=statement_payload,
        candidate=candidate,
        candidate_payload=candidate_payload,
        validators=validators,
        fixed_payloads=fixed_payloads,
        lean=lean,
        executor=executor,
        timestamp=timestamp,
        manifest_digest=manifest_digest,
    )
    observed_validations = tuple(item.validation for item in validation_executions)
    artifacts_by_digest = {
        statement.artifact_digest: statement,
        candidate.artifact_digest: candidate,
    }
    validations = tuple(
        record
        for artifact_digest in dependency.artifact_digests
        for record in require_artifact_validations(
            artifacts_by_digest[artifact_digest],
            tuple(
                item
                for item in observed_validations
                if item.artifact_digest == artifact_digest
            ),
            policy=loaded.acceptance_policy,
            registry=loaded.validator_registry,
            execution_resolver=validation_snapshot,
            problem_manifest_digest=manifest_digest,
        )
    )
    if {item.digest for item in validations} != {
        item.digest for item in observed_validations
    }:
        raise _fail("C5 closure validation order does not cover exact executions")
    audit = make_audit_record(
        audit_result,
        subject_digest=dependency.digest,
        policy=loaded.acceptance_policy,
        auditor_digest=registry[AUDIT_CAPABILITY].validator_digest,
        toolchain_digest=registry[AUDIT_CAPABILITY].toolchain_digest,
        environment_digest=sha256_digest(
            canonical_json_bytes(
                {
                    "isolation": executor.isolation_backend,
                    "lean_binary_digest": lean_digest,
                    "lean_version": version_output,
                    "network": "disabled",
                }
            )
        ),
        timestamp=timestamp,
    )
    bundle, bundle_runs = _build_and_run_bundle(
        package_root=package_path,
        loaded=loaded,
        reproducer_lock=reproducer_lock,
        route_subject=route_subject,
        claim=claim,
        statement=statement,
        statement_payload=statement_payload,
        candidate=candidate,
        candidate_payload=candidate_payload,
        edge=edge,
        dependency=dependency,
        validations=validations,
        validation_executions=validation_executions,
        validation_snapshot=validation_snapshot,
        audit=audit,
        policy_preflight=policy_preflight,
        validators=validators,
        fixed_payloads=fixed_payloads,
        executor=executor,
        runtime_root=runtime_root,
        output_root=workspace_path / "reproduction-output",
        timestamp=timestamp,
    )
    require_bundle_binding(
        bundle,
        route_subject=route_subject,
        claim=claim,
        edge=edge,
        dependency=dependency,
        statement=statement,
        statement_payload=statement_payload,
        candidate=candidate,
        candidate_payload=candidate_payload,
        validations=validations,
        package=loaded,
        policy_preflight=policy_preflight,
        validators=validators,
        fixed_payloads=fixed_payloads,
        reproducer_lock=reproducer_lock,
    )
    levels = (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    )
    reproduction_issuances = tuple(bundle_runs[level] for level in levels)
    reproductions = tuple(item.reproduction_record for item in reproduction_issuances)
    reproduction_executions = tuple(
        item.execution_record for item in reproduction_issuances
    )
    reproduction_snapshot = ReproductionExecutionSnapshot.from_issuances(
        reproduction_issuances
    )
    require_reproductions(
        reproductions,
        route_subject=route_subject,
        problem_manifest_digest=manifest_digest,
        bundles={level: bundle for level in levels},
        policy=loaded.acceptance_policy,
        registry=loaded.validator_registry,
        execution_resolver=reproduction_snapshot,
    )
    closure = ClosureRecord(
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        derived_status=ClaimStatus.DISPROVED,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        closure_validator_digest=registry[CLOSURE_CAPABILITY].validator_digest,
        validation_record_digests=tuple(item.digest for item in validations),
        coverage_validation_record_digests=(),
        audit_record_digests=(audit.digest,),
        reproduction_record_digests=tuple(item.digest for item in reproductions),
        timestamp=timestamp,
    ).with_digest()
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
        problem_manifest=loaded.manifest,
        problem_manifest_digest=manifest_digest,
        validation_execution_resolver=validation_snapshot,
        reproduction_execution_resolver=reproduction_snapshot,
        policy=loaded.acceptance_policy,
        registry=loaded.validator_registry,
    )
    repository.require_eligible(closure)
    status = repository.claim_status(claim, logical_scope, loaded.acceptance_policy)
    if status is not ClaimStatus.DISPROVED:
        raise _fail(f"C5 campaign derived {status.value}, expected disproved")
    dossier = _dossier(
        campaign=campaign,
        loaded=loaded,
        claim=claim,
        closure=closure,
        reproductions=reproductions,
        validation_executions=validation_executions,
        timestamp=timestamp,
    )
    workspace_evidence = _persist_campaign_trace(
        runtime_root=runtime_root,
        loaded=loaded,
        policy_preflight=policy_preflight,
        campaign=campaign,
        activation=activation,
        statement=statement,
        statement_payload=statement_payload,
        candidate=candidate,
        candidate_payload=candidate_payload,
        claim=claim,
        edge=edge,
        dependency=dependency,
        route_subject=route_subject,
        validations=validations,
        validation_executions=validation_executions,
        validation_snapshot=validation_snapshot,
        audit=audit,
        bundle=bundle,
        bundle_runs=bundle_runs,
        reproductions=reproductions,
        reproduction_executions=reproduction_executions,
        closure=closure,
        dossier=dossier,
        lean=lean,
        model_result=model_result,
        sanity=sanity,
        discovery_run=discovery_run,
        checker_run=checker_run,
        imported_candidate=imported,
        validators=validators,
        reproducer_lock=reproducer_lock,
        fixed_payloads=fixed_payloads,
        executor=executor,
        timestamp=timestamp,
    )
    loaded.reverify()
    return GraphC5CampaignResult(
        package=loaded,
        campaign_spec=campaign,
        campaign_activation=activation,
        discovery_attempt=discovery_run,
        checker_attempt=checker_run,
        imported_candidate=imported,
        statement_artifact=statement,
        claim=claim,
        edge=edge,
        dependency=dependency,
        route_subject=route_subject,
        validations=validations,
        validation_executions=validation_executions,
        validation_execution_snapshot=validation_snapshot,
        audit=audit,
        bundle=bundle,
        bundle_runs=bundle_runs,
        reproductions=reproductions,
        reproduction_executions=reproduction_executions,
        reproduction_execution_snapshot=reproduction_snapshot,
        closure=closure,
        repository=repository,
        status=status,
        dossier=dossier,
        lean=lean,
        candidate_payload=candidate_payload,
        policy_preflight=policy_preflight,
        workspace_evidence=workspace_evidence,
        sanity=sanity,
    )


def _approval_file(path: Path) -> Mapping[str, Any]:
    return strict_json_object_file(path, label="explicit C5 semantic approval")


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--package",
        type=Path,
        default=ROOT / "problems" / PACKAGE_DIRECTORY,
    )
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--lean-executable", type=Path)
    args = parser.parse_args(arguments)
    result = run_graph_c5_campaign(
        args.package,
        args.workspace,
        approval=_approval_file(args.approval),
        lean_executable=args.lean_executable,
    )
    sys.stdout.buffer.write(
        canonical_json_bytes(
            {
                "bundle_digest": result.bundle.bundle_digest,
                "claim_digest": result.claim.claim_digest,
                "closure_digest": result.closure.digest,
                "dossier_digest": result.dossier.digest,
                "package": PACKAGE_DIRECTORY,
                "policy_digest": result.package.acceptance_policy.digest,
                "schema_version": 1,
                "status": result.status.value,
                "trace_index_digest": result.workspace_evidence.trace_index.digest,
            }
        )
        + b"\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
