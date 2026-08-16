#!/usr/bin/env python3
"""Run the approved ``R(3,3)=6`` calibration through ProofGraph.

The module is deliberately problem-package orchestration.  It consumes a
digest-valid external :class:`SemanticLockApproval`, verifies the generated
package locks before opening a runtime workspace, and never creates an
approval.  The mathematical route is an exact two-child AND graph:

* the K5 lower boundary is proved by a checked satisfying assignment;
* the K6 upper boundary is proved by a checked exhaustive branching tree;
* the root is proved by a locked assembly theorem and exact-union coverage.

External generators are untrusted.  All promotion and validation work is
performed through ``RuntimeWorkspace`` and the package-locked workflows.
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
from types import MappingProxyType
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
    CoverageCertificate,
    CoverageObligation,
    EvidenceEdge,
    NodeSpec,
    PolicyComparison,
    PolicyComparisonRecord,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    TrustClassification,
    ValidationRecord,
    ValidatorResultChannel,
    ValidatorStorageClass,
)
from proofgraph.result_identity import (  # noqa: E402
    ClaimResultIdentity,
    derive_claim_result,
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
)
from proofgraph_ramsey.artifacts import decode_registered_artifact  # noqa: E402
from proofgraph_ramsey.coverage import (  # noqa: E402
    R33BoundaryCoveragePayload,
    R33BoundaryExactUnionValidator,
    r33_boundary_coverage_evidence,
    r33_scope_ref,
)
from proofgraph_ramsey.coverage_independent import (  # noqa: E402
    IndependentR33BoundaryExactUnionValidator,
)
from proofgraph_ramsey.domain_pack import DOMAIN_PACK_AND_VERSION  # noqa: E402
from proofgraph_ramsey.scope import (  # noqa: E402
    r33_lower_scope,
    r33_root_scope,
    r33_upper_scope,
)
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
from tools.lock_ramsey_r33_package import check_outputs  # noqa: E402


PACKAGE_DIRECTORY = "ramsey_r33_calibration"
PACKAGE_ID = "proofgraph.ramsey.calibration.r33"
PACKAGE_LOCK_INTERFACE = "proofgraph.package-lock/2"
FIXED_TIMESTAMP = "2026-08-12T12:00:00Z"

SEMANTIC_CAPABILITY = "proofgraph.ramsey.r33.semantic_triangle.external"
DIRECT_CAPABILITY = "proofgraph.ramsey.r33.evidence.direct"
CNF_CAPABILITY = "proofgraph.ramsey.r33.evidence.cnf"
INDEPENDENT_CAPABILITY = "proofgraph.ramsey.r33.evidence.independent"
COVERAGE_PRIMARY_CAPABILITY = "proofgraph.ramsey.r33.coverage.primary"
COVERAGE_INDEPENDENT_CAPABILITY = "proofgraph.ramsey.r33.coverage.independent"
LEAN_CAPABILITY = "proofgraph.ramsey.r33.claim.lean_kernel"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"

ARTIFACT_CAPABILITIES = (
    SEMANTIC_CAPABILITY,
    DIRECT_CAPABILITY,
    CNF_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    COVERAGE_PRIMARY_CAPABILITY,
    COVERAGE_INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
)

STATEMENT_KIND = "core/FormalStatement@1"
ASSEMBLY_KIND = "core/FormalSoundnessBridge@1"
COVERAGE_KIND = "core/CoverageCertificate@1"
ASSIGNMENT_KIND = "proofgraph.ramsey/RamseyAssignmentCertificate@1"
REFUTATION_KIND = "proofgraph.ramsey/R33RefutationCertificate@1"

ROOT_THEOREM = "ProofGraphRamseyR33Calibration.target"
ROOT_THEOREM_TYPE = "ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6"
LOWER_THEOREM = (
    "ProofGraphRamseyR33Calibration.assignment220_noMonochromaticTriangle"
)
LOWER_THEOREM_TYPE = (
    "ProofGraphRamseyR33Calibration.NoMonochromaticTriangle\n    "
    "(ProofGraphRamseyR33Calibration.coloringFromAssignmentCode5 220)"
)
UPPER_THEOREM = (
    "ProofGraphRamseyR33Calibration."
    "everyK6ColoringHasMonochromaticTriangle_structural"
)
UPPER_THEOREM_TYPE = (
    "(coloring : ProofGraphRamseyR33Calibration.EdgeColoring 6) :\n  "
    "ProofGraphRamseyR33Calibration.MonochromaticTriangle coloring"
)
ASSEMBLY_THEOREM = (
    "ProofGraphRamseyR33Calibration.operationalBoundary_to_leastOrder"
)
ASSEMBLY_THEOREM_TYPE = (
    "(boundary : ProofGraphRamseyR33Calibration.Ramsey33OperationalBoundary) :\n  "
    "ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6"
)
NEGATION_THEOREM = "ProofGraphRamseyR33Calibration.not_exactNegation"
NEGATION_THEOREM_TYPE = "¬ProofGraphRamseyR33Calibration.ExactNegation"

ROLE_THEOREMS: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        "root_statement": (ROOT_THEOREM, ROOT_THEOREM_TYPE),
        "lower_statement": (LOWER_THEOREM, LOWER_THEOREM_TYPE),
        "upper_statement": (UPPER_THEOREM, UPPER_THEOREM_TYPE),
        "assembly": (ASSEMBLY_THEOREM, ASSEMBLY_THEOREM_TYPE),
    }
)

EXPECTED_EVIDENCE_DIGESTS = MappingProxyType(
    {
        ASSIGNMENT_KIND: (
            "sha256:df2d507c3adb6d4accbd425c2de223caccb472d0e5ee0ecfcb71f33f0b3a433d"
        ),
        REFUTATION_KIND: (
            "sha256:0411f29007662887c23f26414ef73d3c8ed843b45b4f787450dd93844608aa45"
        ),
    }
)

_LEAN_BINDER_COMMAND = {
    "argv": [
        "python3",
        "validator.py",
        "lean",
        "artifact.json",
        "payload.bin",
        "claims/root.md",
        "claims/k5_lower.md",
        "claims/k6_upper.md",
        "claims/assembly.md",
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


class RamseyR33CampaignError(IntegrityError):
    """The R33 calibration failed an exact locked precondition."""


@dataclass(frozen=True, slots=True)
class LeanBuildEvidence:
    audit_result: Any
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
class DiscoveryEvidence:
    role: str
    run: AttemptRunResult
    checker_run: AttemptRunResult
    imported: CandidateImportResult
    payload: bytes


@dataclass(frozen=True, slots=True)
class RouteEvidence:
    role: str
    claim: Claim
    edge: EvidenceEdge
    dependency: DependencyClosure
    route_subject: ClosureRouteSubject
    validations: tuple[ValidationRecord, ...]
    audit: AuditRecord
    bundle: VerifiedReproductionBundle
    bundle_runs: Mapping[ReproductionLevel, ReproductionIssuance]
    reproductions: tuple[ReproductionRecord, ...]
    reproduction_executions: tuple[ReproductionExecutionRecord, ...]
    closure: ClosureRecord


@dataclass(frozen=True, slots=True)
class PersistedWorkspaceEvidence:
    runtime_root: Path
    trace_index: CampaignTraceIndex

    def record(self, label: str) -> CampaignTraceRecordRef:
        matches = tuple(
            value for value in self.trace_index.record_refs if value.label == label
        )
        if len(matches) != 1:
            raise RamseyR33CampaignError(
                f"persisted trace has {len(matches)} records labeled {label!r}"
            )
        return matches[0]

    def blob(self, label: str) -> CampaignTraceBlobRef:
        matches = tuple(
            value for value in self.trace_index.blob_refs if value.label == label
        )
        if len(matches) != 1:
            raise RamseyR33CampaignError(
                f"persisted trace has {len(matches)} blobs labeled {label!r}"
            )
        return matches[0]

    def reverify(self) -> "PersistedWorkspaceEvidence":
        with RuntimeWorkspace(self.runtime_root) as workspace:
            workspace.validate_integrity()
            observed = workspace.load_typed_record(
                self.trace_index.digest, expected_type=CampaignTraceIndex
            )
            if observed != self.trace_index:
                raise RamseyR33CampaignError("persisted trace index drifted")
            for reference in self.trace_index.record_refs:
                indexed = workspace.ledger.get_record(reference.record_id)
                if (
                    indexed.kind != reference.kind
                    or indexed.envelope_digest != reference.envelope_digest
                    or workspace.storage.get_bytes(indexed.envelope_digest)
                    != indexed.canonical_bytes
                ):
                    raise RamseyR33CampaignError(
                        f"persisted record drifted: {reference.label}"
                    )
            for reference in self.trace_index.blob_refs:
                payload = workspace.storage.get_bytes(reference.digest)
                if sha256_digest(payload) != reference.digest:
                    raise RamseyR33CampaignError(
                        f"persisted blob drifted: {reference.label}"
                    )
        return self


@dataclass(frozen=True, slots=True)
class RamseyR33CampaignResult:
    package: LoadedProblemPackage
    campaign_spec: CampaignSpec
    campaign_activation: CampaignActivationRecord
    statements: Mapping[str, Artifact]
    evidence_artifacts: Mapping[str, Artifact]
    assembly_artifact: Artifact
    coverage_artifact: Artifact
    coverage_obligation: CoverageObligation
    coverage_certificate: CoverageCertificate
    coverage_payload: bytes
    coverage_composite: bytes
    discoveries: Mapping[str, DiscoveryEvidence]
    claims: Mapping[str, Claim]
    claim_results: Mapping[str, ClaimResultIdentity]
    routes: Mapping[str, RouteEvidence]
    validation_executions: tuple[ArtifactValidationEvidence, ...]
    validation_execution_snapshot: ValidationExecutionSnapshot
    reproduction_execution_snapshot: ReproductionExecutionSnapshot
    repository: ClosureRepository
    status: ClaimStatus
    dossier: CampaignDossier
    lean: LeanBuildEvidence
    policy_preflight: PolicyComparisonRecord
    workspace_evidence: PersistedWorkspaceEvidence
    sanity: SanityEvidence


def _fail(message: str) -> RamseyR33CampaignError:
    return RamseyR33CampaignError(message)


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


def _scope(role: str) -> ScopeRef:
    constructors = {
        "root": r33_root_scope,
        "lower": r33_lower_scope,
        "upper": r33_upper_scope,
    }
    try:
        return r33_scope_ref(constructors[role]())
    except KeyError as exc:
        raise _fail(f"unknown R33 scope role {role!r}") from exc


def _check_definition(package_root: Path, loaded: LoadedProblemPackage) -> None:
    source = strict_json_object_file(
        package_root / "problem.source.json", label="R33 problem source"
    )
    expected = {
        "id": PACKAGE_ID,
        "module": "ProofGraphRamseyR33Calibration",
        "theorem": ROOT_THEOREM,
        "executable": "executable_model.py",
        "lean": "reproduction/Verification.lean",
        "kinds": {
            "k5_lower": ASSIGNMENT_KIND,
            "k6_upper": REFUTATION_KIND,
        },
    }
    observed = {
        "id": loaded.manifest.id,
        "module": loaded.manifest.formal_target.get("module"),
        "theorem": loaded.manifest.formal_target.get("theorem"),
        "executable": loaded.manifest.models.get("executable"),
        "lean": loaded.manifest.models.get("lean"),
        "kinds": source.get("evidence_artifact_kinds"),
    }
    target_region = loaded.manifest.parameters.get("target_region")
    if (
        package_root.name != PACKAGE_DIRECTORY
        or observed != expected
        or canonical_json_bytes(target_region) != r33_root_scope().to_bytes()
    ):
        raise _fail("package is not the exact locked R33 calibration definition")


def _campaign_spec(loaded: LoadedProblemPackage, root_claim: Claim) -> CampaignSpec:
    if loaded.approval is None:
        raise _fail("campaign construction requires an external semantic approval")
    return CampaignSpec(
        campaign_id="ramsey-r33-calibration:least-order-six",
        version="phase2-r33-calibration-v1",
        problem_version=loaded.manifest.version,
        root_claim={"claim_digest": root_claim.claim_digest},
        knowledge_snapshot={"semantic_fingerprint": loaded.semantic_fingerprint},
        budget={"attempts": 4, "lower_vertices": 5, "upper_vertices": 6},
        stop_policy={"on_root_closure": True},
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
    representation_ids: tuple[str, ...],
    random_seed: int,
    coverage_delta: Mapping[str, Any],
) -> TelemetryContext:
    return TelemetryContext(
        problem_version=loaded.manifest.version,
        claim_digest=claim.claim_digest,
        problem_features={"family": "ramsey", "calibration": "R(3,3)=6"},
        problem_feature_extractor_digest=sha256_digest(b"ramsey-r33-features-v1"),
        claim_features={
            "role": strategy.split(":", 1)[0],
            "polarity": "existential-lower-or-universal-upper",
        },
        claim_feature_extractor_digest=sha256_digest(
            b"ramsey-r33-claim-features-v1"
        ),
        representation_ids=representation_ids,
        strategy_id=strategy,
        scheduler_policy_digest=sha256_digest(b"ramsey-r33-fixed-scheduler-v1"),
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
        diagnostic_classifier_digest=sha256_digest(b"ramsey-r33-diagnostic-v1"),
        coverage_delta=coverage_delta,
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0.0,
        peak_memory_bytes=0,
    )


def _probe_lean(
    executor: LocalExecutor, lean_path: Path, expected_version: str
) -> tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="proofgraph-r33-lean-version-") as raw:
        result = executor.execute(
            make_execution_request(Path(raw), ("lean", "--version"))
        )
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
    with tempfile.TemporaryDirectory(prefix="proofgraph-r33-model-") as raw:
        request = make_execution_request(
            Path(raw),
            ("python3", str(package_root / "executable_model.py")),
            memory_bytes=268_435_456,
            timeout_seconds=30,
        )
        request = replace(request, input_paths=(package_root,))
        result = executor.execute(request)
    if (
        result.exit_status != "succeeded"
        or result.exit_code != 0
        or result.stdout != b""
        or result.stderr != b""
    ):
        raise _fail("R33 executable model did not affirm the locked target silently")
    return result


def _run_sanity(package_root: Path, executor: LocalExecutor) -> SanityEvidence:
    suite_path = package_root / "sanity" / "examples.json"
    suite_payload = suite_path.read_bytes()
    suite = strict_json_object_bytes(suite_payload, label="R33 sanity suite")
    with tempfile.TemporaryDirectory(prefix="proofgraph-r33-sanity-") as raw:
        request = make_execution_request(
            Path(raw),
            (
                "python3",
                str(package_root / "executable_model.py"),
                "--sanity",
                str(suite_path),
            ),
            memory_bytes=268_435_456,
            timeout_seconds=30,
        )
        request = replace(request, input_paths=(package_root,))
        result = executor.execute(request)
    if (
        result.exit_status != "succeeded"
        or result.exit_code != 0
        or result.stderr != b""
    ):
        raise _fail("R33 executable sanity suite failed")
    report = _canonical_line(result.stdout, label="R33 sanity report")
    if set(report) != {
        "all_passed",
        "cases",
        "schema_version",
        "suite_digest",
        "target",
    } or (
        type(report["schema_version"]) is not int
        or report["schema_version"] != 1
        or report["all_passed"] is not True
        or report["target"] != "R(3,3)=6"
        or report["suite_digest"] != sha256_digest(suite_payload)
    ):
        raise _fail("R33 sanity report has invalid exact bindings")
    expected_cases = [
        (polarity, expected, case)
        for polarity, expected in (("positive", True), ("negative", False))
        for case in suite[polarity]
    ]
    cases = report["cases"]
    if type(cases) is not list or len(cases) != len(expected_cases):
        raise _fail("R33 sanity report does not cover the frozen suite")
    for observed, (polarity, expected, source) in zip(
        cases, expected_cases, strict=True
    ):
        if (
            type(observed) is not dict
            or set(observed)
            != {
                "artifact",
                "expected",
                "id",
                "mutation",
                "observed",
                "passed",
                "polarity",
            }
            or observed["id"] != source["id"]
            or observed["artifact"] != source["artifact"]
            or observed["mutation"] != source["mutation"]
            or observed["polarity"] != polarity
            or observed["expected"] is not expected
            or observed["observed"] is not expected
            or observed["passed"] is not True
        ):
            raise _fail("R33 sanity report case differs from its frozen polarity")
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
    return SanityEvidence(result, report, envelope)


def _build_and_audit_lean(
    *,
    package_root: Path,
    loaded: LoadedProblemPackage,
    executor: LocalExecutor,
    lean_path: Path,
    lean_digest: str,
    version_output: str,
) -> LeanBuildEvidence:
    source_root = package_root / "reproduction"
    verification = source_root / "Verification.lean"
    audit_source = source_root / "Audit.lean"
    declared = package_root / str(loaded.manifest.models["lean"])
    if declared != verification or not verification.is_file() or not audit_source.is_file():
        raise _fail("locked Lean model is not the self-contained reproduction source")
    if b"import ProofGraphRamsey" in verification.read_bytes():
        raise _fail("locked Lean model is not self-contained")
    expected_digests = {
        path.relative_to(source_root).as_posix(): sha256_digest(path.read_bytes())
        for path in sorted(source_root.rglob("*.lean"))
    }
    if set(expected_digests) != {"Audit.lean", "Verification.lean"}:
        raise _fail("R33 reproduction Lean source closure is not exact")

    with tempfile.TemporaryDirectory(prefix="proofgraph-r33-lean-") as raw:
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
            environment={"LEAN_NUM_THREADS": "1"},
            memory_bytes=8_589_934_592,
            timeout_seconds=60,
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
            raise _fail("direct self-contained R33 Lean compilation failed")
        audit_request = make_execution_request(
            temporary / "audit",
            ("lean", "-j", "1", "Audit.lean"),
            environment={"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."},
            memory_bytes=8_589_934_592,
            timeout_seconds=60,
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
        raise _fail("trusted R33 Lean audit wrapper failed")

    expected_types = dict(ROLE_THEOREMS.values())
    expected_types[NEGATION_THEOREM] = NEGATION_THEOREM_TYPE
    for theorem, theorem_type in expected_types.items():
        if theorem == LOWER_THEOREM:
            rendered = f"{theorem} :\n  {theorem_type}\n"
        elif theorem in {UPPER_THEOREM, ASSEMBLY_THEOREM}:
            rendered = f"{theorem}\n  {theorem_type}\n"
        else:
            rendered = f"{theorem} : {theorem_type}\n"
        exact = (
            rendered + f"'{theorem}' does not depend on any axioms\n"
        ).encode("utf-8")
        if audited.stdout.count(exact) != 1:
            raise _fail(f"R33 Lean audit omits one exact report for {theorem}")
    audit_result = audit_lean_sources(
        source_root=source_root,
        expected_source_digests=expected_digests,
        theorem_names=tuple(expected_types),
        build_log=audited.stdout,
        policy=loaded.acceptance_policy,
        # The core auditor presently parses only one-line ``#check`` types.
        # Multiline role types are checked byte-for-byte above and again by
        # the locked Artifact binder; the one-line root/negation anchors also
        # pass through the generic type parser here.
        expected_theorem_types={
            ROOT_THEOREM: ROOT_THEOREM_TYPE,
            NEGATION_THEOREM: NEGATION_THEOREM_TYPE,
        },
    )
    if audit_result.status is not AuditStatus.AUDITED:
        raise _fail(f"R33 Lean source audit failed: {audit_result.findings!r}")
    return LeanBuildEvidence(
        audit_result=audit_result,
        build_log=compiled.stdout + compiled.stderr + audited.stdout + audited.stderr,
        verification_output=audited.stdout,
        source_digests=expected_digests,
        executable_path=lean_path,
        executable_digest=lean_digest,
        version_output=version_output,
    )


def _lean_provenance(
    loaded: LoadedProblemPackage, lean: LeanBuildEvidence, role: str
) -> Mapping[str, Any]:
    try:
        theorem_name, theorem_type = ROLE_THEOREMS[role]
    except KeyError as exc:
        raise _fail(f"unknown Lean artifact role {role!r}") from exc
    spec_path = loaded.package_root / str(loaded.manifest.models["lean"])
    return {
        "schema_version": 1,
        "locked_spec_digest": sha256_digest(spec_path.read_bytes()),
        "theorem_name": theorem_name,
        "theorem_type": theorem_type,
        "build_output_digest": sha256_digest(lean.verification_output),
        "command_digest": sha256_digest(canonical_json_bytes(_LEAN_BINDER_COMMAND)),
    }


def _lean_context(
    *,
    role: str,
    artifact: Artifact,
    payload: bytes,
    loaded: LoadedProblemPackage,
    lean: LeanBuildEvidence,
    validator_entry: Any,
) -> bytes:
    if role not in ROLE_THEOREMS:
        raise _fail("unsupported R33 Lean artifact role")
    if artifact.provenance.get("semantic_fingerprint") != loaded.semantic_fingerprint:
        raise _fail("formal artifact omits the locked semantic fingerprint")
    if sha256_digest(payload) != artifact.payload_digest:
        raise _fail("Lean context payload differs from its Artifact")
    provenance = artifact.provenance.get("lean_validation")
    expected = _lean_provenance(loaded, lean, role)
    if not isinstance(provenance, Mapping) or provenance != expected:
        raise _fail("formal artifact Lean provenance differs from the locked build")
    return canonical_json_bytes(
        {
            "build_output_digest": provenance["build_output_digest"],
            "command_digest": provenance["command_digest"],
            "locked_spec_digest": provenance["locked_spec_digest"],
            "policy_digest": loaded.acceptance_policy.digest,
            "schema_version": 1,
            "semantic_fingerprint": loaded.semantic_fingerprint,
            "toolchain_digest": validator_entry.toolchain_digest,
            "validator_digest": validator_entry.validator_digest,
            "validator_implementation_digest": validator_entry.implementation_digest,
        }
    )


def _coverage_composite() -> tuple[
    CoverageObligation, CoverageCertificate, bytes, bytes
]:
    obligation, certificate, payload = r33_boundary_coverage_evidence()
    parsed = R33BoundaryCoveragePayload.from_bytes(payload)
    composite = canonical_json_bytes(
        {
            "certificate": certificate.to_dict(),
            "obligation": obligation.to_dict(),
            "payload": parsed.to_dict(),
            "schema_version": 1,
        }
    )
    value = strict_json_object_bytes(composite, label="R33 coverage composite")
    if value["payload"] != parsed.to_dict():
        raise _fail("coverage composite payload changed during canonicalization")
    return obligation, certificate, payload, composite


def _route_subject(
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    loaded: LoadedProblemPackage,
) -> ClosureRouteSubject:
    entries = tuple(
        entry
        for entry in loaded.validator_registry.validator_entries
        if entry.capability == CLOSURE_CAPABILITY
    )
    if len(entries) != 1:
        raise _fail("registry must pin exactly one closure validator")
    return ClosureRouteSubject(
        problem_manifest_digest=sha256_digest(
            canonical_json_bytes(loaded.manifest.to_dict())
        ),
        claim_digest=claim.claim_digest,
        logical_scope=claim.logical_scope,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        closure_validator_digest=entries[0].validator_digest,
    ).with_digest()


def _validate_lock_shapes(validators: Any, reproductions: Any) -> None:
    expected = {
        SEMANTIC_CAPABILITY: ("artifact_binding",),
        DIRECT_CAPABILITY: ("artifact_binding",),
        CNF_CAPABILITY: ("artifact_binding",),
        INDEPENDENT_CAPABILITY: ("artifact_binding",),
        COVERAGE_PRIMARY_CAPABILITY: ("artifact_binding",),
        COVERAGE_INDEPENDENT_CAPABILITY: ("artifact_binding",),
        LEAN_CAPABILITY: ("lean_build", "lean_audit", "artifact_binding"),
    }
    observed = {
        capability: tuple(
            validators.command_specs[digest].stage
            for digest in validators.workflows_by_capability[
                capability
            ].command_spec_digests
        )
        for capability in ARTIFACT_CAPABILITIES
    }
    if observed != expected:
        raise _fail("R33 validator workflows have an unexpected frozen stage split")
    component_paths = {component.path for component in validators.components}
    reproduction_paths = {
        path
        for paths in reproductions.paths_by_level.values()
        for path in (*paths.implementation_paths, *paths.toolchain_paths)
    }
    if not reproduction_paths <= component_paths:
        raise _fail("reproducer dependency paths escape the locked component closure")


def _make_artifact(
    *,
    payload: bytes,
    kind: str,
    scope: ScopeRef,
    loaded: LoadedProblemPackage,
    producer_attempt: str,
    provenance: Mapping[str, Any],
    media_type: str,
    parent_artifact_digests: tuple[str, ...] = (),
) -> Artifact:
    return Artifact(
        payload_digest=sha256_digest(payload),
        kind=kind,
        problem_version=loaded.manifest.version,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt=producer_attempt,
        parent_artifact_digests=parent_artifact_digests,
        declared_trust_requirements={
            "policy_digest": loaded.acceptance_policy.digest
        },
        provenance=dict(provenance),
        media_type=media_type,
    ).with_digest()


def _run_discovery_pair(
    *,
    workspace: RuntimeWorkspace,
    activation: CampaignActivationRecord,
    campaign: CampaignSpec,
    loaded: LoadedProblemPackage,
    claim: Claim,
    role: str,
    producer: Path,
    checker: Path,
    artifact_kind: str,
    scope: ScopeRef,
    executor: LocalExecutor,
    registry: Mapping[str, Any],
    timestamp: str,
) -> DiscoveryEvidence:
    producer_bytes = producer.read_bytes()
    discovery_node = NodeSpec(
        id=f"ramsey-r33-calibration.{role}.discovery",
        version="1",
        implementation_digest=sha256_digest(producer_bytes),
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        input_types=(),
        output_types=(artifact_kind,),
        deterministic=True,
        resource_limits={
            "wall_seconds": 30,
            "memory_bytes": 268_435_456,
            "process_limit": 1,
        },
        network_policy={"mode": "forbidden"},
        required_validation_capabilities=(
            DIRECT_CAPABILITY,
            CNF_CAPABILITY,
            INDEPENDENT_CAPABILITY,
        ),
        retry_policy={"max_attempts": 1},
        toolchain_digest=registry[DIRECT_CAPABILITY].toolchain_digest,
    )
    discovery_attempt = workspace.schedule_attempt(
        attempt_id=f"ramsey-r33-calibration-{role}-discovery",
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
            strategy=f"{role}:deterministic-producer",
            validator_digest=registry[DIRECT_CAPABILITY].validator_digest,
            action_digest=sha256_digest(producer_bytes),
            representation_ids=(artifact_kind,),
            random_seed=0,
            coverage_delta={role: 1},
        ),
    )
    if (
        discovery_run.execution.exit_status != "succeeded"
        or discovery_run.execution.exit_code != 0
        or discovery_run.execution.stdout != b""
        or discovery_run.execution.stderr != b""
        or len(discovery_run.quarantined_output_digests) != 1
    ):
        raise _fail(f"{role} discovery did not emit exactly one output artifact")
    payload = workspace.storage.get_quarantined(
        discovery_run.quarantined_output_digests[0]
    )
    expected_digest = EXPECTED_EVIDENCE_DIGESTS[artifact_kind]
    try:
        parsed = decode_registered_artifact(artifact_kind, payload)
    except Exception as exc:
        raise _fail(f"{role} discovery emitted invalid Ramsey evidence: {exc}") from exc
    if parsed.to_bytes() != payload or sha256_digest(payload) != expected_digest:
        raise _fail(f"{role} discovery output differs from the fixed calibration evidence")
    artifact = _make_artifact(
        payload=payload,
        kind=artifact_kind,
        scope=scope,
        loaded=loaded,
        producer_attempt=discovery_attempt.attempt_id,
        provenance={
            "node_spec_digest": discovery_attempt.node_spec_digest,
            "producer_attempt": discovery_attempt.attempt_id,
            "quarantined_payload_digest": sha256_digest(payload),
            "semantic_fingerprint": loaded.semantic_fingerprint,
        },
        media_type="application/json",
    )
    imported = workspace.import_candidate(artifact, payload)

    checker_bytes = checker.read_bytes()
    checker_node = NodeSpec(
        id=f"ramsey-r33-calibration.{role}.independent-checker",
        version="1",
        implementation_digest=sha256_digest(checker_bytes),
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        input_types=(artifact_kind,),
        output_types=(),
        deterministic=True,
        resource_limits={
            "wall_seconds": 30,
            "memory_bytes": 268_435_456,
            "process_limit": 1,
        },
        network_policy={"mode": "forbidden"},
        required_validation_capabilities=(INDEPENDENT_CAPABILITY,),
        retry_policy={"max_attempts": 1},
        toolchain_digest=registry[INDEPENDENT_CAPABILITY].toolchain_digest,
    )
    input_name = f"../inputs/0000-{artifact.payload_digest[7:]}.bin"
    checker_attempt = workspace.schedule_attempt(
        attempt_id=f"ramsey-r33-calibration-{role}-checker",
        campaign_id=campaign.campaign_id,
        campaign_activation_digest=activation.digest,
        node_spec=checker_node,
        configuration={"command": ["python3", str(checker), input_name]},
        environment={},
        input_artifact_digests=(artifact.artifact_digest,),
        parent_attempt_ids=(discovery_attempt.attempt_id,),
        scheduled_at=timestamp,
    )
    checker_run = workspace.run_attempt(
        checker_attempt.attempt_id,
        executor,
        _telemetry(
            loaded=loaded,
            claim=claim,
            strategy=f"{role}:independent-evidence-check",
            validator_digest=registry[INDEPENDENT_CAPABILITY].validator_digest,
            action_digest=sha256_digest(checker_bytes),
            representation_ids=(artifact_kind,),
            random_seed=0,
            coverage_delta={role: 0},
        ),
    )
    report = _canonical_line(
        checker_run.execution.stdout, label=f"independent {role} checker output"
    )
    if (
        checker_run.execution.exit_status != "succeeded"
        or checker_run.execution.exit_code != 0
        or checker_run.execution.stderr != b""
        or set(report) != {"accepted", "checker", "reason", "schema_version"}
        or report["accepted"] is not True
        or type(report["schema_version"]) is not int
        or report["schema_version"] != 1
        or report["checker"] != "independent-v1"
    ):
        raise _fail(f"independent {role} checker rejected discovered evidence")
    workspace.validate_integrity()
    return DiscoveryEvidence(role, discovery_run, checker_run, imported, payload)


def _expected_capabilities(artifact: Artifact) -> frozenset[str]:
    if artifact.kind == STATEMENT_KIND or artifact.kind == ASSEMBLY_KIND:
        return frozenset((SEMANTIC_CAPABILITY, LEAN_CAPABILITY))
    if artifact.kind in {ASSIGNMENT_KIND, REFUTATION_KIND}:
        return frozenset(
            (DIRECT_CAPABILITY, CNF_CAPABILITY, INDEPENDENT_CAPABILITY)
        )
    if artifact.kind == COVERAGE_KIND:
        return frozenset(
            (COVERAGE_PRIMARY_CAPABILITY, COVERAGE_INDEPENDENT_CAPABILITY)
        )
    raise _fail(f"unsupported R33 campaign artifact kind {artifact.kind!r}")


def _validate_artifacts(
    *,
    runtime_root: Path,
    activation: CampaignActivationRecord,
    loaded: LoadedProblemPackage,
    artifacts: Mapping[str, Artifact],
    payloads: Mapping[str, bytes],
    claims: Mapping[str, Claim],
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
    role_claim = {
        "root_statement": claims["root"],
        "lower_statement": claims["lower"],
        "upper_statement": claims["upper"],
        "assembly": claims["root"],
        "assignment": claims["lower"],
        "refutation": claims["upper"],
        "coverage": claims["root"],
    }
    evidence: list[ArtifactValidationEvidence] = []
    with RuntimeWorkspace(
        runtime_root, timestamp_factory=lambda: timestamp
    ) as workspace:
        for spec in validators.command_specs.values():
            workspace.persist_typed_record(spec)
        for workflow in validators.workflows_by_capability.values():
            workspace.persist_typed_record(workflow)
        for role in (
            "root_statement",
            "lower_statement",
            "upper_statement",
            "assembly",
            "assignment",
            "refutation",
            "coverage",
        ):
            artifact = artifacts[role]
            payload = payloads[role]
            required = resolve_required_validators(
                loaded.acceptance_policy,
                loaded.validator_registry,
                artifact.kind,
            )
            expected = _expected_capabilities(artifact)
            if {entry.capability for entry in required} != expected:
                raise _fail(
                    f"{role} policy does not require the exact R33 validators"
                )
            for entry in required:
                workflow = validators.workflows_by_capability.get(entry.capability)
                if workflow is None:
                    raise _fail(f"missing locked workflow for {entry.capability}")
                dynamic = (
                    {
                        "validator_context": _lean_context(
                            role=role,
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
                short_capability = entry.capability.rsplit(".", 1)[-1]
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
                    telemetry_factory=(
                        lambda spec, index, entry=entry, role=role: _telemetry(
                            loaded=loaded,
                            claim=role_claim[role],
                            strategy=(
                                f"{role}:authoritative-validator:"
                                f"{entry.capability}:{spec.stage}"
                            ),
                            validator_digest=entry.validator_digest,
                            action_digest=spec.digest,
                            representation_ids=(artifact.kind,),
                            random_seed=index,
                            coverage_delta={role: 0},
                        )
                    ),
                    attempt_id_prefix=(
                        f"ramsey-r33-validator-{role}-{short_capability}"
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
        for artifact in artifacts.values():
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
    if len(evidence) != 16:
        raise _fail("R33 campaign did not execute exactly sixteen workflows")
    return tuple(evidence), snapshot


def _selected_validations(
    *,
    dependency: DependencyClosure,
    artifact_by_digest: Mapping[str, Artifact],
    all_records: tuple[ValidationRecord, ...],
    loaded: LoadedProblemPackage,
    snapshot: ValidationExecutionSnapshot,
    manifest_digest: str,
) -> tuple[ValidationRecord, ...]:
    selected: list[ValidationRecord] = []
    for artifact_digest in dependency.artifact_digests:
        artifact = artifact_by_digest[artifact_digest]
        selected.extend(
            require_artifact_validations(
                artifact,
                tuple(
                    record
                    for record in all_records
                    if record.artifact_digest == artifact_digest
                ),
                policy=loaded.acceptance_policy,
                registry=loaded.validator_registry,
                execution_resolver=snapshot,
                problem_manifest_digest=manifest_digest,
            )
        )
    return tuple(selected)


def _make_audit(
    *,
    dependency: DependencyClosure,
    loaded: LoadedProblemPackage,
    lean: LeanBuildEvidence,
    registry: Mapping[str, Any],
    executor: LocalExecutor,
    timestamp: str,
) -> AuditRecord:
    entry = registry[AUDIT_CAPABILITY]
    return make_audit_record(
        lean.audit_result,
        subject_digest=dependency.digest,
        policy=loaded.acceptance_policy,
        auditor_digest=entry.validator_digest,
        toolchain_digest=entry.toolchain_digest,
        environment_digest=sha256_digest(
            canonical_json_bytes(
                {
                    "isolation": executor.isolation_backend,
                    "lean_binary_digest": lean.executable_digest,
                    "lean_version": lean.version_output,
                    "network": "disabled",
                }
            )
        ),
        timestamp=timestamp,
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


def _validator_trace_payloads(
    runtime_root: Path,
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    snapshot: ValidationExecutionSnapshot,
    policy_preflight: PolicyComparisonRecord,
) -> Mapping[str, bytes]:
    """Materialize every authoritative validator receipt and bound byte."""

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

    def add_blob(blob_digest: str, payload: bytes) -> None:
        if sha256_digest(payload) != blob_digest:
            raise _fail("validator trace blob digest differs")
        prior = blobs.get(blob_digest)
        if prior is not None and prior != payload:
            raise _fail("validator trace blob identity conflicts")
        blobs[blob_digest] = payload
        payloads[f"validator-trace/blobs/{blob_digest[7:]}.bin"] = payload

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
                indexed_attempt = workspace.ledger.get_attempt(
                    receipt.attempt_id
                ).record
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
                    add_record(indexed.kind, indexed.record_id, indexed.canonical_bytes)
                for binding in receipt.input_bindings:
                    value = (
                        workspace.storage.get(binding.blob_digest)
                        if binding.storage_class is ValidatorStorageClass.ORDINARY
                        else workspace.storage.get_quarantined(binding.blob_digest)
                    )
                    add_blob(binding.blob_digest, value)
                add_blob(
                    receipt.stdout_digest, stage_run.attempt_run.execution.stdout
                )
                add_blob(
                    receipt.stderr_digest, stage_run.attempt_run.execution.stderr
                )
                result_payload = (
                    stage_run.attempt_run.execution.stdout
                    if command.result_channel is ValidatorResultChannel.STDOUT
                    else stage_run.attempt_run.execution.stderr
                    if command.result_channel is ValidatorResultChannel.STDERR
                    else workspace.storage.get_quarantined(
                        receipt.result_blob_digest
                    )
                )
                add_blob(receipt.result_blob_digest, result_payload)
    payloads["validator-trace.json"] = canonical_json_bytes(
        {
            "blobs": [
                {
                    "digest": blob_digest,
                    "path": f"validator-trace/blobs/{blob_digest[7:]}.bin",
                }
                for blob_digest in sorted(blobs)
            ],
            "records": [records[key] for key in sorted(records)],
            "policy_comparison_digest": policy_preflight.digest,
            "schema_version": 1,
            "validation_chains": sorted(
                chains, key=lambda value: value["validation_record_digest"]
            ),
        }
    )
    return MappingProxyType(payloads)


def _package_payloads(package_root: Path) -> Mapping[str, bytes]:
    """Return the exact regular-file package mirror used by a referee."""

    payloads: dict[str, bytes] = {}
    for path in sorted(package_root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(package_root).as_posix()
        if (
            "__pycache__" in path.parts
            or relative.endswith((".olean", ".ilean", ".c"))
            or relative.startswith(".lake/")
        ):
            continue
        payloads[relative] = path.read_bytes()
    required = {
        "problem.yaml",
        "acceptance_policy.yaml",
        "validator_registry.yaml",
        "validator_implementations.lock.json",
        "reproduction_commands.lock.json",
        "toolchain.lock.json",
        "problem.source.json",
        "statement.md",
        "claims/k5_lower.md",
        "claims/k6_upper.md",
        "claims/assembly.md",
        "executable_model.py",
        "sanity/examples.json",
        "reproduction/Verification.lean",
        "reproduction/Audit.lean",
        "verify_direct.py",
        "verify_cnf.py",
        "verify_independent.py",
    }
    missing = required - set(payloads)
    if missing:
        raise _fail(f"R33 referee package is missing files: {sorted(missing)!r}")
    return MappingProxyType(payloads)


def _build_and_run_route_bundle(
    *,
    role: str,
    package_root: Path,
    loaded: LoadedProblemPackage,
    reproducer_lock: Any,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    claims: Mapping[str, Claim],
    edges: Mapping[str, EvidenceEdge],
    dependencies: Mapping[str, DependencyClosure],
    artifacts: Mapping[str, Artifact],
    artifact_payloads: Mapping[str, bytes],
    validations: tuple[ValidationRecord, ...],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    validation_snapshot: ValidationExecutionSnapshot,
    audit: AuditRecord,
    policy_preflight: PolicyComparisonRecord,
    activation: CampaignActivationRecord,
    campaign: CampaignSpec,
    coverage_obligation: CoverageObligation,
    coverage_certificate: CoverageCertificate,
    coverage_payload: bytes,
    coverage_composite: bytes,
    prior_routes: Mapping[str, RouteEvidence],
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
    if role not in {"lower", "upper", "root"}:
        raise _fail(f"unknown bundle route role {role!r}")
    if loaded.approval is None:
        raise _fail("R33 bundle cannot omit semantic approval")
    verifier_path = ROOT / "tools" / "verify_ramsey_r33_result.py"
    verification_path = package_root / "reproduction" / "Verification.lean"
    if not verifier_path.is_file() or not verification_path.is_file():
        raise _fail("R33 locked offline verifier or Lean source is unavailable")

    manifest_digest = sha256_digest(
        canonical_json_bytes(loaded.manifest.to_dict())
    )
    payloads: dict[str, bytes] = {
        "Verification.lean": verification_path.read_bytes(),
        "acceptance-policy.json": canonical_json_bytes(
            loaded.acceptance_policy.to_dict()
        ),
        "audit.json": canonical_json_bytes(audit.to_dict()),
        "campaign-activation.json": canonical_json_bytes(activation.to_dict()),
        "campaign-spec.json": canonical_json_bytes(campaign.to_dict()),
        "claim.json": canonical_json_bytes(claim.to_dict()),
        "coverage-certificate.json": canonical_json_bytes(
            coverage_certificate.to_dict()
        ),
        "coverage-composite.json": coverage_composite,
        "coverage-obligation.json": canonical_json_bytes(
            coverage_obligation.to_dict()
        ),
        "coverage-payload.json": coverage_payload,
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        "edge.json": canonical_json_bytes(edge.to_dict()),
        "policy-comparison.json": canonical_json_bytes(
            policy_preflight.to_dict()
        ),
        "problem-manifest.json": canonical_json_bytes(loaded.manifest.to_dict()),
        "reproduction_commands.lock.json": (
            package_root / "reproduction_commands.lock.json"
        ).read_bytes(),
        "route-role.json": canonical_json_bytes(
            {"role": role, "schema_version": 1}
        ),
        "route-subject.json": canonical_json_bytes(route_subject.to_dict()),
        "semantic-approval.json": canonical_json_bytes(loaded.approval.to_dict()),
        "toolchain.lock.json": (package_root / "toolchain.lock.json").read_bytes(),
        "validations.json": canonical_json_bytes(
            {
                "schema_version": 1,
                "validation_records": [
                    record.to_dict()
                    for record in sorted(validations, key=lambda item: item.digest)
                ],
            }
        ),
        "validator-registry.json": canonical_json_bytes(
            loaded.validator_registry.to_dict()
        ),
        "validator_implementations.lock.json": (
            package_root / "validator_implementations.lock.json"
        ).read_bytes(),
        "verify_result.py": verifier_path.read_bytes(),
    }
    graph_index: dict[str, Any] = {
        "artifacts": {},
        "claims": {},
        "dependencies": {},
        "edges": {},
        "prior_routes": {},
        "root_claim_digest": claims["root"].claim_digest,
        "route_role": role,
        "schema_version": 1,
    }
    for graph_role, graph_claim in sorted(claims.items()):
        path = f"graph/claims/{graph_role}.json"
        payloads[path] = canonical_json_bytes(graph_claim.to_dict())
        graph_index["claims"][graph_role] = {
            "digest": graph_claim.claim_digest,
            "path": path,
        }
    for graph_role, graph_edge in sorted(edges.items()):
        path = f"graph/edges/{graph_role}.json"
        payloads[path] = canonical_json_bytes(graph_edge.to_dict())
        graph_index["edges"][graph_role] = {
            "digest": graph_edge.edge_digest,
            "path": path,
        }
    for graph_role, graph_dependency in sorted(dependencies.items()):
        path = f"graph/dependencies/{graph_role}.json"
        payloads[path] = canonical_json_bytes(graph_dependency.to_dict())
        graph_index["dependencies"][graph_role] = {
            "digest": graph_dependency.digest,
            "path": path,
        }
    for artifact_role, artifact in sorted(artifacts.items()):
        envelope_path = f"graph/artifacts/{artifact_role}.json"
        data_path = f"graph/payloads/{artifact_role}.bin"
        artifact_payload = artifact_payloads[artifact_role]
        if sha256_digest(artifact_payload) != artifact.payload_digest:
            raise _fail(f"bundle artifact payload differs: {artifact_role}")
        payloads[envelope_path] = canonical_json_bytes(artifact.to_dict())
        payloads[data_path] = artifact_payload
        graph_index["artifacts"][artifact_role] = {
            "artifact_digest": artifact.artifact_digest,
            "envelope_path": envelope_path,
            "payload_digest": artifact.payload_digest,
            "payload_path": data_path,
        }
    for prior_role, prior in sorted(prior_routes.items()):
        prefix = f"graph/prior-routes/{prior_role}"
        route_files = {
            "audit": ("audit.json", prior.audit),
            "bundle_manifest": ("bundle-manifest.json", prior.bundle.manifest),
            "closure": ("closure.json", prior.closure),
            "dependency": ("dependency.json", prior.dependency),
            "edge": ("edge.json", prior.edge),
            "route_subject": ("route-subject.json", prior.route_subject),
        }
        declarations: dict[str, Any] = {}
        for key, (filename, record) in route_files.items():
            path = f"{prefix}/{filename}"
            payloads[path] = canonical_json_bytes(record.to_dict())
            identity = getattr(
                record,
                "digest",
                getattr(record, "edge_digest", None),
            )
            declarations[key] = {"identity": identity, "path": path}
        archive_path = f"{prefix}/bundle.zip"
        payloads[archive_path] = prior.bundle.archive_bytes
        declarations["bundle"] = {
            "digest": prior.bundle.bundle_digest,
            "path": archive_path,
        }
        reproduction_declarations: list[dict[str, Any]] = []
        for index, (record, receipt) in enumerate(
            zip(
                prior.reproductions,
                prior.reproduction_executions,
                strict=True,
            )
        ):
            record_path = f"{prefix}/reproduction-{index:02d}.json"
            receipt_path = f"{prefix}/reproduction-execution-{index:02d}.json"
            payloads[record_path] = canonical_json_bytes(record.to_dict())
            payloads[receipt_path] = canonical_json_bytes(receipt.to_dict())
            reproduction_declarations.append(
                {
                    "execution_digest": receipt.digest,
                    "execution_path": receipt_path,
                    "level": record.level.value,
                    "record_digest": record.digest,
                    "record_path": record_path,
                }
            )
        declarations["reproductions"] = reproduction_declarations
        graph_index["prior_routes"][prior_role] = declarations
    payloads["graph/index.json"] = canonical_json_bytes(graph_index)

    package_payloads = _package_payloads(package_root)
    payloads["referee/package-files.json"] = canonical_json_bytes(
        {
            "files": [
                {
                    "digest": sha256_digest(package_payload),
                    "path": relative,
                    "size": len(package_payload),
                }
                for relative, package_payload in sorted(package_payloads.items())
            ],
            "schema_version": 1,
        }
    )
    for relative, package_payload in package_payloads.items():
        payloads[f"referee/package/{relative}"] = package_payload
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
            raise _fail(f"locked component bytes unavailable: {component.path}")
        mirror_path = f"referee/repository/{component.path}"
        prior_payload = payloads.get(mirror_path)
        if prior_payload is not None and prior_payload != component_payload:
            raise _fail(f"locked component mirror conflicts: {component.path}")
        payloads[mirror_path] = component_payload

    files = tuple(
        sorted(
            (_bundle_file(path, payload) for path, payload in payloads.items()),
            key=lambda item: item.path,
        )
    )
    reproduction_lock_value = strict_json_object_file(
        package_root / "reproduction_commands.lock.json",
        label="R33 reproduction command lock",
    )
    bundle_manifest = ReproductionBundleManifest(
        subject_digest=route_subject.digest,
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        problem_manifest_digest=manifest_digest,
        problem_specification_hash=loaded.semantic_fingerprint,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        toolchain_digest=reproducer_lock.toolchain_digest,
        required_platform=current_platform_constraints(),
        files=files,
        commands=tuple(
            sorted(
                reproducer_lock.commands,
                key=lambda command: command.command_digest,
            )
        ),
        provenance={
            "approval_digest": loaded.approval.digest,
            "network": "disabled",
            "package_reproduction_lock_digest": reproduction_lock_value["digest"],
            "route_role": role,
        },
        citation={"citation": loaded.manifest.source["citation"]},
        license={
            "status": "repository license not declared",
            "use": "R(3,3)=6 calibration",
        },
    ).with_digest()
    bundle = verify_bundle(build_bundle(bundle_manifest, payloads))
    if any(
        entry.toolchain_digest != bundle.manifest.toolchain_digest
        for entry in reproducer_lock.entries_by_level.values()
    ):
        raise _fail("R33 bundle toolchain is not registry-bound")
    issuances: dict[ReproductionLevel, ReproductionIssuance] = {}
    for level in (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    ):
        issuance = run_and_issue_reproduction(
            bundle=bundle,
            route_subject=route_subject,
            problem_manifest_digest=manifest_digest,
            policy=loaded.acceptance_policy,
            registry=loaded.validator_registry,
            entry=reproducer_lock.entries_by_level[level],
            output_directory=output_root / role / level.value,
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
            raise _fail(f"authoritative {role} {level.value} replay failed")
        issuances[level] = issuance
    build = issuances[ReproductionLevel.BUILD_REPRODUCTION]
    if build.stdout != b"" or build.stderr != b"":
        raise _fail(f"{role} flattened Lean reproduction was not silent")
    result = issuances[ReproductionLevel.RESULT_VERIFICATION]
    if result.stderr != b"":
        raise _fail(f"{role} offline result verifier emitted stderr")
    report = _canonical_line(
        result.stdout, label=f"offline R33 {role} result report"
    )
    if (
        report.get("accepted") is not True
        or report.get("route_role") != role
        or report.get("route_subject_digest") != route_subject.digest
    ):
        raise _fail(f"offline R33 result verifier rejected the {role} capsule")
    return bundle, MappingProxyType(issuances)


def _closure_record(
    *,
    claim: Claim,
    dependency: DependencyClosure,
    route: ClosureRouteSubject,
    validations: tuple[ValidationRecord, ...],
    coverage_artifact_digest: str | None,
    audit: AuditRecord,
    reproductions: tuple[ReproductionRecord, ...],
    timestamp: str,
) -> ClosureRecord:
    regular = tuple(
        record.digest
        for record in validations
        if record.artifact_digest != coverage_artifact_digest
    )
    coverage = tuple(
        record.digest
        for record in validations
        if record.artifact_digest == coverage_artifact_digest
    )
    if coverage_artifact_digest is None and coverage:
        raise _fail("leaf closure unexpectedly has coverage records")
    if coverage_artifact_digest is not None and not coverage:
        raise _fail("root closure omits coverage validation records")
    return ClosureRecord(
        claim_digest=claim.claim_digest,
        logical_scope=claim.logical_scope,
        acceptance_policy_digest=route.acceptance_policy_digest,
        derived_status=ClaimStatus.PROVED,
        supporting_edge_digest=route.supporting_edge_digest,
        dependency_closure_digest=dependency.digest,
        closure_validator_digest=route.closure_validator_digest,
        validation_record_digests=regular,
        coverage_validation_record_digests=coverage,
        audit_record_digests=(audit.digest,),
        reproduction_record_digests=tuple(
            record.digest for record in reproductions
        ),
        timestamp=timestamp,
    ).with_digest()


def _dossier(
    *,
    campaign: CampaignSpec,
    loaded: LoadedProblemPackage,
    claims: Mapping[str, Claim],
    routes: Mapping[str, RouteEvidence],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    timestamp: str,
) -> CampaignDossier:
    levels = (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    )
    root_route = routes["root"]
    root = ClaimAssessment(
        claim_digest=claims["root"].claim_digest,
        logical_scope=claims["root"].logical_scope,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        status=ClaimStatus.PROVED,
        trust_classification=TrustClassification.EXTERNAL_CHECKED,
        audit_status=AuditStatus.AUDITED,
        reproduction_levels=levels,
        eligible_closure_digest=root_route.closure.digest,
        stale=False,
    )
    descendants = tuple(
        ClaimAssessment(
            claim_digest=claims[role].claim_digest,
            logical_scope=claims[role].logical_scope,
            acceptance_policy_digest=loaded.acceptance_policy.digest,
            status=ClaimStatus.PROVED,
            trust_classification=TrustClassification.EXTERNAL_CHECKED,
            audit_status=AuditStatus.AUDITED,
            reproduction_levels=levels,
            eligible_closure_digest=routes[role].closure.digest,
            stale=False,
        )
        for role in ("lower", "upper")
    )
    return CampaignDossier(
        campaign_spec_digest=campaign.digest,
        problem_version=loaded.manifest.version,
        root=root,
        accepted_descendants=descendants,
        reportable_descendant_digests=tuple(
            assessment.claim_digest for assessment in descendants
        ),
        outcome=CampaignOutcome.PROVED,
        remaining_frontier=(),
        blockers=(),
        resource_usage={
            "attempts": 4,
            "validator_stages": sum(
                len(item.stage_runs) for item in validation_executions
            ),
            "validator_workflows": len(validation_executions),
            "reproduction_runs": 6,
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
    """Copy one complete untrusted attempt transcript into the durable trace."""

    indexed_attempt = workspace.ledger.get_attempt(run.attempt.attempt_id).record
    attempt_payload = canonical_json_bytes(run.attempt.to_dict())
    if (
        indexed_attempt.canonical_bytes != attempt_payload
        or workspace.storage.get_bytes(indexed_attempt.envelope_digest)
        != attempt_payload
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
        "events": [],
        "execution": {},
        "records": {},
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

    channels = {
        "stdout": (run.quarantined_stdout_digest, run.execution.stdout),
        "stderr": (run.quarantined_stderr_digest, run.execution.stderr),
    }
    for channel, (blob_digest, payload) in channels.items():
        if (
            sha256_digest(payload) != blob_digest
            or workspace.storage.get_quarantined(blob_digest) != payload
        ):
            raise _fail(f"{label} {channel} differs from its quarantine bytes")
        blob_label = f"runtime:{label}:execution:{channel}"
        blobs.append((blob_label, payload))
        index["execution"][channel] = {
            "blob_label": blob_label,
            "digest": blob_digest,
        }
    output_items: list[dict[str, Any]] = []
    for output_index, blob_digest in enumerate(run.quarantined_output_digests):
        payload = workspace.storage.get_quarantined(blob_digest)
        if sha256_digest(payload) != blob_digest:
            raise _fail(f"{label} output differs from its quarantine identity")
        blob_label = f"runtime:{label}:execution:output:{output_index:02d}"
        blobs.append((blob_label, payload))
        output_items.append(
            {"blob_label": blob_label, "digest": blob_digest}
        )
    index["execution"].update(
        {
            "cache_hit": run.cache_hit,
            "exit_code": run.execution.exit_code,
            "exit_status": run.execution.exit_status,
            "outputs": output_items,
            "terminal_event_digest": run.terminal_event.digest,
        }
    )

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


def _discovery_trace_blobs(
    workspace: RuntimeWorkspace,
    discoveries: Mapping[str, DiscoveryEvidence],
) -> tuple[list[tuple[str, bytes]], bytes]:
    """Bind discovery provenance without treating it as reproduction authority.

    Result capsules deliberately replay submitted evidence and its authoritative
    validation receipts, not the untrusted process that happened to find it.
    This durable-only index preserves that process for campaign provenance.
    """

    if set(discoveries) != {"lower", "upper"}:
        raise _fail("durable R33 discovery trace must contain both boundary roles")
    blobs: list[tuple[str, bytes]] = []
    attempts: dict[str, Any] = {}
    imports: dict[str, Any] = {}
    for role in ("lower", "upper"):
        discovery = discoveries[role]
        discovery_blobs, discovery_index = _runtime_attempt_trace_blobs(
            workspace,
            label=f"{role}:discovery",
            run=discovery.run,
            expected_event_types=("started", "succeeded", "candidate_imported"),
        )
        checker_blobs, checker_index = _runtime_attempt_trace_blobs(
            workspace,
            label=f"{role}:checker",
            run=discovery.checker_run,
            expected_event_types=("started", "succeeded"),
        )
        blobs.extend(discovery_blobs)
        blobs.extend(checker_blobs)
        attempts[role] = {
            "checker": checker_index,
            "discovery": discovery_index,
        }

        imported = discovery.imported
        artifact = imported.artifact
        artifact_envelope = canonical_json_bytes(artifact.to_dict())
        artifact_record = workspace.ledger.get_record(
            imported.artifact_record_digest
        )
        if (
            imported.artifact_record_digest != artifact.artifact_digest
            or imported.payload_digest != artifact.payload_digest
            or imported.payload_digest != sha256_digest(discovery.payload)
            or artifact_record.content_id != artifact.artifact_digest
            or artifact_record.envelope_digest != imported.artifact_envelope_digest
            or artifact_record.canonical_bytes != artifact_envelope
            or workspace.storage.get_bytes(artifact.payload_digest)
            != discovery.payload
            or workspace.storage.get_quarantined(
                imported.quarantined_payload_digest
            )
            != discovery.payload
            or workspace.storage.get_quarantined(
                imported.quarantined_envelope_digest
            )
            != artifact_envelope
        ):
            raise _fail(f"{role} candidate import promotion transcript differs")
        state = workspace.derive_attempt_state(discovery.run.attempt.attempt_id)
        if state.imported_artifact_digests != (artifact.artifact_digest,):
            raise _fail(f"{role} import state does not name its exact Artifact")
        import_events = tuple(
            item
            for item in workspace.ledger.events(discovery.run.attempt.attempt_id)
            if item.event_type == "candidate_imported"
        )
        if len(import_events) != 1:
            raise _fail(f"{role} candidate import event is not unique")
        receipt = canonical_json_bytes(
            {
                "artifact_digest": artifact.artifact_digest,
                "artifact_envelope_digest": imported.artifact_envelope_digest,
                "artifact_record_digest": imported.artifact_record_digest,
                "discovery_attempt_id": discovery.run.attempt.attempt_id,
                "import_event_digest": import_events[0].event_id,
                "payload_digest": imported.payload_digest,
                "quarantined_envelope_digest": (
                    imported.quarantined_envelope_digest
                ),
                "quarantined_payload_digest": imported.quarantined_payload_digest,
                "schema_version": 1,
            }
        )
        receipt_label = f"runtime:{role}:candidate_import:receipt"
        envelope_label = f"runtime:{role}:candidate_import:artifact_envelope"
        payload_label = f"runtime:{role}:candidate_import:payload"
        blobs.extend(
            (
                (receipt_label, receipt),
                (envelope_label, artifact_envelope),
                (payload_label, discovery.payload),
            )
        )
        imports[role] = {
            "artifact_envelope_label": envelope_label,
            "payload_label": payload_label,
            "receipt_digest": sha256_digest(receipt),
            "receipt_label": receipt_label,
        }
    index = canonical_json_bytes(
        {
            "attempts": attempts,
            "candidate_imports": imports,
            "proof_authority": False,
            "replayed_by_result_capsule": False,
            "schema_version": 1,
        }
    )
    return blobs, index


def _persist_campaign_trace(
    *,
    runtime_root: Path,
    loaded: LoadedProblemPackage,
    policy_preflight: PolicyComparisonRecord,
    campaign: CampaignSpec,
    activation: CampaignActivationRecord,
    artifacts: Mapping[str, Artifact],
    artifact_payloads: Mapping[str, bytes],
    discoveries: Mapping[str, DiscoveryEvidence],
    claims: Mapping[str, Claim],
    claim_results: Mapping[str, ClaimResultIdentity],
    routes: Mapping[str, RouteEvidence],
    validation_executions: tuple[ArtifactValidationEvidence, ...],
    validation_snapshot: ValidationExecutionSnapshot,
    dossier: CampaignDossier,
    lean: LeanBuildEvidence,
    model_result: ExecutionResult,
    sanity: SanityEvidence,
    timestamp: str,
) -> PersistedWorkspaceEvidence:
    if loaded.approval is None:
        raise _fail("durable R33 trace cannot omit semantic approval")
    record_specs: list[tuple[str, Any]] = [
        ("problem_manifest", loaded.manifest),
        ("semantic_approval", loaded.approval),
        ("acceptance_policy", loaded.acceptance_policy),
        ("validator_registry", loaded.validator_registry),
        ("policy_preflight", policy_preflight),
        ("campaign", campaign),
        ("campaign_activation", activation),
    ]
    record_specs.extend(
        (f"artifact:{role}", artifact)
        for role, artifact in sorted(artifacts.items())
    )
    record_specs.extend(
        (f"claim:{role}", claim) for role, claim in sorted(claims.items())
    )
    for role, route in sorted(routes.items()):
        record_specs.extend(
            (
                (f"edge:{role}", route.edge),
                (f"dependency:{role}", route.dependency),
                (f"route_subject:{role}", route.route_subject),
                (f"audit:{role}", route.audit),
                (f"bundle_manifest:{role}", route.bundle.manifest),
            )
        )
        record_specs.extend(
            (f"reproduction:{role}:{record.level.value}", record)
            for record in route.reproductions
        )
        record_specs.extend(
            (f"reproduction_execution:{role}:{receipt.level.value}", receipt)
            for receipt in route.reproduction_executions
        )
        record_specs.append((f"closure:{role}", route.closure))
    unique_validations = {
        item.validation.digest: item.validation
        for item in validation_executions
    }
    record_specs.extend(
        (f"validation:{index:02d}", record)
        for index, record in enumerate(
            sorted(unique_validations.values(), key=lambda item: item.digest)
        )
    )
    for digest in sorted(
        {
            receipt.command_spec_digest
            for execution in validation_executions
            for receipt in execution.receipts
        }
    ):
        record_specs.append(
            (
                f"validator_command:{digest[7:19]}",
                validation_snapshot.command_spec(digest),
            )
        )
    for digest in sorted(
        {
            receipt.workflow_spec_digest
            for execution in validation_executions
            for receipt in execution.receipts
        }
    ):
        record_specs.append(
            (
                f"validator_workflow:{digest[7:19]}",
                validation_snapshot.workflow(digest),
            )
        )
    record_specs.extend(
        (
            f"validator_execution:{validation_index:02d}:{stage_index:02d}",
            receipt,
        )
        for validation_index, execution in enumerate(validation_executions)
        for stage_index, receipt in enumerate(execution.receipts)
    )

    blobs: list[tuple[str, bytes]] = [
        (f"artifact_payload:{role}", artifact_payloads[role])
        for role in sorted(artifacts)
    ]
    blobs.extend(
        (
            f"claim_result:{role}",
            canonical_json_bytes(result.to_dict()),
        )
        for role, result in sorted(claim_results.items())
    )
    blobs.extend(
        (
            ("campaign_dossier", canonical_json_bytes(dossier.to_dict())),
            ("lean_build_log", lean.build_log),
            ("lean_verification_output", lean.verification_output),
            ("model_stdout", model_result.stdout),
            ("model_stderr", model_result.stderr),
            ("sanity_stdout", sanity.execution.stdout),
            ("sanity_stderr", sanity.execution.stderr),
            ("sanity_execution_result", sanity.result_envelope),
        )
    )
    for role, route in sorted(routes.items()):
        blobs.append((f"reproduction_bundle:{role}", route.bundle.archive_bytes))
        for level, issuance in sorted(
            route.bundle_runs.items(), key=lambda item: item[0].value
        ):
            prefix = f"reproduction:{role}:{level.value}"
            blobs.extend(
                (
                    (f"{prefix}:log", issuance.log_bytes),
                    (f"{prefix}:stdout", issuance.stdout),
                    (f"{prefix}:stderr", issuance.stderr),
                    (f"{prefix}:environment", issuance.environment_bytes),
                    (f"{prefix}:executable", issuance.executable_bytes),
                    (
                        f"{prefix}:output_manifest",
                        canonical_reproduction_output_manifest(
                            issuance.output_items
                        ),
                    ),
                )
            )

    with RuntimeWorkspace(runtime_root) as workspace:
        discovery_blobs, discovery_index = _discovery_trace_blobs(
            workspace, discoveries
        )
    blobs.extend(discovery_blobs)
    blobs.append(("runtime:attempt_trace_index", discovery_index))

    record_refs: list[CampaignTraceRecordRef] = []
    blob_refs: list[CampaignTraceBlobRef] = []
    with RuntimeWorkspace(runtime_root) as workspace:
        seen_records: set[str] = set()
        for label, record in record_specs:
            identity = workspace.persist_typed_record(record)
            if identity in seen_records:
                continue
            seen_records.add(identity)
            indexed = workspace.ledger.get_record(identity)
            record_refs.append(
                CampaignTraceRecordRef(
                    label=label,
                    kind=indexed.kind,
                    record_id=identity,
                    envelope_digest=indexed.envelope_digest,
                )
            )
        seen_blob_labels: set[str] = set()
        for label, payload in blobs:
            if label in seen_blob_labels:
                raise _fail(f"duplicate durable R33 blob label {label!r}")
            seen_blob_labels.add(label)
            blob_refs.append(
                CampaignTraceBlobRef(
                    label=label, digest=workspace.storage.put_bytes(payload)
                )
            )
        trace = CampaignTraceIndex(
            campaign_spec_digest=campaign.digest,
            semantic_approval_digest=loaded.approval.digest,
            record_refs=tuple(record_refs),
            blob_refs=tuple(blob_refs),
            created_at=timestamp,
        ).with_digest()
        if workspace.persist_typed_record(trace) != trace.digest:
            raise _fail("R33 campaign trace index identity mismatch")
        workspace.validate_integrity()
        workspace.rebuild_derived_indexes()
        workspace.validate_integrity()

    evidence = PersistedWorkspaceEvidence(runtime_root, trace)
    evidence.reverify()
    with RuntimeWorkspace(runtime_root) as reopened:
        copied_discovery_blobs, reopened_discovery_index = _discovery_trace_blobs(
            reopened, discoveries
        )
        for label, payload in copied_discovery_blobs:
            if reopened.storage.get_bytes(evidence.blob(label).digest) != payload:
                raise _fail(f"reopened R33 discovery trace differs: {label}")
        if reopened.storage.get_bytes(
            evidence.blob("runtime:attempt_trace_index").digest
        ) != reopened_discovery_index:
            raise _fail("reopened R33 discovery attempt index differs")
        for role, route in routes.items():
            if reopened.storage.get_bytes(
                evidence.blob(f"claim_result:{role}").digest
            ) != canonical_json_bytes(claim_results[role].to_dict()):
                raise _fail(f"reopened R33 {role} claim result differs")
            if reopened.load_typed_record(
                route.closure.digest, expected_type=ClosureRecord
            ) != route.closure:
                raise _fail(f"reopened R33 {role} closure differs")
            if verify_bundle(
                reopened.storage.get_bytes(
                    evidence.blob(f"reproduction_bundle:{role}").digest
                )
            ) != route.bundle:
                raise _fail(f"reopened R33 {role} bundle differs")
    return evidence


def run_ramsey_r33_campaign(
    package_root: Path | str,
    workspace_root: Path | str,
    *,
    approval: Mapping[str, Any] | SemanticLockApproval,
    lean_executable: Path | str | None = None,
) -> RamseyR33CampaignResult:
    """Run one explicitly approved, locked R33 calibration campaign offline."""

    # This ordering is an activation boundary.  Neither directory creation nor
    # RuntimeWorkspace construction may happen until exact locks and approval
    # have both passed.
    lock_failures = check_outputs(ROOT)
    if lock_failures:
        raise _fail(
            "R33 package lock preflight failed before approval loading: "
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
        raise _fail("R33 active policy failed exact activation preflight")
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
    fixed_payloads = resolve_locked_component_payloads(
        validators.components, ROOT
    )
    lean_path = resolve_pinned_lean(
        package_path / "lean-toolchain", supplied=lean_executable
    )
    executor = _executor(package_path, lean_path)
    lean_digest, version_output = _probe_lean(
        executor, lean_path, loaded.acceptance_policy.lean_version
    )
    model_result = _run_model(package_path, executor)
    sanity = _run_sanity(package_path, executor)
    lean = _build_and_audit_lean(
        package_root=package_path,
        loaded=loaded,
        executor=executor,
        lean_path=lean_path,
        lean_digest=lean_digest,
        version_output=version_output,
    )

    root_scope = _scope("root")
    lower_scope = _scope("lower")
    upper_scope = _scope("upper")
    statement_payloads = {
        "root_statement": (package_path / "statement.md").read_bytes(),
        "lower_statement": (package_path / "claims" / "k5_lower.md").read_bytes(),
        "upper_statement": (package_path / "claims" / "k6_upper.md").read_bytes(),
        "assembly": (package_path / "claims" / "assembly.md").read_bytes(),
    }
    scope_by_role = {
        "root_statement": root_scope,
        "lower_statement": lower_scope,
        "upper_statement": upper_scope,
        "assembly": root_scope,
    }
    kind_by_role = {
        "root_statement": STATEMENT_KIND,
        "lower_statement": STATEMENT_KIND,
        "upper_statement": STATEMENT_KIND,
        "assembly": ASSEMBLY_KIND,
    }
    formal_artifacts: dict[str, Artifact] = {}
    for role in ("root_statement", "lower_statement", "upper_statement", "assembly"):
        lean_provenance = _lean_provenance(loaded, lean, role)
        formal_artifacts[role] = _make_artifact(
            payload=statement_payloads[role],
            kind=kind_by_role[role],
            scope=scope_by_role[role],
            loaded=loaded,
            producer_attempt="semantic-lock",
            provenance={
                "approval_digest": loaded.approval.digest,
                "model_exit_code": model_result.exit_code,
                "sanity_report_digest": sha256_digest(sanity.execution.stdout),
                "semantic_fingerprint": loaded.semantic_fingerprint,
                "semantic_role": role,
                "lean_validation": lean_provenance,
            },
            media_type="text/markdown",
        )
    claims = {
        "root": Claim(
            problem_version=loaded.manifest.version,
            kind="RootConjecture",
            statement_artifact_digest=formal_artifacts[
                "root_statement"
            ].artifact_digest,
            logical_scope=root_scope,
        ).with_digest(),
        "lower": Claim(
            problem_version=loaded.manifest.version,
            kind="BoundaryLemma",
            statement_artifact_digest=formal_artifacts[
                "lower_statement"
            ].artifact_digest,
            logical_scope=lower_scope,
        ).with_digest(),
        "upper": Claim(
            problem_version=loaded.manifest.version,
            kind="BoundaryLemma",
            statement_artifact_digest=formal_artifacts[
                "upper_statement"
            ].artifact_digest,
            logical_scope=upper_scope,
        ).with_digest(),
    }
    campaign = _campaign_spec(loaded, claims["root"])
    manifest_digest = sha256_digest(
        canonical_json_bytes(loaded.manifest.to_dict())
    )
    registry = {
        entry.capability: entry
        for entry in loaded.validator_registry.validator_entries
    }
    required_registry = {
        *ARTIFACT_CAPABILITIES,
        CLOSURE_CAPABILITY,
        AUDIT_CAPABILITY,
    }
    if required_registry - set(registry):
        raise _fail("R33 registry omits an exact campaign capability")

    workspace_path = Path(workspace_root)
    workspace_path.mkdir(parents=True, exist_ok=False)
    runtime_root = workspace_path / "runtime"
    with RuntimeWorkspace(
        runtime_root, timestamp_factory=lambda: timestamp
    ) as workspace:
        for role, artifact in formal_artifacts.items():
            if workspace.storage.put_bytes(
                statement_payloads[role]
            ) != artifact.payload_digest:
                raise _fail(f"{role} payload CAS identity mismatch")
        prerequisites = (
            loaded.approval,
            loaded.manifest,
            loaded.acceptance_policy,
            loaded.validator_registry,
            policy_preflight,
            *formal_artifacts.values(),
            *claims.values(),
            campaign,
        )
        for prerequisite in prerequisites:
            workspace.persist_typed_record(prerequisite)
        activation = workspace.activate_campaign(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=manifest_digest,
            semantic_approval_digest=loaded.approval.digest,
            policy_comparison_digest=policy_preflight.digest,
            activated_at=timestamp,
        )
        workspace.validate_integrity()
        lower_discovery = _run_discovery_pair(
            workspace=workspace,
            activation=activation,
            campaign=campaign,
            loaded=loaded,
            claim=claims["lower"],
            role="lower",
            producer=package_path / "discover_lower.py",
            checker=package_path / "verify_independent.py",
            artifact_kind=ASSIGNMENT_KIND,
            scope=lower_scope,
            executor=executor,
            registry=registry,
            timestamp=timestamp,
        )
        upper_discovery = _run_discovery_pair(
            workspace=workspace,
            activation=activation,
            campaign=campaign,
            loaded=loaded,
            claim=claims["upper"],
            role="upper",
            producer=package_path / "discover_upper.py",
            checker=package_path / "verify_independent.py",
            artifact_kind=REFUTATION_KIND,
            scope=upper_scope,
            executor=executor,
            registry=registry,
            timestamp=timestamp,
        )
    discoveries = {
        "lower": lower_discovery,
        "upper": upper_discovery,
    }
    evidence_artifacts = {
        "assignment": lower_discovery.imported.artifact,
        "refutation": upper_discovery.imported.artifact,
    }
    coverage_obligation, coverage_certificate, coverage_payload, coverage_composite = (
        _coverage_composite()
    )
    coverage_artifact = _make_artifact(
        payload=coverage_composite,
        kind=COVERAGE_KIND,
        scope=root_scope,
        loaded=loaded,
        producer_attempt="coverage-construction",
        parent_artifact_digests=(
            formal_artifacts["lower_statement"].artifact_digest,
            formal_artifacts["upper_statement"].artifact_digest,
        ),
        provenance={
            "certificate_digest": sha256_digest(
                canonical_json_bytes(coverage_certificate.to_dict())
            ),
            "obligation_digest": sha256_digest(
                canonical_json_bytes(coverage_obligation.to_dict())
            ),
            "semantic_fingerprint": loaded.semantic_fingerprint,
        },
        media_type="application/json",
    )
    with RuntimeWorkspace(runtime_root) as workspace:
        if workspace.storage.put_bytes(coverage_composite) != (
            coverage_artifact.payload_digest
        ):
            raise _fail("coverage composite CAS identity mismatch")
        workspace.persist_typed_record(coverage_artifact)
        workspace.validate_integrity()

    artifacts = {
        **formal_artifacts,
        **evidence_artifacts,
        "coverage": coverage_artifact,
    }
    artifact_payloads = {
        **statement_payloads,
        "assignment": lower_discovery.payload,
        "refutation": upper_discovery.payload,
        "coverage": coverage_composite,
    }
    edges = {
        "lower": EvidenceEdge(
            kind="verified_by",
            parent_claim_digest=claims["lower"].claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(
                evidence_artifacts["assignment"].artifact_digest,
            ),
        ).with_digest(),
        "upper": EvidenceEdge(
            kind="verified_by",
            parent_claim_digest=claims["upper"].claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(
                evidence_artifacts["refutation"].artifact_digest,
            ),
        ).with_digest(),
    }
    edges["root"] = EvidenceEdge(
        kind="decomposes_into",
        parent_claim_digest=claims["root"].claim_digest,
        child_claim_digests=(
            claims["lower"].claim_digest,
            claims["upper"].claim_digest,
        ),
        evidence_artifact_digests=(),
        assembly_artifact_digest=formal_artifacts["assembly"].artifact_digest,
        coverage_obligation_digest=coverage_artifact.artifact_digest,
    ).with_digest()
    claim_graph = ClaimGraph(tuple(claims.values()), tuple(edges.values()))
    dependencies = {
        role: claim_graph.dependency_closure(
            root_claim_digest=claims[role].claim_digest,
            selected_edges={claims[role].claim_digest: edges[role].edge_digest},
        )
        for role in ("lower", "upper")
    }
    routes_subject = {
        role: recompute_leaf_route_subject(
            claims[role],
            edges[role],
            dependencies[role],
            ClaimStatus.PROVED,
            loaded,
        )
        for role in ("lower", "upper")
    }
    validation_executions, validation_snapshot = _validate_artifacts(
        runtime_root=runtime_root,
        activation=activation,
        loaded=loaded,
        artifacts=artifacts,
        payloads=artifact_payloads,
        claims=claims,
        validators=validators,
        fixed_payloads=fixed_payloads,
        lean=lean,
        executor=executor,
        timestamp=timestamp,
        manifest_digest=manifest_digest,
    )
    all_validation_records = tuple(
        execution.validation for execution in validation_executions
    )
    artifact_by_digest = {
        artifact.artifact_digest: artifact for artifact in artifacts.values()
    }
    route_evidence: dict[str, RouteEvidence] = {}
    all_reproduction_issuances: list[ReproductionIssuance] = []

    for role in ("lower", "upper"):
        validations = _selected_validations(
            dependency=dependencies[role],
            artifact_by_digest=artifact_by_digest,
            all_records=all_validation_records,
            loaded=loaded,
            snapshot=validation_snapshot,
            manifest_digest=manifest_digest,
        )
        audit = _make_audit(
            dependency=dependencies[role],
            loaded=loaded,
            lean=lean,
            registry=registry,
            executor=executor,
            timestamp=timestamp,
        )
        bundle, bundle_runs = _build_and_run_route_bundle(
            role=role,
            package_root=package_path,
            loaded=loaded,
            reproducer_lock=reproducer_lock,
            route_subject=routes_subject[role],
            claim=claims[role],
            edge=edges[role],
            dependency=dependencies[role],
            claims=claims,
            edges=edges,
            dependencies=dependencies,
            artifacts=artifacts,
            artifact_payloads=artifact_payloads,
            validations=validations,
            validation_executions=validation_executions,
            validation_snapshot=validation_snapshot,
            audit=audit,
            policy_preflight=policy_preflight,
            activation=activation,
            campaign=campaign,
            coverage_obligation=coverage_obligation,
            coverage_certificate=coverage_certificate,
            coverage_payload=coverage_payload,
            coverage_composite=coverage_composite,
            prior_routes={},
            validators=validators,
            fixed_payloads=fixed_payloads,
            executor=executor,
            runtime_root=runtime_root,
            output_root=workspace_path / "reproduction-output",
            timestamp=timestamp,
        )
        issuances = tuple(
            bundle_runs[level]
            for level in (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            )
        )
        all_reproduction_issuances.extend(issuances)
        reproductions = tuple(item.reproduction_record for item in issuances)
        receipts = tuple(item.execution_record for item in issuances)
        closure = _closure_record(
            claim=claims[role],
            dependency=dependencies[role],
            route=routes_subject[role],
            validations=validations,
            coverage_artifact_digest=None,
            audit=audit,
            reproductions=reproductions,
            timestamp=timestamp,
        )
        route_evidence[role] = RouteEvidence(
            role,
            claims[role],
            edges[role],
            dependencies[role],
            routes_subject[role],
            validations,
            audit,
            bundle,
            bundle_runs,
            reproductions,
            receipts,
            closure,
        )

    dependencies["root"] = claim_graph.dependency_closure(
        root_claim_digest=claims["root"].claim_digest,
        selected_edges={claims["root"].claim_digest: edges["root"].edge_digest},
        child_closure_digests={
            claims[role].claim_digest: route_evidence[role].closure.digest
            for role in ("lower", "upper")
        },
    )
    routes_subject["root"] = _route_subject(
        claims["root"], edges["root"], dependencies["root"], loaded
    )
    root_validations = _selected_validations(
        dependency=dependencies["root"],
        artifact_by_digest=artifact_by_digest,
        all_records=all_validation_records,
        loaded=loaded,
        snapshot=validation_snapshot,
        manifest_digest=manifest_digest,
    )
    root_audit = _make_audit(
        dependency=dependencies["root"],
        loaded=loaded,
        lean=lean,
        registry=registry,
        executor=executor,
        timestamp=timestamp,
    )
    root_bundle, root_bundle_runs = _build_and_run_route_bundle(
        role="root",
        package_root=package_path,
        loaded=loaded,
        reproducer_lock=reproducer_lock,
        route_subject=routes_subject["root"],
        claim=claims["root"],
        edge=edges["root"],
        dependency=dependencies["root"],
        claims=claims,
        edges=edges,
        dependencies=dependencies,
        artifacts=artifacts,
        artifact_payloads=artifact_payloads,
        validations=root_validations,
        validation_executions=validation_executions,
        validation_snapshot=validation_snapshot,
        audit=root_audit,
        policy_preflight=policy_preflight,
        activation=activation,
        campaign=campaign,
        coverage_obligation=coverage_obligation,
        coverage_certificate=coverage_certificate,
        coverage_payload=coverage_payload,
        coverage_composite=coverage_composite,
        prior_routes=route_evidence,
        validators=validators,
        fixed_payloads=fixed_payloads,
        executor=executor,
        runtime_root=runtime_root,
        output_root=workspace_path / "reproduction-output",
        timestamp=timestamp,
    )
    root_issuances = tuple(
        root_bundle_runs[level]
        for level in (
            ReproductionLevel.RESULT_VERIFICATION,
            ReproductionLevel.BUILD_REPRODUCTION,
        )
    )
    all_reproduction_issuances.extend(root_issuances)
    root_reproductions = tuple(
        issuance.reproduction_record for issuance in root_issuances
    )
    root_receipts = tuple(
        issuance.execution_record for issuance in root_issuances
    )
    root_closure = _closure_record(
        claim=claims["root"],
        dependency=dependencies["root"],
        route=routes_subject["root"],
        validations=root_validations,
        coverage_artifact_digest=coverage_artifact.artifact_digest,
        audit=root_audit,
        reproductions=root_reproductions,
        timestamp=timestamp,
    )
    route_evidence["root"] = RouteEvidence(
        "root",
        claims["root"],
        edges["root"],
        dependencies["root"],
        routes_subject["root"],
        root_validations,
        root_audit,
        root_bundle,
        root_bundle_runs,
        root_reproductions,
        root_receipts,
        root_closure,
    )

    reproduction_snapshot = ReproductionExecutionSnapshot.from_issuances(
        tuple(all_reproduction_issuances)
    )
    for route in route_evidence.values():
        require_reproductions(
            route.reproductions,
            route_subject=route.route_subject,
            problem_manifest_digest=manifest_digest,
            bundles={
                level: route.bundle
                for level in (
                    ReproductionLevel.RESULT_VERIFICATION,
                    ReproductionLevel.BUILD_REPRODUCTION,
                )
            },
            policy=loaded.acceptance_policy,
            registry=loaded.validator_registry,
            execution_resolver=reproduction_snapshot,
        )
    unique_validations = {
        record.digest: record
        for route in route_evidence.values()
        for record in route.validations
    }
    repository = ClosureRepository(
        claims=tuple(claims.values()),
        edges=tuple(edges.values()),
        artifacts=tuple(artifacts.values()),
        dependency_closures=tuple(dependencies.values()),
        validations=tuple(unique_validations.values()),
        audits=tuple(route.audit for route in route_evidence.values()),
        reproductions=tuple(
            record
            for route in route_evidence.values()
            for record in route.reproductions
        ),
        closures=tuple(route.closure for route in route_evidence.values()),
        route_subjects=tuple(
            route.route_subject for route in route_evidence.values()
        ),
        reproduction_bundles=tuple(
            route.bundle for route in route_evidence.values()
        ),
        problem_manifest=loaded.manifest,
        problem_manifest_digest=manifest_digest,
        validation_execution_resolver=validation_snapshot,
        reproduction_execution_resolver=reproduction_snapshot,
        policy=loaded.acceptance_policy,
        registry=loaded.validator_registry,
    )
    for role in ("lower", "upper", "root"):
        repository.require_eligible(route_evidence[role].closure)
    status = repository.claim_status(
        claims["root"], root_scope, loaded.acceptance_policy
    )
    if status is not ClaimStatus.PROVED:
        raise _fail(f"R33 campaign derived {status.value}, expected proved")
    claim_results = {
        role: derive_claim_result(route_evidence[role].closure, repository)
        for role in ("lower", "upper", "root")
    }
    dossier = _dossier(
        campaign=campaign,
        loaded=loaded,
        claims=claims,
        routes=route_evidence,
        validation_executions=validation_executions,
        timestamp=timestamp,
    )
    workspace_evidence = _persist_campaign_trace(
        runtime_root=runtime_root,
        loaded=loaded,
        policy_preflight=policy_preflight,
        campaign=campaign,
        activation=activation,
        artifacts=artifacts,
        artifact_payloads=artifact_payloads,
        discoveries=discoveries,
        claims=claims,
        claim_results=claim_results,
        routes=route_evidence,
        validation_executions=validation_executions,
        validation_snapshot=validation_snapshot,
        dossier=dossier,
        lean=lean,
        model_result=model_result,
        sanity=sanity,
        timestamp=timestamp,
    )
    loaded.reverify()
    return RamseyR33CampaignResult(
        package=loaded,
        campaign_spec=campaign,
        campaign_activation=activation,
        statements=MappingProxyType(
            {
                role.removesuffix("_statement"): artifact
                for role, artifact in formal_artifacts.items()
                if role.endswith("_statement")
            }
        ),
        evidence_artifacts=MappingProxyType(evidence_artifacts),
        assembly_artifact=formal_artifacts["assembly"],
        coverage_artifact=coverage_artifact,
        coverage_obligation=coverage_obligation,
        coverage_certificate=coverage_certificate,
        coverage_payload=coverage_payload,
        coverage_composite=coverage_composite,
        discoveries=MappingProxyType(discoveries),
        claims=MappingProxyType(claims),
        claim_results=MappingProxyType(claim_results),
        routes=MappingProxyType(route_evidence),
        validation_executions=validation_executions,
        validation_execution_snapshot=validation_snapshot,
        reproduction_execution_snapshot=reproduction_snapshot,
        repository=repository,
        status=status,
        dossier=dossier,
        lean=lean,
        policy_preflight=policy_preflight,
        workspace_evidence=workspace_evidence,
        sanity=sanity,
    )


def _approval_file(path: Path) -> Mapping[str, Any]:
    return strict_json_object_file(path, label="explicit R33 semantic approval")


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--package", type=Path, default=ROOT / "problems" / PACKAGE_DIRECTORY
    )
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--lean-executable", type=Path)
    args = parser.parse_args(arguments)
    result = run_ramsey_r33_campaign(
        args.package,
        args.workspace,
        approval=_approval_file(args.approval),
        lean_executable=args.lean_executable,
    )
    sys.stdout.buffer.write(
        canonical_json_bytes(
            {
                "claim_digest": result.claims["root"].claim_digest,
                "claim_result_digest": result.claim_results["root"].digest,
                "closure_digest": result.routes["root"].closure.digest,
                "dossier_digest": result.dossier.digest,
                "package": PACKAGE_DIRECTORY,
                "policy_digest": result.package.acceptance_policy.digest,
                "route_bundle_digests": {
                    role: route.bundle.bundle_digest
                    for role, route in sorted(result.routes.items())
                },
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
