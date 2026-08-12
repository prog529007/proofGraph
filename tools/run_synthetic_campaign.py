#!/usr/bin/env python3
"""Run the two Phase-1 synthetic campaigns through the real ProofGraph stack.

This is benchmark orchestration, not domain-neutral core code.  Normal CLI use
requires an explicit, digest-valid semantic approval for every selected
package.  The harness never creates an approval; it persists the exact supplied
record so the durable campaign can resolve its approval reference on reopen.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
from datetime import datetime
import json
import os
from pathlib import Path
import platform
import re
import stat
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
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_bundle,
    current_platform_constraints,
    verify_bundle,
)
from proofgraph.canonical import (  # noqa: E402
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.closure import ClosureRepository  # noqa: E402
from proofgraph.errors import ClosureError, IntegrityError, PolicyError, SchemaError  # noqa: E402
from proofgraph.executor import LocalExecutor  # noqa: E402
from proofgraph.graph import ClaimGraph, DependencyClosure  # noqa: E402
from proofgraph.interfaces import ExecutionRequest, ExecutionResult  # noqa: E402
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
    CampaignTraceBlobRef,
    CampaignTraceIndex,
    CampaignTraceRecordRef,
    CampaignSpec,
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
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorExecutionRecord,
    ValidatorInputBinding,
    ValidatorResultChannel,
    ValidatorStorageClass,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)
from proofgraph.policy import (  # noqa: E402
    require_artifact_validations,
    require_lean_artifact_verifier_output,
    require_policy_at_least_as_strong,
    require_reproductions,
    resolve_required_validators,
)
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
from tools.lock_synthetic_packages import (  # noqa: E402
    AUDIT_CAPABILITY,
    CLOSURE_CAPABILITY,
    LOCK_INTERFACE_VERSION,
    PACKAGE_DEFINITIONS,
    REPRODUCTION_LOCK_TYPE,
    VALIDATOR_LOCK_TYPE,
    check_outputs,
)


FIXED_TIMESTAMP = "2026-08-11T12:00:00Z"
SEMANTIC_CAPABILITY = "synthetic.semantic_triangle.external"
CANDIDATE_CAPABILITY = "synthetic.candidate.external"
LEAN_CAPABILITY = "synthetic.claim.lean_kernel"

LEAN_ARTIFACT_VALIDATOR_COMMAND_SPEC = {
    "argv": [
        "python3",
        "lean_artifact_validator.py",
        "artifact.json",
        "payload.bin",
        "Spec.lean",
        "build-output.bin",
        "context.json",
    ],
    "memory_bytes": 268_435_456,
    "network_policy": "disabled",
    "process_limit": 1,
    "schema_version": 1,
    "timeout_seconds": 10,
}


def _execution_timestamp(approval: SemanticLockApproval) -> str:
    """Choose the deterministic campaign time without predating approval."""

    def instant(value: str) -> datetime:
        return datetime.fromisoformat(value.removesuffix("Z") + "+00:00")

    return max((FIXED_TIMESTAMP, approval.approved_at), key=instant)


class SyntheticCampaignError(IntegrityError):
    """A synthetic campaign could not close under its exact frozen inputs."""


@dataclass(frozen=True, slots=True)
class SyntheticDefinition:
    directory: str
    problem_id: str
    generator: Path
    checker: Path
    evidence_kind: str
    expected_status: ClaimStatus
    expected_model_exit: int
    expected_theorem_type: str
    reproduction_source: Path
    lean_audit_wrapper: Path
    lean_artifact_validator: Path


@dataclass(frozen=True, slots=True)
class LeanBuildEvidence:
    result_status: AuditStatus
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
class LeanArtifactValidationEvidence:
    artifact_role: str
    artifact_digest: str
    execution: ExecutionResult
    context_bytes: bytes
    inline_result: str


@dataclass(frozen=True, slots=True)
class AuthoritativeValidationEvidence:
    validation: ValidationRecord
    receipts: tuple[ValidatorExecutionRecord, ...]
    stage_runs: tuple[ValidatorStageRun, ...]


@dataclass(frozen=True, slots=True)
class PersistedWorkspaceEvidence:
    """Reopenable inventory of the durable Phase-1 campaign trace."""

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
            raise SyntheticCampaignError(
                f"persisted workspace has {len(matches)} records labeled {label!r}"
            )
        return matches[0]

    def blob(self, label: str) -> CampaignTraceBlobRef:
        matches = tuple(item for item in self.blobs if item.label == label)
        if len(matches) != 1:
            raise SyntheticCampaignError(
                f"persisted workspace has {len(matches)} blobs labeled {label!r}"
            )
        return matches[0]

    def reverify(self) -> "PersistedWorkspaceEvidence":
        """Reopen the workspace and recheck every recorded identity and blob."""

        with RuntimeWorkspace(self.runtime_root) as workspace:
            workspace.validate_integrity()
            observed_index = workspace.load_typed_record(
                self.trace_index.digest, expected_type=CampaignTraceIndex
            )
            if observed_index != self.trace_index:
                raise SyntheticCampaignError("persisted campaign trace index drifted")
            for expected in self.records:
                observed = workspace.ledger.get_record(expected.record_id)
                if (
                    observed.kind != expected.kind
                    or observed.envelope_digest != expected.envelope_digest
                    or workspace.storage.get_bytes(observed.envelope_digest)
                    != observed.canonical_bytes
                ):
                    raise SyntheticCampaignError(
                        f"persisted record drifted: {expected.label}"
                    )
            for expected in self.blobs:
                payload = workspace.storage.get_bytes(expected.digest)
                if sha256_digest(payload) != expected.digest:
                    raise SyntheticCampaignError(
                        f"persisted blob drifted: {expected.label}"
                    )
        return self


@dataclass(frozen=True, slots=True)
class SyntheticCampaignResult:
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
    audit: AuditRecord
    bundle: VerifiedReproductionBundle
    bundle_runs: Mapping[ReproductionLevel, ReproductionIssuance]
    reproductions: tuple[ReproductionRecord, ...]
    reproduction_executions: tuple[ReproductionExecutionRecord, ...]
    reproduction_execution_snapshot: ReproductionExecutionSnapshot
    closure: ClosureRecord
    repository: ClosureRepository
    status: ClaimStatus
    lean: LeanBuildEvidence
    checker_path: Path
    candidate_payload: bytes
    policy_preflight: PolicyComparisonRecord
    workspace_evidence: PersistedWorkspaceEvidence
    sanity: SanityEvidence
    lean_artifact_validations: tuple[LeanArtifactValidationEvidence, ...]
    validation_executions: tuple[AuthoritativeValidationEvidence, ...]
    validation_execution_snapshot: ValidationExecutionSnapshot

    def repository_with_closure(self, closure: ClosureRecord) -> ClosureRepository:
        """Return the same immutable evidence snapshot with one test mutation."""

        return replace(self.repository, closures=(closure,))


def _strict_json_bytes(payload: bytes, *, label: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise SyntheticCampaignError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite JSON constant {value}")
            ),
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise SyntheticCampaignError(f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise SyntheticCampaignError(f"{label}: expected a JSON object")
    if canonical_json_bytes(value) != payload:
        raise SyntheticCampaignError(f"{label}: JSON is not canonical")
    return value


def _strict_json_file(path: Path) -> dict[str, Any]:
    return _strict_json_bytes(path.read_bytes(), label=str(path))


def _definition(package_root: Path, loaded: LoadedProblemPackage) -> SyntheticDefinition:
    matches = tuple(
        definition
        for definition in PACKAGE_DEFINITIONS
        if definition.problem_id == loaded.manifest.id
        and definition.directory == package_root.name
    )
    if len(matches) != 1:
        raise SyntheticCampaignError("package is not one frozen synthetic definition")
    source = matches[0]
    if source.directory == "synthetic_true":
        status = ClaimStatus.PROVED
        model_exit = 0
        theorem_type = "ProofGraphSynthetic.True.Target"
    elif source.directory == "synthetic_false":
        status = ClaimStatus.DISPROVED
        model_exit = 1
        theorem_type = "¬ProofGraphSynthetic.False.Target"
    else:
        raise SyntheticCampaignError("unknown synthetic outcome definition")
    definition = SyntheticDefinition(
        directory=source.directory,
        problem_id=source.problem_id,
        generator=ROOT / source.generator_path,
        checker=ROOT / source.checker_path,
        evidence_kind=source.evidence_artifact_kind,
        expected_status=status,
        expected_model_exit=model_exit,
        expected_theorem_type=theorem_type,
        reproduction_source=(
            ROOT
            / "problems"
            / source.directory
            / "reproduction"
            / "Verification.lean"
        ),
        lean_audit_wrapper=package_root / "reproduction" / "Audit.lean",
        lean_artifact_validator=package_root / "lean_artifact_validator.py",
    )
    declared_spec = package_root / str(loaded.manifest.models["lean"])
    if definition.reproduction_source.read_bytes() != declared_spec.read_bytes():
        raise SyntheticCampaignError(
            "offline Verification.lean must be byte-identical to the semantic-lock Spec"
        )
    return definition


def _load_approval(path: Path) -> Mapping[str, Any]:
    return _strict_json_file(path)


def _resolve_lean_executable(lean_executable: Path | None) -> Path:
    toolchain = (ROOT / "lean-toolchain").read_text(encoding="utf-8").strip()
    encoded = toolchain.replace("/", "--").replace(":", "---")
    configured_elan_home = os.environ.get("ELAN_HOME")
    elan_home = (
        Path(configured_elan_home).expanduser()
        if configured_elan_home is not None
        else Path.home() / ".elan"
    )
    pinned = elan_home / "toolchains" / encoded / "bin" / "lean"
    try:
        pinned_resolved = pinned.resolve(strict=True)
    except OSError as exc:
        raise SyntheticCampaignError("the pinned elan Lean executable is unavailable") from exc
    candidate = pinned if lean_executable is None else lean_executable
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise SyntheticCampaignError("Lean executable does not resolve") from exc
    if resolved != pinned_resolved:
        raise SyntheticCampaignError(
            "Lean executable is not the exact repository-pinned elan toolchain path"
        )
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise SyntheticCampaignError("Lean executable is not an executable file")
    return resolved


def _executor(package_root: Path, lean_executable: Path) -> LocalExecutor:
    return LocalExecutor(
        additional_read_paths=(package_root,),
        executable_overrides={"lean": lean_executable},
    )


def _execution_request(
    *,
    root: Path,
    command: tuple[str, ...],
    process_limit: int = 1,
    memory_bytes: int = 8_589_934_592,
    timeout_seconds: float = 30,
    environment: Mapping[str, str] | None = None,
) -> ExecutionRequest:
    work = root / "work"
    output = root / "output"
    work.mkdir(parents=True)
    output.mkdir()
    return ExecutionRequest(
        attempt_id=f"direct-{sha256_digest(canonical_json_bytes(command))[7:23]}",
        node_spec_digest=sha256_digest(canonical_json_bytes(command)),
        command=command,
        input_paths=(),
        output_directory=output,
        working_directory=work,
        environment={} if environment is None else environment,
        timeout_seconds=timeout_seconds,
        memory_bytes=memory_bytes,
        process_limit=process_limit,
        network_policy="disabled",
    )


def _check_lean_toolchain(
    executor: LocalExecutor, lean_executable: Path, policy_version: str
) -> tuple[str, str]:
    with tempfile.TemporaryDirectory(prefix="proofgraph-lean-version-") as directory:
        request = _execution_request(
            root=Path(directory), command=("lean", "--version")
        )
        result = executor.execute(request)
    if result.exit_status != "succeeded" or result.exit_code != 0:
        raise SyntheticCampaignError(
            f"pinned Lean version probe failed: {result.stderr.decode(errors='replace')}"
        )
    output = (result.stdout + result.stderr).decode("utf-8", errors="strict").strip()
    if f"version {policy_version}" not in output:
        raise SyntheticCampaignError(
            f"Lean version probe does not match policy {policy_version!r}: {output!r}"
        )
    return sha256_digest(lean_executable.read_bytes()), output


def _topological_lean_sources(source_root: Path) -> tuple[Path, ...]:
    sources = tuple(sorted(source_root.rglob("*.lean")))
    by_module = {
        source.relative_to(source_root).with_suffix("").as_posix().replace("/", "."): source
        for source in sources
    }
    dependencies: dict[Path, tuple[Path, ...]] = {}
    for source in sources:
        imported: list[Path] = []
        for line in source.read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"import\s+([A-Za-z0-9_.]+)", line.strip())
            if match and match.group(1) in by_module:
                imported.append(by_module[match.group(1)])
        dependencies[source] = tuple(imported)

    ordered: list[Path] = []
    permanent: set[Path] = set()
    active: set[Path] = set()

    def visit(source: Path) -> None:
        if source in permanent:
            return
        if source in active:
            raise SyntheticCampaignError("Lean package source imports are cyclic")
        active.add(source)
        for dependency in dependencies[source]:
            visit(dependency)
        active.remove(source)
        permanent.add(source)
        ordered.append(source)

    for source in sources:
        visit(source)
    return tuple(ordered)


def _build_and_audit_lean(
    *,
    package_root: Path,
    loaded: LoadedProblemPackage,
    definition: SyntheticDefinition,
    executor: LocalExecutor,
    lean_executable: Path,
    lean_executable_digest: str,
    version_output: str,
) -> tuple[Any, LeanBuildEvidence]:
    source_root = package_root / "lean"
    expected_digests = {
        source.relative_to(source_root).as_posix(): sha256_digest(source.read_bytes())
        for source in sorted(source_root.rglob("*.lean"))
    }
    logs: list[bytes] = []
    with tempfile.TemporaryDirectory(prefix="proofgraph-lean-build-") as directory:
        build_root = Path(directory)
        outputs = build_root / "olean"
        outputs.mkdir()
        for index, source in enumerate(_topological_lean_sources(source_root)):
            relative = source.relative_to(source_root)
            target = outputs / relative.with_suffix(".olean")
            target.parent.mkdir(parents=True, exist_ok=True)
            request_root = build_root / f"request-{index:02d}"
            request = _execution_request(
                root=request_root,
                command=(
                    "lean",
                    "-j",
                    "1",
                    "-o",
                    str(target),
                    "-R",
                    str(source_root),
                    str(source),
                ),
                environment={"LEAN_PATH": str(outputs)},
            )
            # The OLean tree is the sole writable tree and is also readable by
            # later direct invocations.  Replace the generic request output.
            request = replace(
                request,
                input_paths=(source_root,),
                output_directory=outputs,
                working_directory=source_root,
            )
            result = executor.execute(request)
            logs.extend((result.stdout, result.stderr))
            if result.exit_status != "succeeded" or result.exit_code != 0:
                raise SyntheticCampaignError(
                    f"direct Lean build failed for {relative.as_posix()}: "
                    + result.stderr.decode("utf-8", errors="replace")
                )
        build_log = b"".join(logs)
    with tempfile.TemporaryDirectory(prefix="proofgraph-lean-spec-replay-") as directory:
        replay_root = Path(directory)
        build_request = _execution_request(
            root=replay_root / "build",
            command=("lean", "-j", "1", "-o", "../output/Spec.olean", "Spec.lean"),
            environment={"LEAN_NUM_THREADS": "1"},
        )
        (build_request.working_directory / "Spec.lean").write_bytes(
            definition.reproduction_source.read_bytes()
        )
        compiled = executor.execute(build_request)
        compiled_path = build_request.output_directory / "Spec.olean"
        if (
            compiled.exit_status != "succeeded"
            or compiled.exit_code != 0
            or compiled.stdout != b""
            or compiled.stderr != b""
            or not compiled_path.is_file()
        ):
            raise SyntheticCampaignError(
                "exact direct Spec compilation failed or emitted diagnostics"
            )
        audit_request = _execution_request(
            root=replay_root / "audit",
            command=("lean", "-j", "1", "Audit.lean"),
            environment={"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."},
        )
        (audit_request.working_directory / "Spec.olean").write_bytes(
            compiled_path.read_bytes()
        )
        (audit_request.working_directory / "Audit.lean").write_bytes(
            definition.lean_audit_wrapper.read_bytes()
        )
        replay = executor.execute(audit_request)
    if (
        replay.exit_status != "succeeded"
        or replay.exit_code != 0
        or replay.stderr != b""
    ):
        raise SyntheticCampaignError(
            "trusted Lean audit wrapper failed or wrote unexpected stderr"
        )
    theorem = str(loaded.manifest.formal_target["theorem"])
    audit_result = audit_lean_sources(
        source_root=source_root,
        expected_source_digests=expected_digests,
        theorem_names=(theorem,),
        build_log=replay.stdout,
        policy=loaded.acceptance_policy,
        expected_theorem_types={theorem: definition.expected_theorem_type},
    )
    if audit_result.status is not AuditStatus.AUDITED:
        raise SyntheticCampaignError(f"Lean audit failed: {audit_result.findings!r}")
    return audit_result, LeanBuildEvidence(
        result_status=audit_result.status,
        build_log=build_log,
        verification_output=replay.stdout,
        source_digests=expected_digests,
        executable_path=lean_executable,
        executable_digest=lean_executable_digest,
        version_output=version_output,
    )


def _lean_artifact_provenance(
    *,
    loaded: LoadedProblemPackage,
    definition: SyntheticDefinition,
    lean: LeanBuildEvidence,
) -> Mapping[str, Any]:
    """Return the exact pre-artifact Lean evidence binding."""

    spec_path = loaded.package_root / str(loaded.manifest.models["lean"])
    theorem_name = str(loaded.manifest.formal_target["theorem"])
    return {
        "schema_version": 1,
        "locked_spec_digest": sha256_digest(spec_path.read_bytes()),
        "theorem_name": theorem_name,
        "theorem_type": definition.expected_theorem_type,
        "build_output_digest": sha256_digest(lean.verification_output),
        "command_digest": sha256_digest(
            canonical_json_bytes(LEAN_ARTIFACT_VALIDATOR_COMMAND_SPEC)
        ),
    }


def _run_lean_artifact_validator(
    *,
    artifact_role: str,
    artifact: Artifact,
    payload: bytes,
    loaded: LoadedProblemPackage,
    definition: SyntheticDefinition,
    lean: LeanBuildEvidence,
    validator_entry: Any,
    executor: LocalExecutor,
) -> LeanArtifactValidationEvidence:
    """Run the pinned validator over exact artifact, Spec, and build bytes."""

    if artifact_role not in {"statement", "candidate"}:
        raise SyntheticCampaignError("unsupported Lean artifact validation role")
    if artifact.provenance.get("semantic_fingerprint") != loaded.semantic_fingerprint:
        raise SyntheticCampaignError("artifact lacks the live semantic fingerprint")
    if artifact_role == "statement":
        statement_declaration = str(
            loaded.manifest.source["statement_snapshot"]
        )
        statement_inventory = tuple(
            entry
            for entry in loaded.inventory
            if entry.path == statement_declaration
            and "source.statement_snapshot" in entry.roles
        )
        if len(statement_inventory) != 1:
            raise SyntheticCampaignError(
                "loaded package inventory does not uniquely identify the statement"
            )
        expected_payload_digest = statement_inventory[0].digest
        if sha256_digest(payload) != expected_payload_digest:
            raise SyntheticCampaignError(
                "statement bytes differ from the loaded package inventory"
            )
    else:
        expected_payload_digest = artifact.payload_digest
    spec_path = loaded.package_root / str(loaded.manifest.models["lean"])
    lean_provenance = artifact.provenance.get("lean_validation")
    if not isinstance(lean_provenance, Mapping):
        raise SyntheticCampaignError("artifact lacks exact Lean provenance")
    context = {
        "schema_version": 1,
        "artifact_role": artifact_role,
        "expected_artifact_kind": artifact.kind,
        "expected_payload_digest": expected_payload_digest,
        "expected_payload_value": 8 if artifact_role == "candidate" else None,
        "semantic_fingerprint": loaded.semantic_fingerprint,
        "validator_digest": validator_entry.validator_digest,
        "validator_implementation_digest": validator_entry.implementation_digest,
        "toolchain_digest": validator_entry.toolchain_digest,
        "policy_digest": loaded.acceptance_policy.digest,
        "locked_spec_digest": lean_provenance["locked_spec_digest"],
        "theorem_name": lean_provenance["theorem_name"],
        "theorem_type": lean_provenance["theorem_type"],
        "build_output_digest": lean_provenance["build_output_digest"],
        "command_digest": lean_provenance["command_digest"],
    }
    context_bytes = canonical_json_bytes(context)
    artifact_bytes = canonical_json_bytes(artifact.to_dict())
    with tempfile.TemporaryDirectory(
        prefix=f"proofgraph-lean-artifact-{artifact_role}-"
    ) as directory:
        request_root = Path(directory)
        request = _execution_request(
            root=request_root,
            command=(
                "python3",
                str(definition.lean_artifact_validator),
                "artifact.json",
                "payload.bin",
                "Spec.lean",
                "build-output.bin",
                "context.json",
            ),
            process_limit=1,
            memory_bytes=268_435_456,
            timeout_seconds=10,
        )
        exact_inputs = {
            "artifact.json": artifact_bytes,
            "payload.bin": payload,
            "Spec.lean": spec_path.read_bytes(),
            "build-output.bin": lean.verification_output,
            "context.json": context_bytes,
        }
        for name, content in exact_inputs.items():
            (request.working_directory / name).write_bytes(content)
        execution = executor.execute(request)
    if execution.exit_status != "succeeded" or execution.exit_code != 0:
        raise SyntheticCampaignError(
            f"pinned Lean artifact validator rejected {artifact_role}: "
            + execution.stderr.decode("utf-8", errors="replace")
        )
    if execution.stderr != b"" or not execution.stdout.endswith(b"\n"):
        raise SyntheticCampaignError("Lean artifact validator transport is not exact")
    inline_bytes = execution.stdout[:-1]
    if not inline_bytes or b"\n" in inline_bytes:
        raise SyntheticCampaignError("Lean artifact validator emitted multiple records")
    output = _strict_json_bytes(
        inline_bytes, label=f"Lean artifact validator {artifact_role} output"
    )
    if execution.stdout != canonical_json_bytes(output) + b"\n":
        raise SyntheticCampaignError("Lean artifact validator stdout is not canonical")
    inline_result = inline_bytes.decode("utf-8", errors="strict")
    require_lean_artifact_verifier_output(
        inline_result,
        artifact=artifact,
        entry=validator_entry,
        policy=loaded.acceptance_policy,
    )
    return LeanArtifactValidationEvidence(
        artifact_role=artifact_role,
        artifact_digest=artifact.artifact_digest,
        execution=execution,
        context_bytes=context_bytes,
        inline_result=inline_result,
    )


def _lean_artifact_context_bytes(
    *,
    artifact_role: str,
    artifact: Artifact,
    payload: bytes,
    loaded: LoadedProblemPackage,
    lean: LeanBuildEvidence,
    validator_entry: Any,
) -> bytes:
    """Build the exact dynamic context consumed by the pinned Lean binder."""

    if artifact_role not in {"statement", "candidate"}:
        raise SyntheticCampaignError("unsupported Lean artifact validation role")
    if artifact.provenance.get("semantic_fingerprint") != loaded.semantic_fingerprint:
        raise SyntheticCampaignError("artifact lacks the live semantic fingerprint")
    if artifact_role == "statement":
        declaration = str(loaded.manifest.source["statement_snapshot"])
        matches = tuple(
            entry
            for entry in loaded.inventory
            if entry.path == declaration and "source.statement_snapshot" in entry.roles
        )
        if len(matches) != 1 or sha256_digest(payload) != matches[0].digest:
            raise SyntheticCampaignError(
                "statement bytes differ from the loaded package inventory"
            )
        expected_payload_digest = matches[0].digest
    else:
        expected_payload_digest = artifact.payload_digest
    lean_provenance = artifact.provenance.get("lean_validation")
    if not isinstance(lean_provenance, Mapping):
        raise SyntheticCampaignError("artifact lacks exact Lean provenance")
    return canonical_json_bytes(
        {
            "schema_version": 1,
            "artifact_role": artifact_role,
            "expected_artifact_kind": artifact.kind,
            "expected_payload_digest": expected_payload_digest,
            "expected_payload_value": 8 if artifact_role == "candidate" else None,
            "semantic_fingerprint": loaded.semantic_fingerprint,
            "validator_digest": validator_entry.validator_digest,
            "validator_implementation_digest": validator_entry.implementation_digest,
            "toolchain_digest": validator_entry.toolchain_digest,
            "policy_digest": loaded.acceptance_policy.digest,
            "locked_spec_digest": lean_provenance["locked_spec_digest"],
            "theorem_name": lean_provenance["theorem_name"],
            "theorem_type": lean_provenance["theorem_type"],
            "build_output_digest": lean_provenance["build_output_digest"],
            "command_digest": lean_provenance["command_digest"],
        }
    )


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
        problem_features={"synthetic": True, "parameter_count": 1},
        problem_feature_extractor_digest=sha256_digest(b"synthetic-features-v1"),
        claim_features={"root": True, "expected": claim.kind},
        claim_feature_extractor_digest=sha256_digest(b"synthetic-claim-features-v1"),
        representation_ids=("bounded-natural-json-v1",),
        strategy_id=strategy,
        scheduler_policy_digest=sha256_digest(b"synthetic-fixed-scheduler-v1"),
        candidate_action_digests=(action_digest,),
        selected_action_digest=action_digest,
        selection_probability=1.0,
        budget_state_before={"attempts_remaining": 1},
        budget_state_after={"attempts_remaining": 0},
        tool_and_model_versions={"python": platform.python_version(), "network": "disabled"},
        validator_digest=validator_digest,
        random_seed=random_seed,
        diagnostic_class="none",
        diagnostic_classifier_digest=sha256_digest(b"synthetic-diagnostic-v1"),
        coverage_delta={"root": 1},
        reused_artifacts=(),
        human_interventions=(),
        token_cost=0,
        compute_cost=0.0,
        peak_memory_bytes=0,
    )


def _run_model(
    definition: SyntheticDefinition,
    package_root: Path,
    executor: LocalExecutor,
) -> ExecutionResult:
    with tempfile.TemporaryDirectory(prefix="proofgraph-model-") as directory:
        request = _execution_request(
            root=Path(directory),
            command=("python3", str(package_root / "executable_model.py")),
            memory_bytes=268_435_456,
            timeout_seconds=10,
        )
        request = replace(request, input_paths=(package_root,))
        result = executor.execute(request)
    expected_status = "succeeded" if definition.expected_model_exit == 0 else "failed"
    if result.exit_code != definition.expected_model_exit or result.exit_status != expected_status:
        raise SyntheticCampaignError("executable semantic model disagrees with package outcome")
    return result


def _canonical_line_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if not payload.endswith(b"\n"):
        raise SyntheticCampaignError(f"{label}: missing canonical line terminator")
    value = _strict_json_bytes(payload[:-1], label=label)
    if canonical_json_bytes(value) + b"\n" != payload:
        raise SyntheticCampaignError(f"{label}: output is not one canonical JSON line")
    return value


def _run_sanity(
    definition: SyntheticDefinition,
    package_root: Path,
    executor: LocalExecutor,
) -> SanityEvidence:
    suite_path = package_root / "sanity" / "examples.json"
    suite_payload = suite_path.read_bytes()
    with tempfile.TemporaryDirectory(prefix="proofgraph-sanity-") as directory:
        request = _execution_request(
            root=Path(directory),
            command=(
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
    if result.exit_status != "succeeded" or result.exit_code != 0:
        raise SyntheticCampaignError("executable semantic sanity suite failed")
    report = _canonical_line_object(result.stdout, label="sanity report")
    expected_keys = {
        "all_passed",
        "cases",
        "predicate",
        "schema_version",
        "suite_digest",
    }
    predicate = (
        "certificate_semantics"
        if definition.expected_status is ClaimStatus.PROVED
        else "is_counterexample"
    )
    if (
        set(report) != expected_keys
        or report["schema_version"] != 1
        or type(report["schema_version"]) is not int
        or report["all_passed"] is not True
        or report["predicate"] != predicate
        or report["suite_digest"] != sha256_digest(suite_payload)
        or result.stderr != b""
    ):
        raise SyntheticCampaignError("sanity report has invalid bindings")
    suite = json.loads(suite_payload.decode("utf-8", errors="strict"))
    expected_cases = [
        {
            "expected": expected,
            "index": index,
            "observed": expected,
            "passed": True,
            "polarity": polarity,
            "value": case["value"],
        }
        for polarity, expected in (("positive", True), ("negative", False))
        for index, case in enumerate(suite[polarity])
    ]
    if report["cases"] != expected_cases:
        raise SyntheticCampaignError("sanity report does not cover exact frozen polarities")
    result_envelope = canonical_json_bytes(
        {
            "exit_code": result.exit_code,
            "exit_status": result.exit_status,
            "schema_version": 1,
            "stderr_digest": sha256_digest(result.stderr),
            "stdout_digest": sha256_digest(result.stdout),
            "suite_digest": sha256_digest(suite_payload),
        }
    )
    return SanityEvidence(
        execution=result,
        report=report,
        result_envelope=result_envelope,
    )


def _scope(loaded: LoadedProblemPackage) -> ScopeRef:
    payload = {
        "parameters": loaded.manifest.parameters,
        "semantic_fingerprint": loaded.semantic_fingerprint,
    }
    return ScopeRef(
        domain_pack_and_version="synthetic@1",
        normalized_scope_digest=sha256_digest(canonical_json_bytes(payload)),
        scope_payload=payload,
    )


def _campaign_spec(loaded: LoadedProblemPackage, claim: Claim) -> CampaignSpec:
    return CampaignSpec(
        campaign_id=f"synthetic:{loaded.manifest.id}",
        version="phase1-e2e-v1",
        problem_version=loaded.manifest.version,
        root_claim={"claim_digest": claim.claim_digest},
        knowledge_snapshot={"semantic_fingerprint": loaded.semantic_fingerprint},
        budget={"attempts": 2},
        stop_policy={"on_candidate_checked": True},
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        tool_and_model_policy={"llm": "forbidden", "stochastic": False},
        network_policy={"mode": "forbidden"},
        human_approval_policy={"approval_digest": loaded.approval.digest},
        publication_policy={"release_approval": False},
    ).with_digest()


def _parse_reproduction_lock(
    package_root: Path, loaded: LoadedProblemPackage
) -> tuple[tuple[BundleCommand, ...], Mapping[ReproductionLevel, Any], str]:
    path = package_root / "reproduction_commands.lock.json"
    value = _strict_json_file(path)
    expected_keys = {
        "commands",
        "digest",
        "interface_version",
        "package_id",
        "reproducer_entries",
        "schema_version",
        "type",
    }
    if set(value) != expected_keys:
        raise SyntheticCampaignError("reproduction lock has an inexact schema")
    if (
        value["schema_version"] != 1
        or value["interface_version"] != LOCK_INTERFACE_VERSION
        or value["type"] != REPRODUCTION_LOCK_TYPE
        or value["package_id"] != loaded.manifest.id
        or value["digest"] != record_digest(value)
    ):
        raise SyntheticCampaignError("reproduction lock identity/binding is invalid")
    commands = tuple(BundleCommand.from_dict(item) for item in value["commands"])
    if tuple(command.level for command in commands) != (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    ):
        raise SyntheticCampaignError("reproduction lock has wrong command levels")
    locked_entries = []
    for raw in value["reproducer_entries"]:
        item = dict(raw)
        implementation_paths = item.pop("implementation_paths")
        toolchain_paths = item.pop("toolchain_paths")
        if not implementation_paths or not toolchain_paths:
            raise SyntheticCampaignError("reproducer dependency closure is empty")
        locked_entries.append(item)
    if locked_entries != [entry.to_dict() for entry in loaded.validator_registry.reproducer_entries]:
        raise SyntheticCampaignError("reproduction lock differs from validator registry")
    by_level = {entry.level: entry for entry in loaded.validator_registry.reproducer_entries}
    if set(by_level) != {
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    }:
        raise SyntheticCampaignError("registry does not pin both reproduction levels")
    toolchains = {entry.toolchain_digest for entry in by_level.values()}
    if len(toolchains) != 1:
        raise SyntheticCampaignError("shared capsule lacks one composite toolchain digest")
    for command in commands:
        if command.command_digest not in by_level[command.level].allowed_command_digests:
            raise SyntheticCampaignError("locked command is not registry-allowed")
    return commands, by_level, next(iter(toolchains))


def _parse_validator_lock(
    package_root: Path, loaded: LoadedProblemPackage
) -> tuple[
    Mapping[str, ValidatorCommandSpec],
    Mapping[str, ValidatorWorkflowSpec],
]:
    """Strictly resolve executable artifact workflows from the package lock."""

    value = _strict_json_file(package_root / "validator_implementations.lock.json")
    expected_keys = {
        "command_specs",
        "components",
        "digest",
        "interface_version",
        "package_id",
        "schema_version",
        "type",
        "validator_entries",
        "workflow_specs",
    }
    if set(value) != expected_keys or (
        value["schema_version"] != 1
        or value["interface_version"] != LOCK_INTERFACE_VERSION
        or value["type"] != VALIDATOR_LOCK_TYPE
        or value["package_id"] != loaded.manifest.id
        or value["digest"] != record_digest(value)
    ):
        raise SyntheticCampaignError("validator implementation lock is not exact")
    locked_entries = []
    for raw in value["validator_entries"]:
        item = dict(raw)
        implementation_paths = item.pop("implementation_paths")
        toolchain_paths = item.pop("toolchain_paths")
        if not implementation_paths or not toolchain_paths:
            raise SyntheticCampaignError("validator dependency closure is empty")
        locked_entries.append(item)
    if locked_entries != [
        entry.to_dict() for entry in loaded.validator_registry.validator_entries
    ]:
        raise SyntheticCampaignError("validator lock differs from live registry")
    command_specs = tuple(
        ValidatorCommandSpec.from_dict(item) for item in value["command_specs"]
    )
    workflows = tuple(
        ValidatorWorkflowSpec.from_dict(item) for item in value["workflow_specs"]
    )
    command_by_digest = {item.digest: item for item in command_specs}
    workflow_by_digest = {item.digest: item for item in workflows}
    if len(command_by_digest) != len(command_specs) or len(workflow_by_digest) != len(
        workflows
    ):
        raise SyntheticCampaignError("validator lock repeats a command or workflow")
    artifact_capabilities = {SEMANTIC_CAPABILITY, CANDIDATE_CAPABILITY, LEAN_CAPABILITY}
    entries = {
        entry.capability: entry
        for entry in loaded.validator_registry.validator_entries
        if entry.capability in artifact_capabilities
    }
    if set(entries) != artifact_capabilities or len(workflows) != len(entries):
        raise SyntheticCampaignError("validator lock has incomplete artifact workflows")
    referenced_commands: set[str] = set()
    workflow_by_capability: dict[str, ValidatorWorkflowSpec] = {}
    for capability, entry in entries.items():
        workflow = workflow_by_digest.get(entry.implementation_digest)
        if workflow is None or (
            workflow.validator_digest != entry.validator_digest
            or workflow.toolchain_digest != entry.toolchain_digest
        ):
            raise SyntheticCampaignError(
                f"validator workflow binding differs for {capability}"
            )
        if any(
            digest not in command_by_digest
            for digest in workflow.command_spec_digests
        ):
            raise SyntheticCampaignError("validator workflow names an unknown command")
        referenced_commands.update(workflow.command_spec_digests)
        workflow_by_capability[capability] = workflow
    if referenced_commands != set(command_by_digest):
        raise SyntheticCampaignError("validator command lock contains an orphan stage")
    return command_by_digest, workflow_by_capability


def _validator_fixed_payloads(
    *,
    package_root: Path,
    loaded: LoadedProblemPackage,
    definition: SyntheticDefinition,
) -> Mapping[str, bytes]:
    paths = (
        ROOT / "tools" / "validate_synthetic_artifact.py",
        definition.checker,
        package_root / str(loaded.manifest.source["statement_snapshot"]),
        package_root / str(loaded.manifest.models["executable"]),
        package_root / "sanity" / "examples.json",
        definition.lean_artifact_validator,
        definition.lean_audit_wrapper,
        package_root / str(loaded.manifest.models["lean"]),
    )
    result: dict[str, bytes] = {}
    for path in paths:
        payload = path.read_bytes()
        digest = sha256_digest(payload)
        prior = result.get(digest)
        if prior is not None and prior != payload:
            raise SyntheticCampaignError("validator fixed-input digest collision")
        result[digest] = payload
    return result


def _upstream_channel_digest(
    run: ValidatorStageRun,
    spec: ValidatorCommandSpec,
    channel: ValidatorUpstreamChannel,
) -> str:
    if channel is ValidatorUpstreamChannel.STDOUT:
        return run.attempt_run.quarantined_stdout_digest
    if channel is ValidatorUpstreamChannel.STDERR:
        return run.attempt_run.quarantined_stderr_digest
    if spec.result_channel is ValidatorResultChannel.STDOUT:
        return run.attempt_run.quarantined_stdout_digest
    if spec.result_channel is ValidatorResultChannel.STDERR:
        return run.attempt_run.quarantined_stderr_digest
    if len(run.attempt_run.quarantined_output_digests) != 1:
        raise SyntheticCampaignError("upstream result channel is not unique")
    return run.attempt_run.quarantined_output_digests[0]


def _execute_artifact_validation(
    *,
    workspace: RuntimeWorkspace,
    activation: CampaignActivationRecord,
    loaded: LoadedProblemPackage,
    definition: SyntheticDefinition,
    claim: Claim,
    artifact_role: str,
    artifact: Artifact,
    artifact_payload: bytes,
    capability: str,
    workflow: ValidatorWorkflowSpec,
    command_specs: Mapping[str, ValidatorCommandSpec],
    fixed_payloads: Mapping[str, bytes],
    lean: LeanBuildEvidence,
    executor: LocalExecutor,
    execution_timestamp: str,
) -> tuple[AuthoritativeValidationEvidence, LeanArtifactValidationEvidence | None]:
    """Execute a frozen workflow and let RuntimeWorkspace mint its record."""

    entry = next(
        item
        for item in loaded.validator_registry.validator_entries
        if item.capability == capability
    )
    context_bytes: bytes | None = None
    if capability == LEAN_CAPABILITY:
        context_bytes = _lean_artifact_context_bytes(
            artifact_role=artifact_role,
            artifact=artifact,
            payload=artifact_payload,
            loaded=loaded,
            lean=lean,
            validator_entry=entry,
        )
        workspace.storage.put_bytes(context_bytes)
    artifact_envelope = canonical_json_bytes(artifact.to_dict())
    artifact_envelope_digest = workspace.storage.put_bytes(artifact_envelope)
    if workspace.storage.put_bytes(artifact_payload) != artifact.payload_digest:
        raise SyntheticCampaignError("validator Artifact payload CAS binding changed")

    runs: list[ValidatorStageRun] = []
    run_by_stage: dict[str, ValidatorStageRun] = {}
    spec_by_stage: dict[str, ValidatorCommandSpec] = {}
    for index, command_digest in enumerate(workflow.command_spec_digests):
        spec = command_specs[command_digest]
        bindings: list[ValidatorInputBinding] = []
        for role in sorted(spec.input_layout):
            if role in spec.fixed_input_digests:
                blob_digest = spec.fixed_input_digests[role]
                payload = fixed_payloads.get(blob_digest)
                if payload is None or workspace.storage.put_bytes(payload) != blob_digest:
                    raise SyntheticCampaignError(
                        f"frozen validator input cannot be resolved: {role}"
                    )
                storage_class = ValidatorStorageClass.ORDINARY
            elif role == "artifact_envelope":
                blob_digest = artifact_envelope_digest
                storage_class = ValidatorStorageClass.ORDINARY
            elif role == "artifact_payload":
                blob_digest = artifact.payload_digest
                storage_class = ValidatorStorageClass.ORDINARY
            elif role == "validator_context" and context_bytes is not None:
                blob_digest = sha256_digest(context_bytes)
                storage_class = ValidatorStorageClass.ORDINARY
            elif role in spec.required_upstream_bindings:
                required = spec.required_upstream_bindings[role]
                source = run_by_stage.get(required.stage)
                source_spec = spec_by_stage.get(required.stage)
                if source is None or source_spec is None:
                    raise SyntheticCampaignError("validator upstream stage is absent")
                blob_digest = _upstream_channel_digest(
                    source, source_spec, required.channel
                )
                storage_class = ValidatorStorageClass.QUARANTINE
            else:
                raise SyntheticCampaignError(
                    f"unsupported dynamic validator input role: {role}"
                )
            bindings.append(
                ValidatorInputBinding(
                    role=role,
                    relative_path=spec.input_layout[role],
                    blob_digest=blob_digest,
                    storage_class=storage_class,
                )
            )
        required_stage_names = {
            item.stage for item in spec.required_upstream_bindings.values()
        }
        upstream_runs = tuple(
            run_by_stage[stage]
            for stage in spec_by_stage
            if stage in required_stage_names
        )
        stage_run = workspace.run_validator_stage(
            attempt_id=(
                f"{definition.directory}-validator-{artifact_role}-"
                f"{capability.rsplit('.', 1)[-1]}-{index:02d}-{spec.stage}"
            ),
            campaign_activation_digest=activation.digest,
            artifact_digest=artifact.artifact_digest,
            capability=capability,
            command_spec_digest=spec.digest,
            input_bindings=tuple(bindings),
            upstream_stage_runs=upstream_runs,
            executor=executor,
            telemetry=_telemetry(
                loaded=loaded,
                claim=claim,
                strategy=f"authoritative-validator:{capability}:{spec.stage}",
                validator_digest=entry.validator_digest,
                action_digest=spec.digest,
                random_seed=index,
            ),
            scheduled_at=execution_timestamp,
        )
        runs.append(stage_run)
        run_by_stage[spec.stage] = stage_run
        spec_by_stage[spec.stage] = spec
    validation, receipts = workspace.execute_validation(
        stage_runs=tuple(runs),
        logical_scope=artifact.logical_scope,
        timestamp=execution_timestamp,
    )
    evidence = AuthoritativeValidationEvidence(
        validation=validation,
        receipts=receipts,
        stage_runs=tuple(runs),
    )
    lean_evidence: LeanArtifactValidationEvidence | None = None
    if capability == LEAN_CAPABILITY:
        final_run = runs[-1].attempt_run.execution
        if not isinstance(validation.result, str) or context_bytes is None:
            raise SyntheticCampaignError("Lean workflow did not derive inline evidence")
        require_lean_artifact_verifier_output(
            validation.result,
            artifact=artifact,
            entry=entry,
            policy=loaded.acceptance_policy,
        )
        lean_evidence = LeanArtifactValidationEvidence(
            artifact_role=artifact_role,
            artifact_digest=artifact.artifact_digest,
            execution=final_run,
            context_bytes=context_bytes,
            inline_result=validation.result,
        )
    return evidence, lean_evidence


def _recompute_route_subject(
    *,
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    derived_status: ClaimStatus,
    loaded: LoadedProblemPackage,
) -> ClosureRouteSubject:
    """Derive the exact pre-closure replay subject from graph semantics.

    The requested status is checked against the edge rule before it is placed
    in the subject.  Thus callers cannot turn proof evidence into a disproof
    (or vice versa) merely by supplying a different status field.
    """

    graph = ClaimGraph((claim,), (edge,))
    observed_dependency = graph.dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    if observed_dependency != dependency:
        raise SyntheticCampaignError(
            "route dependency closure does not match the exact selected edge"
        )
    structural = graph.structural_closure(
        claim_digest=claim.claim_digest,
        supporting_edge_digest=edge.edge_digest,
        requested_status=derived_status,
        child_statuses={},
        evidence_valid=True,
        assembly_valid=True,
        coverage_valid=True,
    )
    if not structural.eligible or structural.status is not derived_status:
        detail = "; ".join(structural.reasons) or "route status mismatch"
        raise SyntheticCampaignError(
            "route polarity is not structurally derivable: " + detail
        )
    closure_entries = tuple(
        entry
        for entry in loaded.validator_registry.validator_entries
        if entry.capability == CLOSURE_CAPABILITY
    )
    if len(closure_entries) != 1:
        raise SyntheticCampaignError(
            "validator registry does not pin exactly one closure validator"
        )
    return ClosureRouteSubject(
        problem_manifest_digest=sha256_digest(
            canonical_json_bytes(loaded.manifest.to_dict())
        ),
        claim_digest=claim.claim_digest,
        logical_scope=claim.logical_scope,
        derived_status=derived_status,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        closure_validator_digest=closure_entries[0].validator_digest,
    ).with_digest()


def _build_and_run_bundle(
    *,
    package_root: Path,
    loaded: LoadedProblemPackage,
    definition: SyntheticDefinition,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    statement: Artifact,
    candidate: Artifact,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    validations: tuple[ValidationRecord, ...],
    validation_executions: tuple[AuthoritativeValidationEvidence, ...],
    validation_execution_snapshot: ValidationExecutionSnapshot,
    audit: AuditRecord,
    lean: LeanBuildEvidence,
    lean_artifact_validations: tuple[LeanArtifactValidationEvidence, ...],
    candidate_payload: bytes,
    executor: LocalExecutor,
    runtime_root: Path,
    output_root: Path,
    execution_timestamp: str,
) -> tuple[
    VerifiedReproductionBundle,
    Mapping[ReproductionLevel, ReproductionIssuance],
    Mapping[ReproductionLevel, Any],
]:
    commands, reproducer_by_level, toolchain_digest = _parse_reproduction_lock(
        package_root, loaded
    )
    payloads: dict[str, bytes] = {
        "Verification.lean": definition.reproduction_source.read_bytes(),
        "acceptance-policy.json": canonical_json_bytes(
            loaded.acceptance_policy.to_dict()
        ),
        "artifact-candidate.json": canonical_json_bytes(candidate.to_dict()),
        "artifact-statement.json": canonical_json_bytes(statement.to_dict()),
        "candidate.json": candidate_payload,
        "claim.json": canonical_json_bytes(claim.to_dict()),
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        definition.checker.name: definition.checker.read_bytes(),
        "edge.json": canonical_json_bytes(edge.to_dict()),
        "lean-toolchain": (ROOT / "lean-toolchain").read_bytes(),
        "problem-manifest.json": canonical_json_bytes(loaded.manifest.to_dict()),
        "reproduction_commands.lock.json": (
            package_root / "reproduction_commands.lock.json"
        ).read_bytes(),
        "route-subject.json": canonical_json_bytes(route_subject.to_dict()),
        "statement.md": (
            package_root
            / str(loaded.manifest.source["statement_snapshot"])
        ).read_bytes(),
        "toolchain.lock.json": (package_root / "toolchain.lock.json").read_bytes(),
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
        "verify_result.py": (ROOT / "tools" / "verify_synthetic_result.py").read_bytes(),
    }
    for name in (
        "problem.yaml",
        "acceptance_policy.yaml",
        "validator_registry.yaml",
        "validator_implementations.lock.json",
        "reproduction_commands.lock.json",
        "toolchain.lock.json",
        "executable_model.py",
        "lean_artifact_validator.py",
        "statement.md",
        "counterexample.schema.json",
        "literature.md",
    ):
        payloads[f"referee/package/{name}"] = (package_root / name).read_bytes()
    payloads["referee/package/sanity/examples.json"] = (
        package_root / "sanity" / "examples.json"
    ).read_bytes()
    payloads["referee/package/reproduction/Audit.lean"] = (
        package_root / "reproduction" / "Audit.lean"
    ).read_bytes()
    payloads["referee/package/reproduction/Verification.lean"] = (
        package_root / "reproduction" / "Verification.lean"
    ).read_bytes()
    payloads["referee/repository/lean-toolchain"] = (
        ROOT / "lean-toolchain"
    ).read_bytes()
    payloads[f"referee/package/{definition.generator.name}"] = (
        definition.generator.read_bytes()
    )
    for source in sorted((package_root / "lean").rglob("*.lean")):
        relative = source.relative_to(package_root).as_posix()
        payloads[f"referee/package/{relative}"] = source.read_bytes()
    proof_envelopes: tuple[tuple[str, Any], ...] = (
        ("route-subject.json", route_subject),
        ("artifact-statement.json", statement),
        ("artifact-candidate.json", candidate),
        ("claim.json", claim),
        ("edge.json", edge),
        ("dependency-closure.json", dependency),
        ("audit.json", audit),
        ("external-semantic-approval.json", loaded.approval),
    )
    for path, record in proof_envelopes:
        payloads[f"referee/evidence/{path}"] = canonical_json_bytes(record.to_dict())
    for index, validation in enumerate(validations):
        payloads[f"referee/evidence/validation-{index:02d}.json"] = (
            canonical_json_bytes(validation.to_dict())
        )
    payloads["referee/evidence/lean-build-output.bin"] = lean.verification_output
    payloads["referee/evidence/lean-full-audit-log.bin"] = lean.build_log
    for evidence in lean_artifact_validations:
        prefix = f"referee/evidence/lean-validator-{evidence.artifact_role}"
        payloads[f"{prefix}-context.json"] = evidence.context_bytes
        payloads[f"{prefix}-stdout.json"] = evidence.execution.stdout
        payloads[f"{prefix}-stderr.bin"] = evidence.execution.stderr

    trace_records: dict[str, dict[str, Any]] = {}
    trace_blobs: dict[str, bytes] = {}
    validation_chains: list[dict[str, Any]] = []

    def add_trace_record(kind: str, record_id: str, envelope: bytes) -> None:
        envelope_digest = sha256_digest(envelope)
        path = f"validator-trace/records/{record_id[7:]}.json"
        previous = trace_records.get(record_id)
        value = {
            "envelope_digest": envelope_digest,
            "kind": kind,
            "path": path,
            "record_id": record_id,
        }
        if previous is not None and previous != value:
            raise SyntheticCampaignError("validator trace record identity conflicts")
        trace_records[record_id] = value
        payloads[path] = envelope

    def add_trace_blob(digest: str, payload: bytes) -> None:
        if sha256_digest(payload) != digest:
            raise SyntheticCampaignError("validator trace blob digest differs")
        previous = trace_blobs.get(digest)
        if previous is not None and previous != payload:
            raise SyntheticCampaignError("validator trace blob identity conflicts")
        trace_blobs[digest] = payload
        payloads[f"validator-trace/blobs/{digest[7:]}.bin"] = payload

    with RuntimeWorkspace(runtime_root) as runtime:
        for validation_evidence in validation_executions:
            receipts = validation_evidence.receipts
            if not receipts:
                raise SyntheticCampaignError("validator execution chain is empty")
            validation_chains.append(
                {
                    "artifact_digest": validation_evidence.validation.artifact_digest,
                    "capability": receipts[0].capability,
                    "execution_digests": [item.digest for item in receipts],
                    "validation_record_digest": validation_evidence.validation.digest,
                    "workflow_spec_digest": receipts[0].workflow_spec_digest,
                }
            )
            validation_bytes = canonical_json_bytes(
                validation_evidence.validation.to_dict()
            )
            add_trace_record(
                "ValidationRecord",
                validation_evidence.validation.digest,
                validation_bytes,
            )
            for receipt, stage_run in zip(
                receipts, validation_evidence.stage_runs, strict=True
            ):
                add_trace_record(
                    "ValidatorExecutionRecord",
                    receipt.digest,
                    canonical_json_bytes(receipt.to_dict()),
                )
                command_spec = validation_execution_snapshot.command_spec(
                    receipt.command_spec_digest
                )
                workflow = validation_execution_snapshot.workflow(
                    receipt.workflow_spec_digest
                )
                add_trace_record(
                    "ValidatorCommandSpec",
                    command_spec.digest,
                    canonical_json_bytes(command_spec.to_dict()),
                )
                add_trace_record(
                    "ValidatorWorkflowSpec",
                    workflow.digest,
                    canonical_json_bytes(workflow.to_dict()),
                )
                attempt_index = runtime.ledger.get_attempt(receipt.attempt_id).record
                add_trace_record(
                    attempt_index.kind,
                    attempt_index.record_id,
                    attempt_index.canonical_bytes,
                )
                attempt = type(stage_run.attempt_run.attempt).from_dict(
                    json.loads(attempt_index.canonical_bytes)
                )
                related_ids = (
                    receipt.terminal_event_digest,
                    attempt.node_spec_digest,
                    attempt.configuration_digest,
                    attempt.environment_digest,
                    stage_run.attempt_run.telemetry_record_digest,
                    attempt.campaign_activation_digest,
                    attempt.campaign_spec_digest,
                )
                for record_id in related_ids:
                    indexed = runtime.ledger.get_record(record_id)
                    add_trace_record(
                        indexed.kind,
                        indexed.record_id,
                        indexed.canonical_bytes,
                    )
                for binding in receipt.input_bindings:
                    input_payload = (
                        runtime.storage.get(binding.blob_digest)
                        if binding.storage_class is ValidatorStorageClass.ORDINARY
                        else runtime.storage.get_quarantined(binding.blob_digest)
                    )
                    add_trace_blob(binding.blob_digest, input_payload)
                add_trace_blob(
                    receipt.stdout_digest,
                    stage_run.attempt_run.execution.stdout,
                )
                add_trace_blob(
                    receipt.stderr_digest,
                    stage_run.attempt_run.execution.stderr,
                )
                result_payload = (
                    stage_run.attempt_run.execution.stdout
                    if command_spec.result_channel is ValidatorResultChannel.STDOUT
                    else stage_run.attempt_run.execution.stderr
                    if command_spec.result_channel is ValidatorResultChannel.STDERR
                    else runtime.storage.get_quarantined(receipt.result_blob_digest)
                )
                add_trace_blob(receipt.result_blob_digest, result_payload)
    payloads["validator-trace.json"] = canonical_json_bytes(
        {
            "blobs": [
                {
                    "digest": digest,
                    "path": f"validator-trace/blobs/{digest[7:]}.bin",
                }
                for digest in sorted(trace_blobs)
            ],
            "records": [trace_records[key] for key in sorted(trace_records)],
            "schema_version": 1,
            "validation_chains": sorted(
                validation_chains,
                key=lambda item: item["validation_record_digest"],
            ),
        }
    )
    files = tuple(
        sorted(
            (
                BundleFile.from_bytes(
                    path=path,
                    payload=payload,
                    media_type=(
                        "application/json"
                        if path.endswith(".json")
                        else "text/x-lean"
                        if path.endswith(".lean")
                        else "text/x-python"
                        if path.endswith(".py")
                        else "text/plain"
                    ),
                    executable=False,
                )
                for path, payload in payloads.items()
            ),
            key=lambda item: item.path,
        )
    )
    manifest = ReproductionBundleManifest(
        subject_digest=route_subject.digest,
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        problem_manifest_digest=route_subject.problem_manifest_digest,
        problem_specification_hash=loaded.semantic_fingerprint,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        toolchain_digest=toolchain_digest,
        required_platform=current_platform_constraints(),
        files=files,
        commands=tuple(sorted(commands, key=lambda item: item.command_digest)),
        provenance={
            "approval_digest": loaded.approval.digest,
            "package_reproduction_lock_digest": _strict_json_file(
                package_root / "reproduction_commands.lock.json"
            )["digest"],
            "network": "disabled",
        },
        citation={"citation": loaded.manifest.source["citation"]},
        license={"status": "repository license not declared", "use": "synthetic benchmark"},
    ).with_digest()
    bundle_bytes = build_bundle(manifest, payloads)
    verified = verify_bundle(bundle_bytes)
    if any(entry.toolchain_digest != verified.manifest.toolchain_digest for entry in reproducer_by_level.values()):
        raise SyntheticCampaignError("bundle composite toolchain is not registry-bound")
    issuances: dict[ReproductionLevel, ReproductionIssuance] = {}
    for level in (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    ):
        entry = reproducer_by_level[level]
        issuance = run_and_issue_reproduction(
            bundle=verified,
            route_subject=route_subject,
            problem_manifest_digest=route_subject.problem_manifest_digest,
            policy=loaded.acceptance_policy,
            registry=loaded.validator_registry,
            entry=entry,
            output_directory=output_root / level.value,
            timestamp=execution_timestamp,
            environment=(
                {"LEAN_NUM_THREADS": "1"}
                if level is ReproductionLevel.BUILD_REPRODUCTION
                else None
            ),
            executor=executor,
        )
        if issuance.command not in commands or issuance.execution_record.exit_code != 0:
            raise SyntheticCampaignError(
                f"authoritative offline {level.value} issuance drifted"
            )
        issuances[level] = issuance
    build_run = issuances[ReproductionLevel.BUILD_REPRODUCTION]
    if build_run.stdout != b"" or build_run.stderr != b"":
        raise SyntheticCampaignError(
            "offline exact-Spec build emitted unexpected diagnostic output"
        )
    result_run = issuances[ReproductionLevel.RESULT_VERIFICATION]
    if result_run.stderr != b"" or not result_run.stdout.endswith(b"\n"):
        raise SyntheticCampaignError(
            "offline result capsule did not emit one canonical stdout record"
        )
    checked = json.loads(result_run.stdout[:-1].decode("utf-8", errors="strict"))
    if (
        not isinstance(checked, dict)
        or checked.get("accepted") is not True
        or canonical_json_bytes(checked) + b"\n" != result_run.stdout
    ):
        raise SyntheticCampaignError("offline result capsule did not accept candidate")
    return verified, issuances, reproducer_by_level


def require_bundle_subject(
    bundle: VerifiedReproductionBundle, subject_digest: str
) -> None:
    """Reject a capsule that is not exactly bound to its claimed subject."""

    bundle.reverify()
    if bundle.manifest.subject_digest != subject_digest:
        raise SyntheticCampaignError(
            "reproduction bundle subject does not match the exact closure route"
        )


def require_bundle_binding(
    bundle: VerifiedReproductionBundle,
    *,
    route_subject: ClosureRouteSubject,
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    statement: Artifact,
    candidate: Artifact,
    validations: tuple[ValidationRecord, ...],
    package: LoadedProblemPackage,
) -> None:
    """Recompute route semantics and verify the capsule's exact live bindings."""

    expected_route = _recompute_route_subject(
        claim=claim,
        edge=edge,
        dependency=dependency,
        derived_status=route_subject.derived_status,
        loaded=package,
    )
    if route_subject != expected_route:
        raise SyntheticCampaignError(
            "closure route subject differs from recomputed graph semantics"
        )
    require_bundle_subject(bundle, expected_route.digest)
    manifest = bundle.manifest
    expected = {
        "problem_id": package.manifest.id,
        "problem_version": package.manifest.version,
        "problem_manifest_digest": sha256_digest(
            canonical_json_bytes(package.manifest.to_dict())
        ),
        "problem_specification_hash": package.semantic_fingerprint,
        "acceptance_policy_digest": package.acceptance_policy.digest,
    }
    observed = {name: getattr(manifest, name) for name in expected}
    if observed != expected:
        raise SyntheticCampaignError(
            "reproduction bundle is not bound to the live problem/policy snapshot"
        )
    statement_payload = (
        package.package_root
        / str(package.manifest.source["statement_snapshot"])
    ).read_bytes()
    checker_name = (
        "verify_certificate.py"
        if expected_route.derived_status is ClaimStatus.PROVED
        else "check_witness.py"
    )
    checker_payload = (package.package_root / checker_name).read_bytes()
    locked_spec = (
        package.package_root / str(package.manifest.models["lean"])
    ).read_bytes()
    exact_payloads = {
        "Verification.lean": locked_spec,
        "acceptance-policy.json": canonical_json_bytes(
            package.acceptance_policy.to_dict()
        ),
        "artifact-candidate.json": canonical_json_bytes(candidate.to_dict()),
        "artifact-statement.json": canonical_json_bytes(statement.to_dict()),
        "claim.json": canonical_json_bytes(claim.to_dict()),
        "dependency-closure.json": canonical_json_bytes(dependency.to_dict()),
        "edge.json": canonical_json_bytes(edge.to_dict()),
        checker_name: checker_payload,
        "problem-manifest.json": canonical_json_bytes(
            package.manifest.to_dict()
        ),
        "route-subject.json": canonical_json_bytes(expected_route.to_dict()),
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
            package.validator_registry.to_dict()
        ),
        "referee/evidence/artifact-candidate.json": canonical_json_bytes(
            candidate.to_dict()
        ),
        "referee/evidence/artifact-statement.json": canonical_json_bytes(
            statement.to_dict()
        ),
        "referee/evidence/claim.json": canonical_json_bytes(claim.to_dict()),
        "referee/evidence/dependency-closure.json": canonical_json_bytes(
            dependency.to_dict()
        ),
        "referee/evidence/edge.json": canonical_json_bytes(edge.to_dict()),
        "referee/evidence/external-semantic-approval.json": (
            canonical_json_bytes(package.approval.to_dict())
        ),
        "referee/evidence/route-subject.json": canonical_json_bytes(
            expected_route.to_dict()
        ),
    }
    for name in (
        "problem.yaml",
        "acceptance_policy.yaml",
        "validator_registry.yaml",
        "validator_implementations.lock.json",
        "reproduction_commands.lock.json",
        "toolchain.lock.json",
        "executable_model.py",
        "lean_artifact_validator.py",
        "statement.md",
        "counterexample.schema.json",
        "literature.md",
    ):
        exact_payloads[f"referee/package/{name}"] = (
            package.package_root / name
        ).read_bytes()
    exact_payloads["referee/package/sanity/examples.json"] = (
        package.package_root / "sanity" / "examples.json"
    ).read_bytes()
    exact_payloads["referee/package/reproduction/Audit.lean"] = (
        package.package_root / "reproduction" / "Audit.lean"
    ).read_bytes()
    exact_payloads["referee/package/reproduction/Verification.lean"] = locked_spec
    for source in sorted((package.package_root / "lean").rglob("*.lean")):
        exact_payloads[
            "referee/package/" + source.relative_to(package.package_root).as_posix()
        ] = source.read_bytes()
    for index, validation in enumerate(validations):
        exact_payloads[f"referee/evidence/validation-{index:02d}.json"] = (
            canonical_json_bytes(validation.to_dict())
        )
    for path, expected_payload in exact_payloads.items():
        if bundle.payloads.get(path) != expected_payload:
            raise SyntheticCampaignError(
                f"reproduction bundle exact route input differs: {path}"
            )
    if (
        "validator-trace.json" not in bundle.payloads
        or bundle.payloads.get("verify_result.py")
        != (ROOT / "tools" / "verify_synthetic_result.py").read_bytes()
    ):
        raise SyntheticCampaignError(
            "reproduction bundle omits the pinned validator-trace replay"
        )
    candidate_payload = bundle.payloads.get("candidate.json")
    if (
        candidate_payload is None
        or sha256_digest(candidate_payload) != candidate.payload_digest
        or sha256_digest(statement_payload) != statement.payload_digest
        or claim.statement_artifact_digest != statement.artifact_digest
        or edge.evidence_artifact_digests != (candidate.artifact_digest,)
    ):
        raise SyntheticCampaignError(
            "reproduction bundle artifact payload bindings differ from the route"
        )


def _persist_campaign_trace(
    *,
    runtime_root: Path,
    loaded: LoadedProblemPackage,
    policy_preflight: PolicyComparisonRecord,
    campaign: CampaignSpec,
    campaign_activation: CampaignActivationRecord,
    statement: Artifact,
    statement_payload: bytes,
    candidate: Artifact,
    candidate_payload: bytes,
    claim: Claim,
    edge: EvidenceEdge,
    dependency: DependencyClosure,
    route_subject: ClosureRouteSubject,
    validations: tuple[ValidationRecord, ...],
    audit: AuditRecord,
    bundle: VerifiedReproductionBundle,
    bundle_runs: Mapping[ReproductionLevel, ReproductionIssuance],
    reproductions: tuple[ReproductionRecord, ...],
    reproduction_executions: tuple[ReproductionExecutionRecord, ...],
    reproduction_execution_snapshot: ReproductionExecutionSnapshot,
    closure: ClosureRecord,
    lean: LeanBuildEvidence,
    model_result: ExecutionResult,
    discovery_run: AttemptRunResult,
    checker_run: AttemptRunResult,
    sanity: SanityEvidence,
    lean_artifact_validations: tuple[LeanArtifactValidationEvidence, ...],
    validation_executions: tuple[AuthoritativeValidationEvidence, ...],
    validation_execution_snapshot: ValidationExecutionSnapshot,
    execution_timestamp: str,
) -> PersistedWorkspaceEvidence:
    """Append the exact post-search graph and supporting bytes, then reopen it."""

    require_bundle_binding(
        bundle,
        route_subject=route_subject,
        claim=claim,
        edge=edge,
        dependency=dependency,
        statement=statement,
        candidate=candidate,
        validations=validations,
        package=loaded,
    )
    if reproduction_executions != tuple(
        bundle_runs[level].execution_record
        for level in (
            ReproductionLevel.RESULT_VERIFICATION,
            ReproductionLevel.BUILD_REPRODUCTION,
        )
    ):
        raise SyntheticCampaignError("reproduction receipt inventory differs")
    for record in reproductions:
        if reproduction_execution_snapshot.lookup(record.digest) not in (
            reproduction_executions
        ):
            raise SyntheticCampaignError("reproduction snapshot omits a receipt")
    if loaded.approval is None:
        raise SyntheticCampaignError("durable trace cannot omit semantic approval")
    record_specs: list[tuple[str, str, Any, str | None]] = [
        ("problem_manifest", "ProblemManifest", loaded.manifest, None),
        ("semantic_approval", "SemanticLockApproval", loaded.approval, "digest"),
        (
            "acceptance_policy",
            "AcceptancePolicy",
            loaded.acceptance_policy,
            "digest",
        ),
        (
            "validator_registry",
            "ValidatorRegistry",
            loaded.validator_registry,
            "digest",
        ),
        ("policy_preflight", "PolicyComparisonRecord", policy_preflight, "digest"),
        ("campaign", "CampaignSpec", campaign, "digest"),
        (
            "campaign_activation",
            "CampaignActivationRecord",
            campaign_activation,
            "digest",
        ),
        ("statement", "Artifact", statement, "artifact_digest"),
        ("candidate", "Artifact", candidate, "artifact_digest"),
        ("claim", "Claim", claim, "claim_digest"),
        ("edge", "EvidenceEdge", edge, "edge_digest"),
        ("dependency", "DependencyClosure", dependency, "digest"),
        ("route_subject", "ClosureRouteSubject", route_subject, "digest"),
    ]
    record_specs.extend(
        (f"validation:{index}", "ValidationRecord", record, "digest")
        for index, record in enumerate(validations)
    )
    command_spec_digests = sorted(
        {
            receipt.command_spec_digest
            for evidence in validation_executions
            for receipt in evidence.receipts
        }
    )
    workflow_digests = sorted(
        {
            receipt.workflow_spec_digest
            for evidence in validation_executions
            for receipt in evidence.receipts
        }
    )
    record_specs.extend(
        (
            f"validator_command:{index:02d}",
            "ValidatorCommandSpec",
            validation_execution_snapshot.command_spec(digest),
            "digest",
        )
        for index, digest in enumerate(command_spec_digests)
    )
    record_specs.extend(
        (
            f"validator_workflow:{index:02d}",
            "ValidatorWorkflowSpec",
            validation_execution_snapshot.workflow(digest),
            "digest",
        )
        for index, digest in enumerate(workflow_digests)
    )
    record_specs.extend(
        (
            f"validator_execution:{validation_index:02d}:{stage_index:02d}",
            "ValidatorExecutionRecord",
            receipt,
            "digest",
        )
        for validation_index, evidence in enumerate(validation_executions)
        for stage_index, receipt in enumerate(evidence.receipts)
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
        (f"reproduction:{record.level.value}", "ReproductionRecord", record, "digest")
        for record in reproductions
    )
    record_specs.extend(
        (
            f"reproduction_execution:{level.value}",
            "ReproductionExecutionRecord",
            bundle_runs[level].execution_record,
            "digest",
        )
        for level in (
            ReproductionLevel.RESULT_VERIFICATION,
            ReproductionLevel.BUILD_REPRODUCTION,
        )
    )
    record_specs.append(("closure", "ClosureRecord", closure, "digest"))

    blob_payloads: list[tuple[str, bytes]] = [
        ("statement_payload", statement_payload),
        ("candidate_payload", candidate_payload),
        ("reproduction_bundle", bundle.archive_bytes),
        ("lean_build_log", lean.build_log),
        ("lean_verification_output", lean.verification_output),
        ("model_stdout", model_result.stdout),
        ("model_stderr", model_result.stderr),
        ("discovery_stdout", discovery_run.execution.stdout),
        ("discovery_stderr", discovery_run.execution.stderr),
        ("checker_stdout", checker_run.execution.stdout),
        ("checker_stderr", checker_run.execution.stderr),
        ("sanity_stdout", sanity.execution.stdout),
        ("sanity_stderr", sanity.execution.stderr),
        ("sanity_execution_result", sanity.result_envelope),
    ]
    for evidence in lean_artifact_validations:
        prefix = f"lean_validator_{evidence.artifact_role}"
        blob_payloads.extend(
            (
                (f"{prefix}_context", evidence.context_bytes),
                (f"{prefix}_stdout", evidence.execution.stdout),
                (f"{prefix}_stderr", evidence.execution.stderr),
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
                (
                    f"reproduction_environment:{level.value}",
                    issuance.environment_bytes,
                ),
                (
                    f"reproduction_executable:{level.value}",
                    issuance.executable_bytes,
                ),
                (
                    f"reproduction_output_manifest:{level.value}",
                    canonical_reproduction_output_manifest(issuance.output_items),
                ),
            )
        )
        blob_payloads.extend(
            (
                f"reproduction_output:{level.value}:{path}",
                payload,
            )
            for path, payload in issuance.output_items
        )
    # Preserve every exact package input captured by the semantic lock.  The
    # supplied approval is separately persisted verbatim as a typed external
    # decision; doing so neither invents nor authenticates that decision.
    blob_payloads.extend(
        (
            f"package:{entry.path}",
            (loaded.package_root / entry.resolved_path).read_bytes(),
        )
        for entry in loaded.inventory
    )

    record_refs: list[CampaignTraceRecordRef] = []
    blob_refs: list[CampaignTraceBlobRef] = []
    exact_records: dict[str, bytes] = {}
    exact_blobs: dict[str, bytes] = {}
    with RuntimeWorkspace(runtime_root) as workspace:
        for validation_index, validation_evidence in enumerate(validation_executions):
            for stage_index, (receipt, stage_run) in enumerate(
                zip(
                    validation_evidence.receipts,
                    validation_evidence.stage_runs,
                    strict=True,
                )
            ):
                prefix = f"validator:{validation_index:02d}:{stage_index:02d}"
                for binding in receipt.input_bindings:
                    payload = (
                        workspace.storage.get(binding.blob_digest)
                        if binding.storage_class is ValidatorStorageClass.ORDINARY
                        else workspace.storage.get_quarantined(binding.blob_digest)
                    )
                    blob_payloads.append((f"{prefix}:input:{binding.role}", payload))
                blob_payloads.extend(
                    (
                        (f"{prefix}:stdout", stage_run.attempt_run.execution.stdout),
                        (f"{prefix}:stderr", stage_run.attempt_run.execution.stderr),
                    )
                )
                attempt_index = workspace.ledger.get_attempt(receipt.attempt_id).record
                if attempt_index.envelope_digest != receipt.attempt_record_digest:
                    raise SyntheticCampaignError(
                        "validator receipt attempt envelope differs before tracing"
                    )
                attempt_value = type(stage_run.attempt_run.attempt).from_dict(
                    json.loads(attempt_index.canonical_bytes)
                )
                runtime_records = (
                    ("attempt_envelope", attempt_index),
                    (
                        "terminal_event_envelope",
                        workspace.ledger.get_record(receipt.terminal_event_digest),
                    ),
                    (
                        "node_spec_envelope",
                        workspace.ledger.get_record(attempt_value.node_spec_digest),
                    ),
                    (
                        "configuration_envelope",
                        workspace.ledger.get_record(attempt_value.configuration_digest),
                    ),
                    (
                        "environment_envelope",
                        workspace.ledger.get_record(attempt_value.environment_digest),
                    ),
                )
                for suffix, runtime_record in runtime_records:
                    if workspace.storage.get_bytes(
                        runtime_record.envelope_digest
                    ) != runtime_record.canonical_bytes:
                        raise SyntheticCampaignError(
                            f"runtime validator record CAS mismatch for {prefix}:{suffix}"
                        )
                    blob_payloads.append(
                        (f"{prefix}:{suffix}", runtime_record.canonical_bytes)
                    )
        for label, payload in blob_payloads:
            digest = workspace.storage.put_bytes(payload)
            if digest != sha256_digest(payload):
                raise SyntheticCampaignError(f"CAS identity mismatch for {label}")
            blob_refs.append(CampaignTraceBlobRef(label=label, digest=digest))
            exact_blobs[label] = payload
        for label, kind, value, identity_field in record_specs:
            payload = canonical_json_bytes(value.to_dict())
            expected_id = (
                sha256_digest(payload)
                if identity_field is None
                else str(getattr(value, identity_field))
            )
            persisted_id = workspace.persist_typed_record(value)
            if persisted_id != expected_id:
                raise SyntheticCampaignError(
                    f"typed record identity mismatch for {label}"
                )
            persisted = workspace.ledger.get_record(persisted_id)
            if persisted.kind != kind or persisted.canonical_bytes != payload:
                raise SyntheticCampaignError(f"typed record envelope mismatch for {label}")
            record_refs.append(
                CampaignTraceRecordRef(
                    label=label,
                    kind=kind,
                    record_id=persisted.record_id,
                    envelope_digest=persisted.envelope_digest,
                )
            )
            exact_records[label] = payload
        trace_index = CampaignTraceIndex(
            campaign_spec_digest=campaign.digest,
            semantic_approval_digest=loaded.approval.digest,
            record_refs=tuple(record_refs),
            blob_refs=tuple(blob_refs),
            created_at=execution_timestamp,
        ).with_digest()
        if workspace.persist_typed_record(trace_index) != trace_index.digest:
            raise SyntheticCampaignError("campaign trace index identity mismatch")
        workspace.validate_integrity()
        workspace.rebuild_derived_indexes()
        workspace.validate_integrity()

    evidence = PersistedWorkspaceEvidence(
        runtime_root=runtime_root,
        trace_index=trace_index,
    )
    # Reopen immediately; verify both the ledger envelopes and the exact CAS
    # bytes, not merely that the files exist.
    with RuntimeWorkspace(runtime_root) as reopened:
        reopened.validate_integrity()
        reopened_index = reopened.load_typed_record(
            trace_index.digest, expected_type=CampaignTraceIndex
        )
        if reopened_index != trace_index:
            raise SyntheticCampaignError("reopened trace index differs")
        for expected in evidence.records:
            record = reopened.ledger.get_record(expected.record_id)
            parsed = reopened.load_typed_record(expected.record_id)
            if (
                record.kind != expected.kind
                or record.canonical_bytes != exact_records[expected.label]
                or reopened.storage.get_bytes(record.envelope_digest)
                != exact_records[expected.label]
                or canonical_json_bytes(parsed.to_dict())
                != exact_records[expected.label]
            ):
                raise SyntheticCampaignError(
                    f"reopened record differs: {expected.label}"
                )
        for expected in evidence.blobs:
            if reopened.storage.get_bytes(expected.digest) != exact_blobs[expected.label]:
                raise SyntheticCampaignError(
                    f"reopened blob differs: {expected.label}"
                )
        reopened_campaign = reopened.load_typed_record(
            campaign.digest, expected_type=CampaignSpec
        )
        reopened_activation = reopened.load_typed_record(
            campaign_activation.digest, expected_type=CampaignActivationRecord
        )
        if (
            reopened_activation.campaign_spec_digest != reopened_campaign.digest
            or reopened_activation.semantic_approval_digest != loaded.approval.digest
        ):
            raise SyntheticCampaignError("reopened campaign activation differs")
        reopened_approval = reopened.load_typed_record(
            loaded.approval.digest, expected_type=SemanticLockApproval
        )
        if (
            reopened_campaign.human_approval_policy.get("approval_digest")
            != reopened_approval.digest
        ):
            raise SyntheticCampaignError("reopened campaign approval is unresolved")
        reopened_claim = reopened.load_typed_record(
            claim.claim_digest, expected_type=Claim
        )
        reopened_closure = reopened.load_typed_record(
            closure.digest, expected_type=ClosureRecord
        )
        reopened_reproductions = tuple(
            reopened.load_typed_record(record.digest, expected_type=ReproductionRecord)
            for record in reproductions
        )
        reopened_reproduction_executions = tuple(
            reopened.load_typed_record(
                bundle_runs[record.level].execution_record.digest,
                expected_type=ReproductionExecutionRecord,
            )
            for record in reopened_reproductions
        )
        reopened_bundle = verify_bundle(
            reopened.storage.get_bytes(evidence.blob("reproduction_bundle").digest)
        )
        reopened_manifest = reopened.load_typed_record(
            bundle.manifest.digest,
            expected_type=ReproductionBundleManifest,
        )
        if reopened_bundle.manifest != reopened_manifest:
            raise SyntheticCampaignError("reopened bundle manifest differs")
        reopened_route = reopened.load_typed_record(
            route_subject.digest, expected_type=ClosureRouteSubject
        )
        reopened_edge = reopened.load_typed_record(
            edge.edge_digest, expected_type=EvidenceEdge
        )
        reopened_dependency = reopened.load_typed_record(
            dependency.digest, expected_type=DependencyClosure
        )
        reopened_statement = reopened.load_typed_record(
            statement.artifact_digest, expected_type=Artifact
        )
        reopened_candidate = reopened.load_typed_record(
            candidate.artifact_digest, expected_type=Artifact
        )
        reopened_problem_manifest = reopened.load_typed_record(
            sha256_digest(canonical_json_bytes(loaded.manifest.to_dict())),
            expected_type=type(loaded.manifest),
        )
        reopened_policy = reopened.load_typed_record(
            loaded.acceptance_policy.digest,
            expected_type=type(loaded.acceptance_policy),
        )
        reopened_registry = reopened.load_typed_record(
            loaded.validator_registry.digest,
            expected_type=type(loaded.validator_registry),
        )
        require_bundle_binding(
            reopened_bundle,
            route_subject=reopened_route,
            claim=reopened_claim,
            edge=reopened_edge,
            dependency=reopened_dependency,
            statement=reopened_statement,
            candidate=reopened_candidate,
            validations=tuple(
                reopened.load_typed_record(
                    record.digest, expected_type=ValidationRecord
                )
                for record in validations
            ),
            package=loaded,
        )
        replay_executor = _executor(loaded.package_root, lean.executable_path)
        replayed_issuances: list[ReproductionIssuance] = []
        for record, expected_receipt in zip(
            reopened_reproductions,
            reopened_reproduction_executions,
            strict=True,
        ):
            entries = tuple(
                entry
                for entry in reopened_registry.reproducer_entries
                if entry.level is record.level
                and entry.runner_digest == record.runner_digest
                and record.command_digest in entry.allowed_command_digests
            )
            if len(entries) != 1:
                raise SyntheticCampaignError(
                    "reopened reproduction does not resolve one frozen runner"
                )
            replayed = run_and_issue_reproduction(
                bundle=reopened_bundle,
                route_subject=reopened_route,
                problem_manifest_digest=reopened_route.problem_manifest_digest,
                policy=reopened_policy,
                registry=reopened_registry,
                entry=entries[0],
                output_directory=(
                    runtime_root
                    / "reopen-reproduction-output"
                    / record.level.value
                ),
                timestamp=record.timestamp,
                environment=(
                    {"LEAN_NUM_THREADS": "1"}
                    if record.level is ReproductionLevel.BUILD_REPRODUCTION
                    else None
                ),
                executor=replay_executor,
            )
            if (
                replayed.reproduction_record != record
                or replayed.execution_record != expected_receipt
            ):
                raise SyntheticCampaignError(
                    "reopened reproduction receipt differs from fresh replay"
                )
            replayed_issuances.append(replayed)
        reopened_reproduction_snapshot = (
            ReproductionExecutionSnapshot.from_issuances(replayed_issuances)
        )
        reopened_repository = ClosureRepository(
            claims=(reopened_claim,),
            edges=(
                reopened_edge,
            ),
            artifacts=(
                reopened_statement,
                reopened_candidate,
            ),
            dependency_closures=(
                reopened_dependency,
            ),
            validations=tuple(
                reopened.load_typed_record(record.digest, expected_type=ValidationRecord)
                for record in validations
            ),
            audits=(
                reopened.load_typed_record(audit.digest, expected_type=AuditRecord),
            ),
            reproductions=reopened_reproductions,
            closures=(reopened_closure,),
            route_subjects=(reopened_route,),
            reproduction_bundles=(reopened_bundle,),
            problem_manifest=reopened_problem_manifest,
            problem_manifest_digest=sha256_digest(
                canonical_json_bytes(loaded.manifest.to_dict())
            ),
            validation_execution_resolver=reopened.validation_execution_snapshot(),
            reproduction_execution_resolver=reopened_reproduction_snapshot,
            policy=reopened_policy,
            registry=reopened_registry,
        )
        reopened_repository.require_eligible(reopened_closure)
        reopened_status = reopened_repository.claim_status(
            reopened_claim, reopened_claim.logical_scope, reopened_repository.policy
        )
        if reopened_status is not closure.derived_status:
            raise SyntheticCampaignError("reopened graph derives a different status")
    return evidence


def run_synthetic_campaign(
    package_root: Path | str,
    workspace_root: Path | str,
    *,
    approval: Mapping[str, Any] | SemanticLockApproval,
    lean_executable: Path | None = None,
) -> SyntheticCampaignResult:
    """Execute one approved synthetic package end to end with no network."""

    lock_failures = check_outputs(ROOT)
    if lock_failures:
        raise SyntheticCampaignError("synthetic package locks drifted: " + "; ".join(lock_failures))
    package_path = Path(package_root).resolve(strict=True)
    loaded = load_problem_package(package_path, approval=approval)
    if not loaded.eligible_for_search or loaded.approval is None:
        raise SyntheticCampaignError("an explicit package-bound approval is required")
    execution_timestamp = _execution_timestamp(loaded.approval)
    loaded.reverify()
    policy_preflight = require_policy_at_least_as_strong(
        loaded.acceptance_policy, loaded.acceptance_policy
    )
    if (
        policy_preflight.comparison is not PolicyComparison.EQUAL
        or policy_preflight.baseline_policy_digest != loaded.acceptance_policy.digest
        or policy_preflight.candidate_policy_digest != loaded.acceptance_policy.digest
    ):
        raise SyntheticCampaignError("active policy failed exact activation preflight")
    definition = _definition(package_path, loaded)
    validator_command_specs, validator_workflows = _parse_validator_lock(
        package_path, loaded
    )
    validator_fixed_payloads = _validator_fixed_payloads(
        package_root=package_path,
        loaded=loaded,
        definition=definition,
    )
    lean_path = _resolve_lean_executable(lean_executable)
    executor = _executor(package_path, lean_path)
    lean_binary_digest, lean_version_output = _check_lean_toolchain(
        executor, lean_path, loaded.acceptance_policy.lean_version
    )
    model_result = _run_model(definition, package_path, executor)
    sanity_evidence = _run_sanity(definition, package_path, executor)
    audit_result, lean_evidence = _build_and_audit_lean(
        package_root=package_path,
        loaded=loaded,
        definition=definition,
        executor=executor,
        lean_executable=lean_path,
        lean_executable_digest=lean_binary_digest,
        version_output=lean_version_output,
    )
    lean_artifact_provenance = _lean_artifact_provenance(
        loaded=loaded,
        definition=definition,
        lean=lean_evidence,
    )

    logical_scope = _scope(loaded)
    statement_path = package_path / str(loaded.manifest.source["statement_snapshot"])
    statement_payload = statement_path.read_bytes()
    statement = Artifact(
        payload_digest=sha256_digest(statement_payload),
        kind="core/FormalStatement@1",
        problem_version=loaded.manifest.version,
        domain_pack_and_version="synthetic@1",
        logical_scope=logical_scope,
        producer_attempt="semantic-lock",
        parent_artifact_digests=(),
        declared_trust_requirements={"policy_digest": loaded.acceptance_policy.digest},
        provenance={
            "semantic_fingerprint": loaded.semantic_fingerprint,
            "approval_digest": loaded.approval.digest,
            "model_exit_code": model_result.exit_code,
            "sanity_report_digest": sha256_digest(sanity_evidence.execution.stdout),
            "lean_validation": lean_artifact_provenance,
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
    registry_by_capability = {
        entry.capability: entry for entry in loaded.validator_registry.validator_entries
    }
    workspace_path = Path(workspace_root)
    workspace_path.mkdir(parents=True, exist_ok=True)
    with RuntimeWorkspace(
        workspace_path / "runtime",
        timestamp_factory=lambda: execution_timestamp,
    ) as workspace:
        if workspace.storage.put_bytes(statement_payload) != statement.payload_digest:
            raise SyntheticCampaignError("statement payload CAS identity mismatch")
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
            if prerequisite is None:
                raise SyntheticCampaignError("campaign prerequisite is absent")
            workspace.persist_typed_record(prerequisite)
        manifest_record_id = sha256_digest(
            canonical_json_bytes(loaded.manifest.to_dict())
        )
        campaign_activation = workspace.activate_campaign(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=manifest_record_id,
            semantic_approval_digest=loaded.approval.digest,
            policy_comparison_digest=policy_preflight.digest,
            activated_at=execution_timestamp,
        )
        workspace.validate_integrity()
        generator_bytes = definition.generator.read_bytes()
        discovery_node = NodeSpec(
            id=f"{definition.directory}.discovery",
            version="1",
            implementation_digest=sha256_digest(generator_bytes),
            domain_pack_and_version="synthetic@1",
            input_types=(),
            output_types=(definition.evidence_kind,),
            deterministic=True,
            resource_limits={
                "wall_seconds": 10,
                "memory_bytes": 268_435_456,
                "process_limit": 1,
            },
            network_policy={"mode": "forbidden"},
            required_validation_capabilities=(CANDIDATE_CAPABILITY,),
            retry_policy={"max_attempts": 1},
            toolchain_digest=registry_by_capability[CANDIDATE_CAPABILITY].toolchain_digest,
        )
        discovery_attempt = workspace.schedule_attempt(
            attempt_id=f"{definition.directory}-discovery",
            campaign_id=campaign.campaign_id,
            campaign_activation_digest=campaign_activation.digest,
            node_spec=discovery_node,
            configuration={
                "command": ["python3", str(definition.generator)]
            },
            environment={},
            scheduled_at=execution_timestamp,
        )
        discovery_run = workspace.run_attempt(
            discovery_attempt.attempt_id,
            executor,
            _telemetry(
                loaded=loaded,
                claim=claim,
                strategy="exhaustive-discovery",
                validator_digest=registry_by_capability[CANDIDATE_CAPABILITY].validator_digest,
                action_digest=sha256_digest(generator_bytes),
                random_seed=0,
            ),
        )
        if discovery_run.execution.exit_status != "succeeded" or len(
            discovery_run.quarantined_output_digests
        ) != 1:
            raise SyntheticCampaignError("discovery attempt did not emit one candidate")
        candidate_payload = workspace.storage.get_quarantined(
            discovery_run.quarantined_output_digests[0]
        )
        candidate_value = json.loads(candidate_payload)
        if (
            canonical_json_bytes(candidate_value) + b"\n" != candidate_payload
            or candidate_value != {"schema_version": 1, "value": 8}
        ):
            raise SyntheticCampaignError("discovery emitted a noncanonical/unexpected candidate")
        candidate = Artifact(
            payload_digest=sha256_digest(candidate_payload),
            kind=definition.evidence_kind,
            problem_version=loaded.manifest.version,
            domain_pack_and_version="synthetic@1",
            logical_scope=logical_scope,
            producer_attempt=discovery_attempt.attempt_id,
            parent_artifact_digests=(),
            declared_trust_requirements={"policy_digest": loaded.acceptance_policy.digest},
            provenance={
                "producer_attempt": discovery_attempt.attempt_id,
                "node_spec_digest": discovery_attempt.node_spec_digest,
                "quarantined_payload_digest": sha256_digest(candidate_payload),
                "semantic_fingerprint": loaded.semantic_fingerprint,
                "lean_validation": lean_artifact_provenance,
            },
            media_type="application/json",
        ).with_digest()
        imported = workspace.import_candidate(candidate, candidate_payload)

        checker_bytes = definition.checker.read_bytes()
        checker_node = NodeSpec(
            id=f"{definition.directory}.independent-checker",
            version="1",
            implementation_digest=sha256_digest(checker_bytes),
            domain_pack_and_version="synthetic@1",
            input_types=(definition.evidence_kind,),
            output_types=(),
            deterministic=True,
            resource_limits={
                "wall_seconds": 10,
                "memory_bytes": 268_435_456,
                "process_limit": 1,
            },
            network_policy={"mode": "forbidden"},
            required_validation_capabilities=(CANDIDATE_CAPABILITY,),
            retry_policy={"max_attempts": 1},
            toolchain_digest=registry_by_capability[CANDIDATE_CAPABILITY].toolchain_digest,
        )
        input_name = f"../inputs/0000-{candidate.payload_digest[7:]}.bin"
        checker_attempt = workspace.schedule_attempt(
            attempt_id=f"{definition.directory}-checker",
            campaign_id=campaign.campaign_id,
            campaign_activation_digest=campaign_activation.digest,
            node_spec=checker_node,
            configuration={
                "command": ["python3", str(definition.checker), input_name]
            },
            environment={},
            input_artifact_digests=(candidate.artifact_digest,),
            parent_attempt_ids=(discovery_attempt.attempt_id,),
            scheduled_at=execution_timestamp,
        )
        checker_run = workspace.run_attempt(
            checker_attempt.attempt_id,
            executor,
            _telemetry(
                loaded=loaded,
                claim=claim,
                strategy="independent-check",
                validator_digest=registry_by_capability[CANDIDATE_CAPABILITY].validator_digest,
                action_digest=sha256_digest(checker_bytes),
                random_seed=0,
            ),
        )
        try:
            checker_output = json.loads(checker_run.execution.stdout)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SyntheticCampaignError("checker output is not JSON") from exc
        if (
            checker_run.execution.exit_status != "succeeded"
            or checker_output.get("accepted") is not True
        ):
            raise SyntheticCampaignError("independent checker rejected discovered candidate")
        workspace.validate_integrity()

    edge = EvidenceEdge(
        kind="verified_by" if definition.expected_status is ClaimStatus.PROVED else "refutes",
        parent_claim_digest=claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(candidate.artifact_digest,),
    ).with_digest()
    dependency = ClaimGraph((claim,), (edge,)).dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    route_subject = _recompute_route_subject(
        claim=claim,
        edge=edge,
        dependency=dependency,
        derived_status=definition.expected_status,
        loaded=loaded,
    )
    artifacts = (statement, candidate)
    artifacts_by_digest = {artifact.artifact_digest: artifact for artifact in artifacts}
    validation_executions: list[AuthoritativeValidationEvidence] = []
    lean_artifact_validation_list: list[LeanArtifactValidationEvidence] = []
    with RuntimeWorkspace(
        workspace_path / "runtime",
        timestamp_factory=lambda: execution_timestamp,
    ) as workspace:
        for spec in validator_command_specs.values():
            workspace.persist_typed_record(spec)
        for workflow in validator_workflows.values():
            workspace.persist_typed_record(workflow)
        for artifact_digest in dependency.artifact_digests:
            artifact = artifacts_by_digest[artifact_digest]
            artifact_role = "statement" if artifact is statement else "candidate"
            artifact_payload = (
                statement_payload if artifact is statement else candidate_payload
            )
            entries = resolve_required_validators(
                loaded.acceptance_policy, loaded.validator_registry, artifact.kind
            )
            for entry in entries:
                if entry.capability not in validator_workflows:
                    raise SyntheticCampaignError(
                        f"artifact capability has no executable workflow: {entry.capability}"
                    )
                if entry.capability == SEMANTIC_CAPABILITY and artifact is not statement:
                    raise SyntheticCampaignError("semantic workflow applied to wrong Artifact")
                if entry.capability == CANDIDATE_CAPABILITY and artifact is not candidate:
                    raise SyntheticCampaignError("candidate workflow applied to wrong Artifact")
                if entry.capability == LEAN_CAPABILITY and audit_result.status is not AuditStatus.AUDITED:
                    raise SyntheticCampaignError("kernel workflow lacks successful Lean audit")
                execution, lean_validation = _execute_artifact_validation(
                    workspace=workspace,
                    activation=campaign_activation,
                    loaded=loaded,
                    definition=definition,
                    claim=claim,
                    artifact_role=artifact_role,
                    artifact=artifact,
                    artifact_payload=artifact_payload,
                    capability=entry.capability,
                    workflow=validator_workflows[entry.capability],
                    command_specs=validator_command_specs,
                    fixed_payloads=validator_fixed_payloads,
                    lean=lean_evidence,
                    executor=executor,
                    execution_timestamp=execution_timestamp,
                )
                validation_executions.append(execution)
                if lean_validation is not None:
                    lean_artifact_validation_list.append(lean_validation)
        validation_execution_snapshot = workspace.validation_execution_snapshot()
        validations = tuple(item.validation for item in validation_executions)
        for artifact in artifacts:
            require_artifact_validations(
                artifact,
                tuple(
                    record
                    for record in validations
                    if record.artifact_digest == artifact.artifact_digest
                ),
                policy=loaded.acceptance_policy,
                registry=loaded.validator_registry,
                execution_resolver=validation_execution_snapshot,
                problem_manifest_digest=manifest_record_id,
            )
        workspace.validate_integrity()
    lean_artifact_validations = tuple(
        sorted(lean_artifact_validation_list, key=lambda item: item.artifact_role)
    )
    if {item.artifact_digest for item in lean_artifact_validations} != set(
        artifacts_by_digest
    ):
        raise SyntheticCampaignError("Lean artifact workflow coverage is inexact")
    auditor = registry_by_capability[AUDIT_CAPABILITY]
    audit = make_audit_record(
        audit_result,
        subject_digest=dependency.digest,
        policy=loaded.acceptance_policy,
        auditor_digest=auditor.validator_digest,
        toolchain_digest=auditor.toolchain_digest,
        environment_digest=sha256_digest(
            canonical_json_bytes(
                {
                    "isolation": executor.isolation_backend,
                    "lean_binary_digest": lean_binary_digest,
                    "lean_version": lean_version_output,
                    "network": "disabled",
                }
            )
        ),
        timestamp=execution_timestamp,
    )
    bundle, bundle_runs, reproducer_by_level = _build_and_run_bundle(
        package_root=package_path,
        loaded=loaded,
        definition=definition,
        route_subject=route_subject,
        claim=claim,
        statement=statement,
        candidate=candidate,
        edge=edge,
        dependency=dependency,
        validations=tuple(validations),
        validation_executions=tuple(validation_executions),
        validation_execution_snapshot=validation_execution_snapshot,
        audit=audit,
        lean=lean_evidence,
        lean_artifact_validations=lean_artifact_validations,
        candidate_payload=candidate_payload,
        executor=executor,
        runtime_root=workspace_path / "runtime",
        output_root=workspace_path / "reproduction-output",
        execution_timestamp=execution_timestamp,
    )
    require_bundle_binding(
        bundle,
        route_subject=route_subject,
        claim=claim,
        edge=edge,
        dependency=dependency,
        statement=statement,
        candidate=candidate,
        validations=tuple(validations),
        package=loaded,
    )
    reproduction_levels = (
        ReproductionLevel.RESULT_VERIFICATION,
        ReproductionLevel.BUILD_REPRODUCTION,
    )
    reproduction_issuances = tuple(bundle_runs[level] for level in reproduction_levels)
    reproductions = tuple(
        issuance.reproduction_record for issuance in reproduction_issuances
    )
    reproduction_executions = tuple(
        issuance.execution_record for issuance in reproduction_issuances
    )
    reproduction_execution_snapshot = ReproductionExecutionSnapshot.from_issuances(
        reproduction_issuances
    )
    require_reproductions(
        reproductions,
        route_subject=route_subject,
        problem_manifest_digest=manifest_record_id,
        bundles={level: bundle for level in reproduction_levels},
        policy=loaded.acceptance_policy,
        registry=loaded.validator_registry,
        execution_resolver=reproduction_execution_snapshot,
    )
    closure_validator = registry_by_capability[CLOSURE_CAPABILITY]
    closure = ClosureRecord(
        claim_digest=claim.claim_digest,
        logical_scope=logical_scope,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        derived_status=definition.expected_status,
        supporting_edge_digest=edge.edge_digest,
        dependency_closure_digest=dependency.digest,
        closure_validator_digest=closure_validator.validator_digest,
        validation_record_digests=tuple(record.digest for record in validations),
        coverage_validation_record_digests=(),
        audit_record_digests=(audit.digest,),
        reproduction_record_digests=tuple(record.digest for record in reproductions),
        timestamp=execution_timestamp,
    ).with_digest()
    repository = ClosureRepository(
        claims=(claim,),
        edges=(edge,),
        artifacts=artifacts,
        dependency_closures=(dependency,),
        validations=tuple(validations),
        audits=(audit,),
        reproductions=reproductions,
        closures=(closure,),
        route_subjects=(route_subject,),
        reproduction_bundles=(bundle,),
        problem_manifest=loaded.manifest,
        problem_manifest_digest=manifest_record_id,
        validation_execution_resolver=validation_execution_snapshot,
        reproduction_execution_resolver=reproduction_execution_snapshot,
        policy=loaded.acceptance_policy,
        registry=loaded.validator_registry,
    )
    repository.require_eligible(closure)
    status = repository.claim_status(claim, logical_scope, loaded.acceptance_policy)
    if status is not definition.expected_status:
        raise SyntheticCampaignError(
            f"campaign derived {status.value}, expected {definition.expected_status.value}"
        )
    workspace_evidence = _persist_campaign_trace(
        runtime_root=workspace_path / "runtime",
        loaded=loaded,
        policy_preflight=policy_preflight,
        campaign=campaign,
        campaign_activation=campaign_activation,
        statement=statement,
        statement_payload=statement_payload,
        candidate=candidate,
        candidate_payload=candidate_payload,
        claim=claim,
        edge=edge,
        dependency=dependency,
        route_subject=route_subject,
        validations=tuple(validations),
        audit=audit,
        bundle=bundle,
        bundle_runs=bundle_runs,
        reproductions=reproductions,
        reproduction_executions=reproduction_executions,
        reproduction_execution_snapshot=reproduction_execution_snapshot,
        closure=closure,
        lean=lean_evidence,
        model_result=model_result,
        discovery_run=discovery_run,
        checker_run=checker_run,
        sanity=sanity_evidence,
        lean_artifact_validations=lean_artifact_validations,
        validation_executions=tuple(validation_executions),
        validation_execution_snapshot=validation_execution_snapshot,
        execution_timestamp=execution_timestamp,
    )
    loaded.reverify()
    return SyntheticCampaignResult(
        package=loaded,
        campaign_spec=campaign,
        campaign_activation=campaign_activation,
        discovery_attempt=discovery_run,
        checker_attempt=checker_run,
        imported_candidate=imported,
        statement_artifact=statement,
        claim=claim,
        edge=edge,
        dependency=dependency,
        route_subject=route_subject,
        validations=tuple(validations),
        audit=audit,
        bundle=bundle,
        bundle_runs=bundle_runs,
        reproductions=reproductions,
        reproduction_executions=reproduction_executions,
        reproduction_execution_snapshot=reproduction_execution_snapshot,
        closure=closure,
        repository=repository,
        status=status,
        lean=lean_evidence,
        checker_path=definition.checker,
        candidate_payload=candidate_payload,
        policy_preflight=policy_preflight,
        workspace_evidence=workspace_evidence,
        sanity=sanity_evidence,
        lean_artifact_validations=lean_artifact_validations,
        validation_executions=tuple(validation_executions),
        validation_execution_snapshot=validation_execution_snapshot,
    )


def _approval_arguments(values: Sequence[str]) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values:
        if "=" not in value:
            raise SyntheticCampaignError("--approval must be PACKAGE=JSON_PATH")
        package, raw_path = value.split("=", 1)
        if package in result or package not in {item.directory for item in PACKAGE_DEFINITIONS}:
            raise SyntheticCampaignError(f"invalid or duplicate approval package {package!r}")
        result[package] = Path(raw_path)
    return result


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--package",
        action="append",
        choices=tuple(item.directory for item in PACKAGE_DEFINITIONS),
        help="package to run; defaults to both",
    )
    parser.add_argument(
        "--approval",
        action="append",
        required=True,
        metavar="PACKAGE=JSON_PATH",
        help="explicit semantic approval JSON; one per selected package",
    )
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--lean-executable", type=Path)
    args = parser.parse_args(arguments)
    selected = tuple(args.package or (item.directory for item in PACKAGE_DEFINITIONS))
    try:
        approvals = _approval_arguments(args.approval)
        if set(approvals) != set(selected):
            raise SyntheticCampaignError(
                "approval packages must exactly equal selected campaign packages"
            )
        summaries = []
        for package in selected:
            result = run_synthetic_campaign(
                ROOT / "problems" / package,
                args.workspace / package,
                approval=_load_approval(approvals[package]),
                lean_executable=args.lean_executable,
            )
            summaries.append(
                {
                    "bundle_digest": result.bundle.bundle_digest,
                    "claim_digest": result.claim.claim_digest,
                    "closure_digest": result.closure.digest,
                    "package": package,
                    "policy_digest": result.package.acceptance_policy.digest,
                    "status": result.status.value,
                    "trace_index_digest": result.workspace_evidence.trace_index.digest,
                }
            )
        sys.stdout.buffer.write(canonical_json_bytes({"campaigns": summaries}) + b"\n")
        return 0
    except (
        SyntheticCampaignError,
        ClosureError,
        IntegrityError,
        PolicyError,
        SchemaError,
        OSError,
    ) as exc:
        print(f"synthetic campaign failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
