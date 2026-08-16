#!/usr/bin/env python3
"""Deterministically freeze the preapproval ``R(3,3)=6`` package.

The command is read-only unless ``--write`` is supplied.  It derives package
manifests and package-lock/2 validator/reproducer closures, but it never
creates, selects, or modifies a semantic approval or campaign record.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any, Final


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
if str(DEFAULT_ROOT) not in sys.path:
    sys.path.insert(0, str(DEFAULT_ROOT))
if str(DEFAULT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(DEFAULT_ROOT / "src"))

from proofgraph.bundle import BundleCommand  # noqa: E402
from proofgraph.canonical import (  # noqa: E402
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.manifest import compute_semantic_fingerprint  # noqa: E402
from proofgraph.models import (  # noqa: E402
    AcceptancePolicy,
    ArtifactValidationRequirement,
    NativeDecidePolicy,
    ProblemManifest,
    ReproducerEntry,
    ReproductionLevel,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorUpstreamBinding,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)


PACKAGE_DIRECTORY: Final[str] = "ramsey_r33_calibration"
PACKAGE_ID: Final[str] = "proofgraph.ramsey.calibration.r33"
PACKAGE_RELATIVE: Final[Path] = Path("problems") / PACKAGE_DIRECTORY
PACKAGE_PREFIX: Final[str] = f"problems/{PACKAGE_DIRECTORY}"
LOCK_INTERFACE_VERSION: Final[str] = "proofgraph.package-lock/2"
VALIDATOR_LOCK_TYPE: Final[str] = (
    "proofgraph.validator-implementations.lock/1"
)
REPRODUCTION_LOCK_TYPE: Final[str] = (
    "proofgraph.reproduction-commands.lock/1"
)

SEMANTIC_CAPABILITY = "proofgraph.ramsey.r33.semantic_triangle.external"
DIRECT_CAPABILITY = "proofgraph.ramsey.r33.evidence.direct"
CNF_CAPABILITY = "proofgraph.ramsey.r33.evidence.cnf"
INDEPENDENT_CAPABILITY = "proofgraph.ramsey.r33.evidence.independent"
COVERAGE_PRIMARY_CAPABILITY = "proofgraph.ramsey.r33.coverage.primary"
COVERAGE_INDEPENDENT_CAPABILITY = (
    "proofgraph.ramsey.r33.coverage.independent"
)
LEAN_CAPABILITY = "proofgraph.ramsey.r33.claim.lean_kernel"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"

STATEMENT_KIND = "core/FormalStatement@1"
ASSIGNMENT_KIND = "proofgraph.ramsey/RamseyAssignmentCertificate@1"
REFUTATION_KIND = "proofgraph.ramsey/R33RefutationCertificate@1"
ASSEMBLY_KIND = "core/FormalSoundnessBridge@1"
COVERAGE_KIND = "core/CoverageCertificate@1"

RUNNER_PATH = "tools/run_ramsey_r33_campaign.py"
RESULT_REPLAY_PATH = "tools/verify_ramsey_r33_result.py"
RUNTIME_SUPPORT_PATH = "tools/campaign_runtime_support.py"
ARTIFACT_VALIDATOR_PATH = "tools/validate_ramsey_r33_artifact.py"
LOCKER_PATH = "tools/lock_ramsey_r33_package.py"
SOURCE_PATH = f"{PACKAGE_PREFIX}/problem.source.json"
ROOT_STATEMENT_PATH = f"{PACKAGE_PREFIX}/statement.md"
LOWER_STATEMENT_PATH = f"{PACKAGE_PREFIX}/claims/k5_lower.md"
UPPER_STATEMENT_PATH = f"{PACKAGE_PREFIX}/claims/k6_upper.md"
ASSEMBLY_STATEMENT_PATH = f"{PACKAGE_PREFIX}/claims/assembly.md"
EXACT_NEGATION_PATH = f"{PACKAGE_PREFIX}/exact_negation.md"
EXECUTABLE_PATH = f"{PACKAGE_PREFIX}/executable_model.py"
HELPER_PATH = f"{PACKAGE_PREFIX}/_self_contained.py"
DISCOVER_LOWER_PATH = f"{PACKAGE_PREFIX}/discover_lower.py"
DISCOVER_UPPER_PATH = f"{PACKAGE_PREFIX}/discover_upper.py"
DIRECT_PATH = f"{PACKAGE_PREFIX}/verify_direct.py"
CNF_PATH = f"{PACKAGE_PREFIX}/verify_cnf.py"
INDEPENDENT_PATH = f"{PACKAGE_PREFIX}/verify_independent.py"
ASSIGNMENT_SCHEMA_PATH = f"{PACKAGE_PREFIX}/assignment.schema.json"
REFUTATION_SCHEMA_PATH = f"{PACKAGE_PREFIX}/refutation.schema.json"
COUNTEREXAMPLE_SCHEMA_PATH = f"{PACKAGE_PREFIX}/counterexample.schema.json"
SANITY_PATH = f"{PACKAGE_PREFIX}/sanity/examples.json"
VERIFICATION_PATH = f"{PACKAGE_PREFIX}/reproduction/Verification.lean"
AUDIT_WRAPPER_PATH = f"{PACKAGE_PREFIX}/reproduction/Audit.lean"
PACKAGE_LEAN_TOOLCHAIN_PATH = f"{PACKAGE_PREFIX}/lean-toolchain"
PACKAGE_LAKEFILE_PATH = f"{PACKAGE_PREFIX}/lakefile.toml"
TOOLCHAIN_LOCK_PATH = f"{PACKAGE_PREFIX}/toolchain.lock.json"

GENERATED_NAMES = (
    "problem.yaml",
    "acceptance_policy.yaml",
    "validator_registry.yaml",
    "validator_implementations.lock.json",
    "reproduction_commands.lock.json",
    "toolchain.lock.json",
)
TOOLCHAIN_LOCK = {
    "lake": "5.0.0",
    "lean": "4.32.2",
    "lean_toolchain": "leanprover/lean4:v4.32.2",
    "mathlib": "not-used",
    "python_minimum": "3.11",
    "schema_version": 1,
}

RAMSEY_PYTHON_PATHS = (
    "src/proofgraph_ramsey/__init__.py",
    "src/proofgraph_ramsey/errors.py",
    "src/proofgraph_ramsey/wire.py",
    "src/proofgraph_ramsey/scope.py",
    "src/proofgraph_ramsey/artifacts.py",
    "src/proofgraph_ramsey/refutation_models.py",
    "src/proofgraph_ramsey/coverage.py",
    "src/proofgraph_ramsey/coverage_independent.py",
    "src/proofgraph_ramsey/domain_pack.py",
)
CORE_COVERAGE_PATHS = (
    "src/proofgraph/__init__.py",
    "src/proofgraph/errors.py",
    "src/proofgraph/sandbox.py",
    "src/proofgraph/sandbox_worker.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/interfaces.py",
    "src/proofgraph/models.py",
    "src/proofgraph/coverage.py",
)
RECORD_MINTING_PATHS = (
    RUNNER_PATH,
    RUNTIME_SUPPORT_PATH,
    "src/proofgraph/__init__.py",
    "src/proofgraph/runtime.py",
    "src/proofgraph/ledger.py",
    "src/proofgraph/storage.py",
    "src/proofgraph/manifest.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/audit.py",
    "src/proofgraph/bundle.py",
    "src/proofgraph/reproduction.py",
    "src/proofgraph/report.py",
    "src/proofgraph/result_identity.py",
    "src/proofgraph/closure.py",
    "src/proofgraph/graph.py",
    "src/proofgraph/executor.py",
    "src/proofgraph/sandbox.py",
    "src/proofgraph/sandbox_worker.py",
    "src/proofgraph/interfaces.py",
    "src/proofgraph/models.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
)
CLOSURE_PATHS = (
    "src/proofgraph/closure.py",
    "src/proofgraph/graph.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/audit.py",
    "src/proofgraph/coverage.py",
    "src/proofgraph/models.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
)
AUDIT_PATHS = (
    "src/proofgraph/audit.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/models.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
)
REPRODUCER_CORE_PATHS = (
    "src/proofgraph/bundle.py",
    "src/proofgraph/reproduction.py",
    "src/proofgraph/executor.py",
    "src/proofgraph/sandbox.py",
    "src/proofgraph/sandbox_worker.py",
    "src/proofgraph/interfaces.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/models.py",
    "src/proofgraph/errors.py",
)


class LockError(RuntimeError):
    """The R33 package could not be derived or checked exactly."""


def _path_union(*groups: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(path for group in groups for path in group))


def _root(root: Path) -> Path:
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise LockError(f"repository root does not exist: {root}") from exc
    if not resolved.is_dir():
        raise LockError("repository root is not a directory")
    return resolved


def _read(root: Path, relative: str) -> bytes:
    if (
        not relative
        or relative.startswith("/")
        or "\\" in relative
        or any(part in {"", ".", ".."} for part in relative.split("/"))
    ):
        raise LockError(f"unsafe repository-relative path: {relative!r}")
    candidate = root.joinpath(*relative.split("/"))
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise LockError(f"lock input escapes or is missing: {relative}") from exc
    if candidate.is_symlink() or not resolved.is_file():
        raise LockError(f"lock input is not a regular non-symlink file: {relative}")
    return resolved.read_bytes()


def _strict_object(payload: bytes, *, label: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise ValueError(f"duplicate or invalid key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite constant {value!r}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise LockError(f"{label} is not strict JSON: {exc}") from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        raise LockError(f"{label} is not one exact canonical JSON object")
    return value


def _file_set_digest(
    root: Path,
    paths: Sequence[str],
    *,
    domain: str,
    virtual: Mapping[str, bytes] | None = None,
) -> str:
    if not paths or len(paths) != len(set(paths)):
        raise LockError(f"{domain} must name a nonempty unique file set")
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for path in sorted(paths):
        encoded = path.encode("utf-8")
        payload = virtual[path] if virtual is not None and path in virtual else _read(root, path)
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


def _inventory(
    root: Path,
    roles_and_paths: Sequence[tuple[str, str]],
    *,
    virtual: Mapping[str, bytes] | None = None,
) -> tuple[dict[str, Any], ...]:
    seen: set[tuple[str, str]] = set()
    entries: list[dict[str, Any]] = []
    for role, path in roles_and_paths:
        if (role, path) in seen:
            raise LockError(f"duplicate component role/path: {role} {path}")
        seen.add((role, path))
        payload = virtual[path] if virtual is not None and path in virtual else _read(root, path)
        entries.append(
            {
                "byte_length": len(payload),
                "digest": sha256_digest(payload),
                "path": path,
                "role": role,
            }
        )
    return tuple(sorted(entries, key=lambda item: (item["role"], item["path"])))


def _descriptor_digest(kind: str, fields: Mapping[str, Any]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {"descriptor_type": kind, "descriptor_version": 1, **fields}
        )
    )


def _self_digest(value: Mapping[str, Any]) -> dict[str, Any]:
    if "digest" in value:
        raise LockError("self-digest input already has a digest")
    result = {**value, "digest": ""}
    result["digest"] = record_digest(result)
    return result


def _executable_digest(alias: str) -> str:
    selected = shutil.which(alias)
    if selected is None:
        raise LockError(f"required executable is unavailable: {alias}")
    path = Path(selected).resolve(strict=True)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise LockError(f"required executable is not executable: {alias}")
    return sha256_digest(path.read_bytes())


def _lean_executable_digest(root: Path) -> str:
    declaration = _read(root, PACKAGE_LEAN_TOOLCHAIN_PATH)
    if declaration != b"leanprover/lean4:v4.32.2\n":
        raise LockError("R33 Lean toolchain is not exactly v4.32.2")
    encoded = declaration.decode("ascii").strip().replace("/", "--").replace(
        ":", "---"
    )
    elan_home = Path(os.environ.get("ELAN_HOME", str(Path.home() / ".elan")))
    candidate = (elan_home / "toolchains" / encoded / "bin" / "lean").resolve(
        strict=True
    )
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise LockError("the pinned Lean executable is unavailable")
    return sha256_digest(candidate.read_bytes())


def _logical_validator_digest(
    capability: str,
    implementation_closure_digest: str,
    toolchain_digest: str,
    trust: TrustClassification,
) -> str:
    return _descriptor_digest(
        "proofgraph.validator/3",
        {
            "capability": capability,
            "implementation_closure_digest": implementation_closure_digest,
            "supported_trust_classification": trust.value,
            "toolchain_digest": toolchain_digest,
        },
    )


def _workflow_entry(
    root: Path,
    *,
    capability: str,
    commands: tuple[ValidatorCommandSpec, ...],
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    toolchain_digest: str,
    trust: TrustClassification,
    virtual: Mapping[str, bytes],
) -> tuple[ValidatorEntry, dict[str, Any], ValidatorWorkflowSpec]:
    implementation_closure_digest = _file_set_digest(
        root,
        implementation_paths,
        domain=f"validator implementation closure:{capability}",
        virtual=virtual,
    )
    validator_digest = _logical_validator_digest(
        capability, implementation_closure_digest, toolchain_digest, trust
    )
    workflow = ValidatorWorkflowSpec(
        validator_digest=validator_digest,
        toolchain_digest=toolchain_digest,
        command_spec_digests=tuple(command.digest for command in commands),
    ).with_digest()
    entry = ValidatorEntry(
        capability=capability,
        validator_digest=validator_digest,
        implementation_digest=workflow.digest,
        toolchain_digest=toolchain_digest,
        supported_trust_classification=trust,
    )
    return (
        entry,
        {
            **entry.to_dict(),
            "implementation_closure_digest": implementation_closure_digest,
            "implementation_paths": list(implementation_paths),
            "toolchain_paths": list(toolchain_paths),
        },
        workflow,
    )


def _direct_entry(
    root: Path,
    *,
    capability: str,
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    trust: TrustClassification,
    virtual: Mapping[str, bytes],
) -> tuple[ValidatorEntry, dict[str, Any]]:
    implementation_digest = _file_set_digest(
        root,
        implementation_paths,
        domain=f"validator implementation:{capability}",
        virtual=virtual,
    )
    toolchain_digest = _file_set_digest(
        root,
        toolchain_paths,
        domain=f"validator toolchain:{capability}",
        virtual=virtual,
    )
    validator_digest = _descriptor_digest(
        "proofgraph.validator/1",
        {
            "capability": capability,
            "implementation_digest": implementation_digest,
            "supported_trust_classification": trust.value,
            "toolchain_digest": toolchain_digest,
        },
    )
    entry = ValidatorEntry(
        capability=capability,
        validator_digest=validator_digest,
        implementation_digest=implementation_digest,
        toolchain_digest=toolchain_digest,
        supported_trust_classification=trust,
    )
    return entry, {
        **entry.to_dict(),
        "implementation_closure_digest": implementation_digest,
        "implementation_paths": list(implementation_paths),
        "toolchain_paths": list(toolchain_paths),
    }


def _reproducer_entry(
    root: Path,
    *,
    level: ReproductionLevel,
    command: BundleCommand,
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    virtual: Mapping[str, bytes],
) -> tuple[ReproducerEntry, dict[str, Any]]:
    implementation_digest = _file_set_digest(
        root,
        implementation_paths,
        domain=f"reproducer implementation:{level.value}",
        virtual=virtual,
    )
    toolchain_digest = _file_set_digest(
        root,
        toolchain_paths,
        domain=f"reproducer toolchain:{level.value}",
        virtual=virtual,
    )
    runner_digest = _descriptor_digest(
        "proofgraph.reproducer/1",
        {
            "implementation_digest": implementation_digest,
            "level": level.value,
            "toolchain_digest": toolchain_digest,
        },
    )
    entry = ReproducerEntry(
        level=level,
        runner_digest=runner_digest,
        allowed_command_digests=(command.command_digest,),
        implementation_digest=implementation_digest,
        toolchain_digest=toolchain_digest,
    )
    return entry, {
        **entry.to_dict(),
        "implementation_paths": list(implementation_paths),
        "toolchain_paths": list(toolchain_paths),
    }


def _source_definition(root: Path) -> dict[str, Any]:
    source = _strict_object(_read(root, SOURCE_PATH), label="R33 problem source")
    expected = {
        "citation": "Classical diagonal Ramsey calibration R(3,3)=6",
        "evidence_artifact_kinds": {
            "k5_lower": ASSIGNMENT_KIND,
            "k6_upper": REFUTATION_KIND,
        },
        "executable_model_path": "executable_model.py",
        "formal_module": "ProofGraphRamseyR33Calibration",
        "formal_theorem": "ProofGraphRamseyR33Calibration.target",
        "id": PACKAGE_ID,
        "lean_model_path": "reproduction/Verification.lean",
        "open_status_checked_at": "2026-08-12",
        "parameters": {
            "conventions": {
                "cnf_encoding": "triangle-order-negative-then-positive-dimacs-v1",
                "edge_order": "lexicographic-upper-triangle",
                "edge_variables": "positive-is-red",
                "finite_complete_undirected": True,
                "triangle_order": "lexicographic",
                "variable_encoding": "lex-edge-order-red-bit-lsb-first-v1",
            },
            "target_region": {
                "obligations": ["k5_lower_boundary", "k6_upper_boundary"],
                "schema_version": 1,
                "scope_type": "r33-boundary-obligation-set-v1",
            },
            "variables": [
                {
                    "name": "coloring",
                    "type": "red-blue complete-graph edge coloring",
                }
            ],
        },
        "schema_version": 1,
        "symmetries": ["vertex relabeling"],
        "version": "1.0.0",
    }
    if source != expected:
        raise LockError("problem.source.json differs from the exact R33 definition")
    return source


def _commands(root: Path) -> tuple[BundleCommand, BundleCommand]:
    return (
        BundleCommand.create(
            level=ReproductionLevel.RESULT_VERIFICATION,
            argv=("python3", "verify_result.py"),
            executable_digest=_executable_digest("python3"),
            cwd=".",
            expected_exit_code=0,
            timeout_seconds=60,
            memory_bytes=536_870_912,
            process_limit=1,
        ),
        BundleCommand.create(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            argv=("lean", "-j", "1", "Verification.lean"),
            executable_digest=_lean_executable_digest(root),
            cwd=".",
            expected_exit_code=0,
            timeout_seconds=60,
            memory_bytes=8_589_934_592,
            process_limit=1,
        ),
    )


def _package_outputs(root: Path) -> dict[Path, bytes]:
    """Build the exact output set from frozen semantic/implementation inputs."""

    package_root = root / PACKAGE_RELATIVE
    if package_root.is_symlink() or not package_root.is_dir():
        raise LockError("R33 package root is missing or is a symlink")
    for path in (
        RUNNER_PATH,
        RESULT_REPLAY_PATH,
        ARTIFACT_VALIDATOR_PATH,
        ASSEMBLY_STATEMENT_PATH,
    ):
        _read(root, path)
    source = _source_definition(root)
    verification = _read(root, VERIFICATION_PATH)
    audit_wrapper = _read(root, AUDIT_WRAPPER_PATH)
    try:
        verification_text = verification.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise LockError("standalone R33 Lean source is not UTF-8") from exc
    if re.search(r"\b(?:sorry|admit|axiom|unsafe|native_decide)\b", verification_text):
        raise LockError("standalone R33 Lean source contains a proof escape")
    for marker in (
        "theorem assignment220_noMonochromaticTriangle :",
        "theorem everyK6ColoringHasMonochromaticTriangle_structural",
        "theorem operationalBoundary_to_leastOrder",
        "theorem target : IsLeastRamsey33Order 6 :=",
    ):
        if verification_text.count(marker) != 1:
            raise LockError(f"standalone R33 Lean source lacks exact marker: {marker}")

    toolchain_payload = canonical_json_bytes(TOOLCHAIN_LOCK) + b"\n"
    virtual = {TOOLCHAIN_LOCK_PATH: toolchain_payload}
    python_toolchain = (PACKAGE_LEAN_TOOLCHAIN_PATH, TOOLCHAIN_LOCK_PATH)
    lean_toolchain = (
        PACKAGE_LEAN_TOOLCHAIN_PATH,
        PACKAGE_LAKEFILE_PATH,
        TOOLCHAIN_LOCK_PATH,
    )
    python_toolchain_digest = _file_set_digest(
        root,
        python_toolchain,
        domain="R33 Python toolchain",
        virtual=virtual,
    )
    lean_toolchain_digest = _file_set_digest(
        root,
        lean_toolchain,
        domain="R33 Lean toolchain",
        virtual=virtual,
    )
    python_executable_digest = _executable_digest("python3")
    lean_executable_digest = _lean_executable_digest(root)
    python_limits = {
        "memory_bytes": 268_435_456,
        "process_limit": 1,
        "timeout_seconds": 10,
    }
    evidence_limits = {
        "memory_bytes": 536_870_912,
        "process_limit": 1,
        "timeout_seconds": 30,
    }
    lean_limits = {
        "memory_bytes": 8_589_934_592,
        "process_limit": 1,
        "timeout_seconds": 60,
    }

    semantic_command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=sha256_digest(
            _read(root, ARTIFACT_VALIDATOR_PATH)
        ),
        stage_toolchain_digest=python_toolchain_digest,
        executable_alias="python3",
        executable_digest=python_executable_digest,
        argv_template=(
            "python3",
            "{validator_program}",
            "semantic",
            "{artifact_envelope}",
            "{artifact_payload}",
            "{root_statement}",
            "{lower_statement}",
            "{upper_statement}",
            "{assembly_statement}",
            "{executable_model}",
            "{sanity_suite}",
            "{semantic_source}",
            "{semantic_spec}",
            "{semantic_schema}",
        ),
        input_layout={
            "validator_program": "validator.py",
            "artifact_envelope": "artifact.json",
            "artifact_payload": "payload.bin",
            "root_statement": "claims/root.md",
            "lower_statement": "claims/k5_lower.md",
            "upper_statement": "claims/k6_upper.md",
            "assembly_statement": "claims/assembly.md",
            "executable_model": "executable_model.py",
            "sanity_suite": "sanity/examples.json",
            "self_contained_helper": "_self_contained.py",
            "semantic_source": "semantic/problem.source.json",
            "semantic_spec": "semantic/Verification.lean",
            "semantic_schema": "semantic/counterexample.schema.json",
        },
        fixed_input_digests={
            "validator_program": sha256_digest(_read(root, ARTIFACT_VALIDATOR_PATH)),
            "root_statement": sha256_digest(_read(root, ROOT_STATEMENT_PATH)),
            "lower_statement": sha256_digest(_read(root, LOWER_STATEMENT_PATH)),
            "upper_statement": sha256_digest(_read(root, UPPER_STATEMENT_PATH)),
            "assembly_statement": sha256_digest(
                _read(root, ASSEMBLY_STATEMENT_PATH)
            ),
            "executable_model": sha256_digest(_read(root, EXECUTABLE_PATH)),
            "sanity_suite": sha256_digest(_read(root, SANITY_PATH)),
            "self_contained_helper": sha256_digest(_read(root, HELPER_PATH)),
            "semantic_source": sha256_digest(_read(root, SOURCE_PATH)),
            "semantic_spec": sha256_digest(_read(root, VERIFICATION_PATH)),
            "semantic_schema": sha256_digest(
                _read(root, COUNTEREXAMPLE_SCHEMA_PATH)
            ),
        },
        dynamic_input_roles=("artifact_envelope", "artifact_payload"),
        required_upstream_bindings={},
        passive_input_roles=("self_contained_helper",),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
        expected_exit_code=0,
        environment={},
        resource_limits=python_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()

    def evidence_command(checker_path: str) -> ValidatorCommandSpec:
        return ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=sha256_digest(
                _read(root, ARTIFACT_VALIDATOR_PATH)
            ),
            stage_toolchain_digest=python_toolchain_digest,
            executable_alias="python3",
            executable_digest=python_executable_digest,
            argv_template=(
                "python3",
                "{validator_program}",
                "evidence",
                "{artifact_envelope}",
                "{artifact_payload}",
                "{evidence_checker}",
                "{semantic_source}",
                "{semantic_root}",
                "{semantic_executable}",
                "{semantic_spec}",
                "{semantic_schema}",
                "{semantic_sanity}",
            ),
            input_layout={
                "validator_program": "validator.py",
                "artifact_envelope": "artifact.json",
                "artifact_payload": "payload.bin",
                "evidence_checker": Path(checker_path).name,
                "self_contained_helper": "_self_contained.py",
                "semantic_source": "semantic/problem.source.json",
                "semantic_root": "semantic/statement.md",
                "semantic_executable": "semantic/executable_model.py",
                "semantic_spec": "semantic/Verification.lean",
                "semantic_schema": "semantic/counterexample.schema.json",
                "semantic_sanity": "semantic/examples.json",
            },
            fixed_input_digests={
                "validator_program": sha256_digest(
                    _read(root, ARTIFACT_VALIDATOR_PATH)
                ),
                "evidence_checker": sha256_digest(_read(root, checker_path)),
                "self_contained_helper": sha256_digest(_read(root, HELPER_PATH)),
                "semantic_source": sha256_digest(_read(root, SOURCE_PATH)),
                "semantic_root": sha256_digest(_read(root, ROOT_STATEMENT_PATH)),
                "semantic_executable": sha256_digest(_read(root, EXECUTABLE_PATH)),
                "semantic_spec": sha256_digest(_read(root, VERIFICATION_PATH)),
                "semantic_schema": sha256_digest(
                    _read(root, COUNTEREXAMPLE_SCHEMA_PATH)
                ),
                "semantic_sanity": sha256_digest(_read(root, SANITY_PATH)),
            },
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={},
            passive_input_roles=("self_contained_helper",),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits=evidence_limits,
            network_policy={"mode": "disabled"},
        ).with_digest()

    direct_command = evidence_command(DIRECT_PATH)
    cnf_command = evidence_command(CNF_PATH)
    independent_command = evidence_command(INDEPENDENT_PATH)
    if len({direct_command.digest, cnf_command.digest, independent_command.digest}) != 3:
        raise LockError("R33 evidence workflows do not have distinct command identities")

    def coverage_command(checker_path: str) -> ValidatorCommandSpec:
        closure_paths = _path_union(CORE_COVERAGE_PATHS, RAMSEY_PYTHON_PATHS)
        passive_paths = tuple(path for path in closure_paths if path != checker_path)
        passive_roles = tuple(f"support_{index:02d}" for index in range(len(passive_paths)))
        layout = {
            "validator_program": "validator.py",
            "artifact_envelope": "artifact.json",
            "artifact_payload": "payload.bin",
            "coverage_checker": checker_path.removeprefix("src/"),
            **{
                role: path.removeprefix("src/")
                for role, path in zip(passive_roles, passive_paths, strict=True)
            },
            "semantic_source": "semantic/problem.source.json",
            "semantic_root": "semantic/statement.md",
            "semantic_executable": "semantic/executable_model.py",
            "semantic_spec": "semantic/Verification.lean",
            "semantic_schema": "semantic/counterexample.schema.json",
            "semantic_sanity": "semantic/examples.json",
        }
        fixed = {
            "validator_program": sha256_digest(_read(root, ARTIFACT_VALIDATOR_PATH)),
            "coverage_checker": sha256_digest(_read(root, checker_path)),
            **{
                role: sha256_digest(_read(root, path))
                for role, path in zip(passive_roles, passive_paths, strict=True)
            },
            "semantic_source": sha256_digest(_read(root, SOURCE_PATH)),
            "semantic_root": sha256_digest(_read(root, ROOT_STATEMENT_PATH)),
            "semantic_executable": sha256_digest(_read(root, EXECUTABLE_PATH)),
            "semantic_spec": sha256_digest(_read(root, VERIFICATION_PATH)),
            "semantic_schema": sha256_digest(
                _read(root, COUNTEREXAMPLE_SCHEMA_PATH)
            ),
            "semantic_sanity": sha256_digest(_read(root, SANITY_PATH)),
        }
        return ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=sha256_digest(
                _read(root, ARTIFACT_VALIDATOR_PATH)
            ),
            stage_toolchain_digest=python_toolchain_digest,
            executable_alias="python3",
            executable_digest=python_executable_digest,
            argv_template=(
                "python3",
                "{validator_program}",
                "coverage",
                "{artifact_envelope}",
                "{artifact_payload}",
                "{coverage_checker}",
                "{semantic_source}",
                "{semantic_root}",
                "{semantic_executable}",
                "{semantic_spec}",
                "{semantic_schema}",
                "{semantic_sanity}",
            ),
            input_layout=layout,
            fixed_input_digests=fixed,
            dynamic_input_roles=("artifact_envelope", "artifact_payload"),
            required_upstream_bindings={},
            passive_input_roles=passive_roles,
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits=python_limits,
            network_policy={"mode": "disabled"},
        ).with_digest()

    coverage_primary_command = coverage_command(
        "src/proofgraph_ramsey/coverage.py"
    )
    coverage_independent_command = coverage_command(
        "src/proofgraph_ramsey/coverage_independent.py"
    )
    if coverage_primary_command.digest == coverage_independent_command.digest:
        raise LockError("primary and independent coverage workflows collide")

    lean_build_command = ValidatorCommandSpec(
        stage="lean_build",
        stage_implementation_digest=sha256_digest(verification),
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="lean",
        executable_digest=lean_executable_digest,
        argv_template=(
            "lean",
            "-j",
            "1",
            "-o",
            "../output/Verification.olean",
            "{locked_spec}",
        ),
        input_layout={"locked_spec": "Verification.lean"},
        fixed_input_digests={"locked_spec": sha256_digest(verification)},
        dynamic_input_roles=(),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.OUTPUT,
        result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
        expected_exit_code=0,
        environment={"LEAN_NUM_THREADS": "1"},
        resource_limits=lean_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()
    lean_audit_command = ValidatorCommandSpec(
        stage="lean_audit",
        stage_implementation_digest=sha256_digest(audit_wrapper),
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="lean",
        executable_digest=lean_executable_digest,
        argv_template=("lean", "-j", "1", "{audit_wrapper}"),
        input_layout={
            "audit_wrapper": "Audit.lean",
            "compiled_spec": "Verification.olean",
        },
        fixed_input_digests={"audit_wrapper": sha256_digest(audit_wrapper)},
        dynamic_input_roles=(),
        required_upstream_bindings={
            "compiled_spec": ValidatorUpstreamBinding(
                stage="lean_build", channel=ValidatorUpstreamChannel.RESULT
            )
        },
        passive_input_roles=("compiled_spec",),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
        expected_exit_code=0,
        environment={"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."},
        resource_limits=lean_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()
    lean_binding_command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=sha256_digest(
            _read(root, ARTIFACT_VALIDATOR_PATH)
        ),
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="python3",
        executable_digest=python_executable_digest,
        argv_template=(
            "python3",
            "{validator_program}",
            "lean",
            "{artifact_envelope}",
            "{artifact_payload}",
            "{root_statement}",
            "{lower_statement}",
            "{upper_statement}",
            "{assembly_statement}",
            "{locked_spec}",
            "{build_output}",
            "{validator_context}",
            "{semantic_source}",
            "{semantic_executable}",
            "{semantic_schema}",
            "{semantic_sanity}",
        ),
        input_layout={
            "validator_program": "validator.py",
            "artifact_envelope": "artifact.json",
            "artifact_payload": "payload.bin",
            "root_statement": "claims/root.md",
            "lower_statement": "claims/k5_lower.md",
            "upper_statement": "claims/k6_upper.md",
            "assembly_statement": "claims/assembly.md",
            "locked_spec": "Verification.lean",
            "build_output": "build-output.bin",
            "validator_context": "context.json",
            "semantic_source": "semantic/problem.source.json",
            "semantic_executable": "semantic/executable_model.py",
            "semantic_schema": "semantic/counterexample.schema.json",
            "semantic_sanity": "semantic/examples.json",
        },
        fixed_input_digests={
            "validator_program": sha256_digest(_read(root, ARTIFACT_VALIDATOR_PATH)),
            "root_statement": sha256_digest(_read(root, ROOT_STATEMENT_PATH)),
            "lower_statement": sha256_digest(_read(root, LOWER_STATEMENT_PATH)),
            "upper_statement": sha256_digest(_read(root, UPPER_STATEMENT_PATH)),
            "assembly_statement": sha256_digest(
                _read(root, ASSEMBLY_STATEMENT_PATH)
            ),
            "locked_spec": sha256_digest(verification),
            "semantic_source": sha256_digest(_read(root, SOURCE_PATH)),
            "semantic_executable": sha256_digest(_read(root, EXECUTABLE_PATH)),
            "semantic_schema": sha256_digest(
                _read(root, COUNTEREXAMPLE_SCHEMA_PATH)
            ),
            "semantic_sanity": sha256_digest(_read(root, SANITY_PATH)),
        },
        dynamic_input_roles=(
            "artifact_envelope",
            "artifact_payload",
            "validator_context",
        ),
        required_upstream_bindings={
            "build_output": ValidatorUpstreamBinding(
                stage="lean_audit", channel=ValidatorUpstreamChannel.RESULT
            )
        },
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_INLINE,
        expected_exit_code=0,
        environment={},
        resource_limits=python_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()

    semantic_paths = _path_union(
        (
            LOCKER_PATH,
            ARTIFACT_VALIDATOR_PATH,
            SOURCE_PATH,
            ROOT_STATEMENT_PATH,
            LOWER_STATEMENT_PATH,
            UPPER_STATEMENT_PATH,
            ASSEMBLY_STATEMENT_PATH,
            EXACT_NEGATION_PATH,
            EXECUTABLE_PATH,
            HELPER_PATH,
            ASSIGNMENT_SCHEMA_PATH,
            REFUTATION_SCHEMA_PATH,
            COUNTEREXAMPLE_SCHEMA_PATH,
            SANITY_PATH,
            VERIFICATION_PATH,
        ),
        RAMSEY_PYTHON_PATHS,
        RECORD_MINTING_PATHS,
    )
    semantic_identity_paths = (
        SOURCE_PATH,
        ROOT_STATEMENT_PATH,
        EXECUTABLE_PATH,
        VERIFICATION_PATH,
        COUNTEREXAMPLE_SCHEMA_PATH,
        SANITY_PATH,
    )
    evidence_base = _path_union(
        (ARTIFACT_VALIDATOR_PATH, HELPER_PATH),
        semantic_identity_paths,
        RECORD_MINTING_PATHS,
    )
    direct_paths = _path_union((DIRECT_PATH,), evidence_base)
    cnf_paths = _path_union((CNF_PATH,), evidence_base)
    independent_paths = _path_union((INDEPENDENT_PATH,), evidence_base)
    coverage_base = _path_union(
        (ARTIFACT_VALIDATOR_PATH,),
        semantic_identity_paths,
        CORE_COVERAGE_PATHS,
        RECORD_MINTING_PATHS,
    )
    coverage_primary_paths = _path_union(
        ("src/proofgraph_ramsey/coverage.py",),
        RAMSEY_PYTHON_PATHS,
        coverage_base,
    )
    coverage_independent_paths = _path_union(
        ("src/proofgraph_ramsey/coverage_independent.py",),
        RAMSEY_PYTHON_PATHS,
        coverage_base,
    )
    lean_source_paths = (
        f"{PACKAGE_PREFIX}/lean/ProofGraphRamseyR33Calibration.lean",
        f"{PACKAGE_PREFIX}/lean/ProofGraphRamseyR33Calibration/Spec.lean",
        f"{PACKAGE_PREFIX}/lean/ProofGraphRamseyR33Calibration/Audit.lean",
        VERIFICATION_PATH,
        AUDIT_WRAPPER_PATH,
    )
    lean_paths = _path_union(
        (
            ARTIFACT_VALIDATOR_PATH,
            ROOT_STATEMENT_PATH,
            LOWER_STATEMENT_PATH,
            UPPER_STATEMENT_PATH,
            ASSEMBLY_STATEMENT_PATH,
        ),
        semantic_identity_paths,
        lean_source_paths,
        RECORD_MINTING_PATHS,
    )

    workflow_items = (
        _workflow_entry(
            root,
            capability=SEMANTIC_CAPABILITY,
            commands=(semantic_command,),
            implementation_paths=semantic_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
        _workflow_entry(
            root,
            capability=DIRECT_CAPABILITY,
            commands=(direct_command,),
            implementation_paths=direct_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
        _workflow_entry(
            root,
            capability=CNF_CAPABILITY,
            commands=(cnf_command,),
            implementation_paths=cnf_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
        _workflow_entry(
            root,
            capability=INDEPENDENT_CAPABILITY,
            commands=(independent_command,),
            implementation_paths=independent_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
        _workflow_entry(
            root,
            capability=COVERAGE_PRIMARY_CAPABILITY,
            commands=(coverage_primary_command,),
            implementation_paths=coverage_primary_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
        _workflow_entry(
            root,
            capability=COVERAGE_INDEPENDENT_CAPABILITY,
            commands=(coverage_independent_command,),
            implementation_paths=coverage_independent_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
        _workflow_entry(
            root,
            capability=LEAN_CAPABILITY,
            commands=(lean_build_command, lean_audit_command, lean_binding_command),
            implementation_paths=lean_paths,
            toolchain_paths=lean_toolchain,
            toolchain_digest=lean_toolchain_digest,
            trust=TrustClassification.LEAN_KERNEL_VERIFIED,
            virtual=virtual,
        ),
    )
    direct_items = (
        _direct_entry(
            root,
            capability=CLOSURE_CAPABILITY,
            implementation_paths=_path_union(CLOSURE_PATHS, RECORD_MINTING_PATHS),
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
        _direct_entry(
            root,
            capability=AUDIT_CAPABILITY,
            implementation_paths=_path_union(AUDIT_PATHS, RECORD_MINTING_PATHS),
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED,
            virtual=virtual,
        ),
    )
    validator_entries = tuple(item[0] for item in (*workflow_items, *direct_items))
    validator_locks = tuple(item[1] for item in (*workflow_items, *direct_items))
    workflows = tuple(item[2] for item in workflow_items)
    command_specs = (
        semantic_command,
        direct_command,
        cnf_command,
        independent_command,
        coverage_primary_command,
        coverage_independent_command,
        lean_build_command,
        lean_audit_command,
        lean_binding_command,
    )

    result_command, build_command = _commands(root)
    result_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        RECORD_MINTING_PATHS,
        CORE_COVERAGE_PATHS,
        RAMSEY_PYTHON_PATHS,
        (
            RESULT_REPLAY_PATH,
            ARTIFACT_VALIDATOR_PATH,
            LOCKER_PATH,
            DIRECT_PATH,
            CNF_PATH,
            INDEPENDENT_PATH,
            HELPER_PATH,
            VERIFICATION_PATH,
            AUDIT_WRAPPER_PATH,
        ),
    )
    build_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        RECORD_MINTING_PATHS,
        lean_source_paths,
    )
    reproducer_items = (
        _reproducer_entry(
            root,
            level=ReproductionLevel.RESULT_VERIFICATION,
            command=result_command,
            implementation_paths=result_paths,
            toolchain_paths=lean_toolchain,
            virtual=virtual,
        ),
        _reproducer_entry(
            root,
            level=ReproductionLevel.BUILD_REPRODUCTION,
            command=build_command,
            implementation_paths=build_paths,
            toolchain_paths=lean_toolchain,
            virtual=virtual,
        ),
    )
    registry = ValidatorRegistry(
        validator_entries=validator_entries,
        reproducer_entries=tuple(item[0] for item in reproducer_items),
    ).with_digest()
    policy = AcceptancePolicy(
        version="ramsey-r33-calibration-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind=STATEMENT_KIND,
                required_capabilities=(SEMANTIC_CAPABILITY, LEAN_CAPABILITY),
            ),
            ArtifactValidationRequirement(
                artifact_kind=ASSIGNMENT_KIND,
                required_capabilities=(
                    DIRECT_CAPABILITY,
                    CNF_CAPABILITY,
                    INDEPENDENT_CAPABILITY,
                ),
            ),
            ArtifactValidationRequirement(
                artifact_kind=REFUTATION_KIND,
                required_capabilities=(
                    DIRECT_CAPABILITY,
                    CNF_CAPABILITY,
                    INDEPENDENT_CAPABILITY,
                ),
            ),
            ArtifactValidationRequirement(
                artifact_kind=ASSEMBLY_KIND,
                required_capabilities=(SEMANTIC_CAPABILITY, LEAN_CAPABILITY),
            ),
            ArtifactValidationRequirement(
                artifact_kind=COVERAGE_KIND,
                required_capabilities=(
                    COVERAGE_PRIMARY_CAPABILITY,
                    COVERAGE_INDEPENDENT_CAPABILITY,
                ),
            ),
        ),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="not-used",
        result_verification_required=True,
        build_reproduction_required=True,
        independent_second_check_required=True,
    ).with_digest()
    fingerprint = compute_semantic_fingerprint(
        source_snapshot_bytes=_read(root, ROOT_STATEMENT_PATH),
        executable_model_bytes=_read(root, EXECUTABLE_PATH),
        lean_spec_bytes=verification,
        parameters=source["parameters"],
        formal_module=source["formal_module"],
        formal_theorem=source["formal_theorem"],
        executable_model_path=source["executable_model_path"],
        lean_model_path=source["lean_model_path"],
        symmetries=tuple(source["symmetries"]),
        counterexample_schema_bytes=_read(root, COUNTEREXAMPLE_SCHEMA_PATH),
        sanity_suite_bytes=_read(root, SANITY_PATH),
    )
    manifest = ProblemManifest(
        id=source["id"],
        version=source["version"],
        source={
            "citation": source["citation"],
            "open_status_checked_at": source["open_status_checked_at"],
            "statement_snapshot": "statement.md",
        },
        parameters=source["parameters"],
        formal_target={
            "module": source["formal_module"],
            "specification_hash": fingerprint,
            "theorem": source["formal_theorem"],
        },
        acceptance_policy_digest=policy.digest,
        models={
            "executable": source["executable_model_path"],
            "lean": source["lean_model_path"],
        },
        symmetries=tuple(source["symmetries"]),
    )

    all_bound = _path_union(
        semantic_paths,
        direct_paths,
        cnf_paths,
        independent_paths,
        coverage_primary_paths,
        coverage_independent_paths,
        lean_paths,
        CLOSURE_PATHS,
        AUDIT_PATHS,
        result_paths,
        build_paths,
        python_toolchain,
        lean_toolchain,
        (DISCOVER_LOWER_PATH, DISCOVER_UPPER_PATH),
    )
    named_roles = {
        LOCKER_PATH: "lock_generator",
        RUNNER_PATH: "campaign_runner",
        RESULT_REPLAY_PATH: "result_replay_validator",
        RUNTIME_SUPPORT_PATH: "campaign_runtime_support",
        ARTIFACT_VALIDATOR_PATH: "artifact_validator",
        ROOT_STATEMENT_PATH: "root_statement_snapshot",
        LOWER_STATEMENT_PATH: "lower_statement_snapshot",
        UPPER_STATEMENT_PATH: "upper_statement_snapshot",
        ASSEMBLY_STATEMENT_PATH: "assembly_statement_snapshot",
        EXACT_NEGATION_PATH: "exact_negation_snapshot",
        EXECUTABLE_PATH: "executable_model",
        HELPER_PATH: "package_checker_helper",
        DISCOVER_LOWER_PATH: "untrusted_lower_generator",
        DISCOVER_UPPER_PATH: "untrusted_upper_generator",
        DIRECT_PATH: "direct_checker",
        CNF_PATH: "cnf_checker",
        INDEPENDENT_PATH: "independent_checker",
        VERIFICATION_PATH: "standalone_lean_verification",
        AUDIT_WRAPPER_PATH: "lean_audit_wrapper",
        TOOLCHAIN_LOCK_PATH: "package_toolchain_lock",
        PACKAGE_LEAN_TOOLCHAIN_PATH: "package_lean_toolchain",
        PACKAGE_LAKEFILE_PATH: "package_lake_configuration",
    }
    for path in all_bound:
        named_roles.setdefault(path, "bound_implementation_dependency")
    components = _inventory(
        root,
        tuple((role, path) for path, role in named_roles.items()),
        virtual=virtual,
    )
    validator_lock = _self_digest(
        {
            "command_specs": tuple(item.to_dict() for item in command_specs),
            "components": components,
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": PACKAGE_ID,
            "schema_version": 1,
            "type": VALIDATOR_LOCK_TYPE,
            "validator_entries": validator_locks,
            "workflow_specs": tuple(item.to_dict() for item in workflows),
        }
    )
    reproduction_lock = _self_digest(
        {
            "commands": (result_command.to_dict(), build_command.to_dict()),
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": PACKAGE_ID,
            "reproducer_entries": tuple(item[1] for item in reproducer_items),
            "schema_version": 1,
            "type": REPRODUCTION_LOCK_TYPE,
        }
    )
    values: dict[str, Any] = {
        "problem.yaml": manifest.to_dict(),
        "acceptance_policy.yaml": policy.to_dict(),
        "validator_registry.yaml": registry.to_dict(),
        "validator_implementations.lock.json": validator_lock,
        "reproduction_commands.lock.json": reproduction_lock,
    }
    outputs = {
        PACKAGE_RELATIVE / name: canonical_json_bytes(values[name])
        for name in GENERATED_NAMES[:-1]
    }
    outputs[PACKAGE_RELATIVE / "toolchain.lock.json"] = toolchain_payload
    return outputs


def build_outputs(root: Path = DEFAULT_ROOT) -> dict[Path, bytes]:
    """Return exact generated bytes without modifying the repository."""

    resolved = _root(root)
    return dict(
        sorted(_package_outputs(resolved).items(), key=lambda item: item[0].as_posix())
    )


def check_outputs(root: Path = DEFAULT_ROOT) -> tuple[str, ...]:
    """Return deterministic lock/source mismatch descriptions."""

    resolved = _root(root)
    try:
        outputs = build_outputs(resolved)
    except LockError as exc:
        return (f"lock derivation failed: {exc}",)
    failures: list[str] = []
    for relative, expected in outputs.items():
        try:
            actual = _read(resolved, relative.as_posix())
        except LockError as exc:
            failures.append(f"{relative.as_posix()}: missing or unreadable ({exc})")
            continue
        if actual != expected:
            failures.append(f"{relative.as_posix()}: frozen bytes differ")
    return tuple(failures)


def _approval_paths(root: Path) -> tuple[Path, ...]:
    found: set[Path] = set()
    package = root / PACKAGE_RELATIVE
    for candidate in package.rglob("*"):
        if candidate.is_file() and "approval" in candidate.name.casefold():
            found.add(candidate.relative_to(root))
    approvals = root / "approvals"
    if approvals.is_dir() and not approvals.is_symlink():
        for candidate in approvals.rglob("*"):
            if candidate.is_symlink() or not candidate.is_file():
                continue
            try:
                value = _strict_object(
                    candidate.read_bytes(), label=f"approval {candidate.name}"
                )
            except LockError:
                continue
            if value.get("problem_id") == PACKAGE_ID:
                found.add(candidate.relative_to(root))
    return tuple(sorted(found, key=lambda path: path.as_posix()))


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def write_outputs(root: Path = DEFAULT_ROOT) -> tuple[Path, ...]:
    """Write the derived package locks, but never after an approval."""

    resolved = _root(root)
    approvals = _approval_paths(resolved)
    if approvals:
        raise LockError(
            "refusing --write because an approval binds this package: "
            + ", ".join(path.as_posix() for path in approvals)
        )
    outputs = build_outputs(resolved)
    for relative, payload in outputs.items():
        _atomic_write(resolved / relative, payload)
    return tuple(outputs)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="check only (default)")
    modes.add_argument("--write", action="store_true", help="write generated files")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        if arguments.write:
            for path in write_outputs(arguments.root):
                print(f"wrote {path.as_posix()}")
            return 0
        failures = check_outputs(arguments.root)
        if failures:
            for failure in failures:
                print(failure, file=sys.stderr)
            return 1
        print("R33 package locks are current")
        return 0
    except (LockError, OSError, TypeError, ValueError) as exc:
        print(f"R33 package lock error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
