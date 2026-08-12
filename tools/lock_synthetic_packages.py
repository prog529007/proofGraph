#!/usr/bin/env python3
"""Deterministically lock the two pending synthetic problem packages.

The command is read-only unless ``--write`` is supplied.  It deliberately
does not create, infer, or update a semantic-lock approval.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any, Iterable, Mapping, Sequence


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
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


LOCK_INTERFACE_VERSION = "proofgraph.synthetic-package-lock/1"
VALIDATOR_LOCK_TYPE = "proofgraph.validator-implementations.lock/1"
REPRODUCTION_LOCK_TYPE = "proofgraph.reproduction-commands.lock/1"

GENERATED_NAMES = (
    "problem.yaml",
    "acceptance_policy.yaml",
    "validator_registry.yaml",
    "validator_implementations.lock.json",
    "reproduction_commands.lock.json",
)

SEMANTIC_CAPABILITY = "synthetic.semantic_triangle.external"
CANDIDATE_CAPABILITY = "synthetic.candidate.external"
LEAN_CAPABILITY = "synthetic.claim.lean_kernel"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"
RESULT_REPLAY_IMPLEMENTATION_PATH = "tools/verify_synthetic_result.py"
ARTIFACT_VALIDATOR_IMPLEMENTATION_PATH = "tools/validate_synthetic_artifact.py"


def _path_union(*groups: Sequence[str]) -> tuple[str, ...]:
    """Return a stable, duplicate-free union for exact dependency closures."""

    return tuple(dict.fromkeys(path for group in groups for path in group))


RECORD_MINTING_IMPLEMENTATION_PATHS = (
    "tools/run_synthetic_campaign.py",
    "src/proofgraph/runtime.py",
    "src/proofgraph/ledger.py",
    "src/proofgraph/storage.py",
    "src/proofgraph/manifest.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/audit.py",
    "src/proofgraph/bundle.py",
    "src/proofgraph/reproduction.py",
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

CLOSURE_IMPLEMENTATION_PATHS = (
    "src/proofgraph/closure.py",
    "src/proofgraph/graph.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/audit.py",
    "src/proofgraph/coverage.py",
    "src/proofgraph/models.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
)
AUDIT_IMPLEMENTATION_PATHS = (
    "src/proofgraph/audit.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/models.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
)
REPRODUCER_IMPLEMENTATION_PATHS = (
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


@dataclass(frozen=True, slots=True)
class PackageDefinition:
    directory: str
    problem_id: str
    citation: str
    checker_path: str
    generator_path: str
    lean_directory: str
    lean_spec_path: str
    formal_module: str
    formal_theorem: str
    evidence_artifact_kind: str


PACKAGE_DEFINITIONS = (
    PackageDefinition(
        directory="synthetic_true",
        problem_id="proofgraph.synthetic.bounded-square-existence",
        citation="ProofGraph synthetic known-true bounded square harness",
        checker_path="problems/synthetic_true/verify_certificate.py",
        generator_path="problems/synthetic_true/discover.py",
        lean_directory="problems/synthetic_true/lean",
        lean_spec_path=(
            "problems/synthetic_true/lean/ProofGraphSynthetic/True/Spec.lean"
        ),
        formal_module="ProofGraphSynthetic.True",
        formal_theorem="ProofGraphSynthetic.True.target",
        evidence_artifact_kind="synthetic/BoundedSquareCertificate@1",
    ),
    PackageDefinition(
        directory="synthetic_false",
        problem_id="proofgraph.synthetic.bounded-square-universal",
        citation="ProofGraph synthetic known-false bounded square harness",
        checker_path="problems/synthetic_false/check_witness.py",
        generator_path="problems/synthetic_false/search.py",
        lean_directory="problems/synthetic_false/lean",
        lean_spec_path=(
            "problems/synthetic_false/lean/ProofGraphSynthetic/False/Spec.lean"
        ),
        formal_module="ProofGraphSynthetic.False",
        formal_theorem="ProofGraphSynthetic.False.not_target",
        evidence_artifact_kind="synthetic/BoundedSquareCounterexample@1",
    ),
)


class LockError(RuntimeError):
    """The frozen lock set could not be checked or written safely."""


def _root(root: Path) -> Path:
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise LockError(f"repository root does not exist: {root}") from exc
    if not resolved.is_dir():
        raise LockError(f"repository root is not a directory: {root}")
    return resolved


def _read(root: Path, relative: str) -> bytes:
    if not relative or relative.startswith("/") or "\\" in relative:
        raise LockError(f"unsafe repository-relative path: {relative!r}")
    parts = relative.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise LockError(f"unsafe repository-relative path: {relative!r}")
    candidate = root.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise LockError(f"lock input escapes or is missing: {relative}") from exc
    if candidate.is_symlink() or not resolved.is_file():
        raise LockError(f"lock input is not a regular non-symlink file: {relative}")
    try:
        payload = resolved.read_bytes()
    except OSError as exc:
        raise LockError(f"could not read lock input: {relative}") from exc
    if candidate.resolve(strict=True) != resolved:
        raise LockError(f"lock input changed while being read: {relative}")
    return payload


def _lean_paths(root: Path, definition: PackageDefinition) -> tuple[str, ...]:
    lean_root = root / definition.lean_directory
    try:
        resolved = lean_root.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise LockError(f"invalid Lean source root: {definition.lean_directory}") from exc
    if not resolved.is_dir() or lean_root.is_symlink():
        raise LockError(f"Lean source root is not a regular directory: {lean_root}")
    paths = tuple(
        sorted(path.relative_to(root).as_posix() for path in resolved.rglob("*.lean"))
    )
    if not paths:
        raise LockError(f"Lean source root is empty: {definition.lean_directory}")
    for path in paths:
        _read(root, path)
    return paths


def _file_inventory(
    root: Path,
    roles_and_paths: Iterable[tuple[str, str]],
) -> tuple[dict[str, Any], ...]:
    entries: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for role, path in roles_and_paths:
        key = (role, path)
        if key in seen:
            raise LockError(f"duplicate component role/path: {role} {path}")
        seen.add(key)
        payload = _read(root, path)
        entries.append(
            {
                "byte_length": len(payload),
                "digest": sha256_digest(payload),
                "path": path,
                "role": role,
            }
        )
    return tuple(sorted(entries, key=lambda item: (item["role"], item["path"])))


def _file_set_digest(root: Path, paths: Sequence[str], *, domain: str) -> str:
    if not paths or len(paths) != len(set(paths)):
        raise LockError(f"{domain} must name a nonempty unique file set")
    if len(paths) == 1:
        return sha256_digest(_read(root, paths[0]))
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for path in sorted(paths):
        path_bytes = path.encode("utf-8")
        payload = _read(root, path)
        transcript.extend(len(path_bytes).to_bytes(8, "big"))
        transcript.extend(path_bytes)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


def _descriptor_digest(kind: str, fields: Mapping[str, Any]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "descriptor_type": kind,
                "descriptor_version": 1,
                **fields,
            }
        )
    )


def _self_digest(value: Mapping[str, Any]) -> dict[str, Any]:
    if "digest" in value:
        raise LockError("self-digest input already contains digest")
    result = dict(value)
    result["digest"] = ""
    result["digest"] = record_digest(result)
    return result


def _toolchain_paths(definition: PackageDefinition) -> tuple[str, ...]:
    return (
        "lakefile.toml",
        "lean-toolchain",
        f"problems/{definition.directory}/toolchain.lock.json",
    )


def _executable_digest(alias: str) -> str:
    candidate = shutil.which(alias)
    if candidate is None:
        raise LockError(f"required executable alias is unavailable: {alias}")
    try:
        resolved = Path(candidate).resolve(strict=True)
    except OSError as exc:
        raise LockError(f"required executable does not resolve: {alias}") from exc
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise LockError(f"required executable is not executable: {resolved}")
    return sha256_digest(resolved.read_bytes())


def _lean_executable_digest(root: Path) -> str:
    toolchain = _read(root, "lean-toolchain").decode("utf-8", errors="strict").strip()
    encoded = toolchain.replace("/", "--").replace(":", "---")
    configured_elan_home = os.environ.get("ELAN_HOME")
    elan_home = (
        Path(configured_elan_home).expanduser()
        if configured_elan_home is not None
        else Path.home() / ".elan"
    )
    candidate = elan_home / "toolchains" / encoded / "bin" / "lean"
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise LockError("the repository-pinned Lean executable is unavailable") from exc
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise LockError("the repository-pinned Lean path is not executable")
    return sha256_digest(resolved.read_bytes())


def _logical_validator_digest(
    *,
    capability: str,
    toolchain_digest: str,
    trust: TrustClassification,
) -> str:
    """Identity for validator semantics, deliberately independent of workflow bytes."""

    return _descriptor_digest(
        "proofgraph.validator/2",
        {
            "capability": capability,
            "supported_trust_classification": trust.value,
            "toolchain_digest": toolchain_digest,
        },
    )


def _workflow_validator_entry(
    *,
    capability: str,
    command_specs: tuple[ValidatorCommandSpec, ...],
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    toolchain_digest: str,
    trust: TrustClassification,
) -> tuple[ValidatorEntry, dict[str, Any], ValidatorWorkflowSpec]:
    validator_digest = _logical_validator_digest(
        capability=capability,
        toolchain_digest=toolchain_digest,
        trust=trust,
    )
    workflow = ValidatorWorkflowSpec(
        validator_digest=validator_digest,
        toolchain_digest=toolchain_digest,
        command_spec_digests=tuple(spec.digest for spec in command_specs),
    ).with_digest()
    entry = ValidatorEntry(
        capability=capability,
        validator_digest=validator_digest,
        implementation_digest=workflow.digest,
        toolchain_digest=toolchain_digest,
        supported_trust_classification=trust,
    )
    locked = {
        **entry.to_dict(),
        "implementation_paths": list(implementation_paths),
        "toolchain_paths": list(toolchain_paths),
    }
    return entry, locked, workflow


def _validator_entry(
    root: Path,
    *,
    capability: str,
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    trust: TrustClassification,
) -> tuple[ValidatorEntry, dict[str, Any]]:
    implementation_digest = _file_set_digest(
        root,
        implementation_paths,
        domain=f"validator implementation:{capability}",
    )
    toolchain_digest = _file_set_digest(
        root,
        toolchain_paths,
        domain=f"validator toolchain:{capability}",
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
    locked = {
        **entry.to_dict(),
        "implementation_paths": list(implementation_paths),
        "toolchain_paths": list(toolchain_paths),
    }
    return entry, locked


def _reproducer_entry(
    root: Path,
    *,
    level: ReproductionLevel,
    command: BundleCommand,
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
) -> tuple[ReproducerEntry, dict[str, Any]]:
    implementation_digest = _file_set_digest(
        root,
        implementation_paths,
        domain=f"reproducer implementation:{level.value}",
    )
    toolchain_digest = _file_set_digest(
        root,
        toolchain_paths,
        domain=f"reproducer toolchain:{level.value}",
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
    locked = {
        **entry.to_dict(),
        "implementation_paths": list(implementation_paths),
        "toolchain_paths": list(toolchain_paths),
    }
    return entry, locked


def _commands(
    root: Path, definition: PackageDefinition
) -> tuple[BundleCommand, BundleCommand]:
    result_command = BundleCommand.create(
        level=ReproductionLevel.RESULT_VERIFICATION,
        argv=("python3", "verify_result.py"),
        executable_digest=_executable_digest("python3"),
        cwd=".",
        expected_exit_code=0,
        timeout_seconds=10,
        memory_bytes=268_435_456,
        process_limit=1,
    )
    build_command = BundleCommand.create(
        level=ReproductionLevel.BUILD_REPRODUCTION,
        argv=("lean", "-j", "1", "Verification.lean"),
        executable_digest=_lean_executable_digest(root),
        cwd=".",
        expected_exit_code=0,
        timeout_seconds=30,
        memory_bytes=8_589_934_592,
        process_limit=1,
    )
    return result_command, build_command


def _package_outputs(root: Path, definition: PackageDefinition) -> dict[Path, bytes]:
    package_relative = Path("problems") / definition.directory
    package_root = root / package_relative
    if not package_root.is_dir():
        raise LockError(f"missing package directory: {package_relative.as_posix()}")

    lean_paths = _lean_paths(root, definition)
    python_toolchain = (f"problems/{definition.directory}/toolchain.lock.json",)
    lean_toolchain = _toolchain_paths(definition)
    verification_path = (
        f"problems/{definition.directory}/reproduction/Verification.lean"
    )
    audit_wrapper_path = (
        f"problems/{definition.directory}/reproduction/Audit.lean"
    )
    statement_path = f"problems/{definition.directory}/statement.md"
    executable_path = f"problems/{definition.directory}/executable_model.py"
    lean_artifact_validator_path = (
        f"problems/{definition.directory}/lean_artifact_validator.py"
    )
    shared_artifact_validator_path = ARTIFACT_VALIDATOR_IMPLEMENTATION_PATH
    counterexample_path = (
        f"problems/{definition.directory}/counterexample.schema.json"
    )
    sanity_path = f"problems/{definition.directory}/sanity/examples.json"
    semantic_implementation_paths = _path_union(
        (
            "tools/lock_synthetic_packages.py",
            shared_artifact_validator_path,
            statement_path,
            executable_path,
            counterexample_path,
            sanity_path,
            definition.lean_spec_path,
        ),
        RECORD_MINTING_IMPLEMENTATION_PATHS,
    )

    python_toolchain_digest = _file_set_digest(
        root, python_toolchain, domain="synthetic Python validator toolchain"
    )
    lean_toolchain_digest = _file_set_digest(
        root, lean_toolchain, domain="synthetic Lean validator toolchain"
    )
    python_executable_digest = _executable_digest("python3")
    lean_executable_digest = _lean_executable_digest(root)
    python_limits = {
        "timeout_seconds": 10,
        "memory_bytes": 268_435_456,
        "process_limit": 1,
    }
    lean_limits = {
        "timeout_seconds": 30,
        "memory_bytes": 8_589_934_592,
        "process_limit": 1,
    }
    semantic_command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=sha256_digest(
            _read(root, shared_artifact_validator_path)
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
            "{statement_snapshot}",
            "{executable_model}",
            "{sanity_suite}",
        ),
        input_layout={
            "validator_program": "artifact_validator.py",
            "artifact_envelope": "artifact.json",
            "artifact_payload": "payload.bin",
            "statement_snapshot": "statement.md",
            "executable_model": "executable_model.py",
            "sanity_suite": "sanity/examples.json",
        },
        fixed_input_digests={
            "validator_program": sha256_digest(
                _read(root, shared_artifact_validator_path)
            ),
            "statement_snapshot": sha256_digest(_read(root, statement_path)),
            "executable_model": sha256_digest(_read(root, executable_path)),
            "sanity_suite": sha256_digest(_read(root, sanity_path)),
        },
        dynamic_input_roles=("artifact_envelope", "artifact_payload"),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
        expected_exit_code=0,
        environment={},
        resource_limits=python_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()
    candidate_command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=sha256_digest(
            _read(root, shared_artifact_validator_path)
        ),
        stage_toolchain_digest=python_toolchain_digest,
        executable_alias="python3",
        executable_digest=python_executable_digest,
        argv_template=(
            "python3",
            "{validator_program}",
            "candidate",
            "{artifact_envelope}",
            "{artifact_payload}",
            "{candidate_checker}",
        ),
        input_layout={
            "validator_program": "artifact_validator.py",
            "artifact_envelope": "artifact.json",
            "artifact_payload": "payload.bin",
            "candidate_checker": Path(definition.checker_path).name,
        },
        fixed_input_digests={
            "validator_program": sha256_digest(
                _read(root, shared_artifact_validator_path)
            ),
            "candidate_checker": sha256_digest(
                _read(root, definition.checker_path)
            ),
        },
        dynamic_input_roles=("artifact_envelope", "artifact_payload"),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
        expected_exit_code=0,
        environment={},
        resource_limits=python_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()
    lean_build_command = ValidatorCommandSpec(
        stage="lean_build",
        stage_implementation_digest=sha256_digest(
            _read(root, definition.lean_spec_path)
        ),
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="lean",
        executable_digest=lean_executable_digest,
        argv_template=(
            "lean",
            "-j",
            "1",
            "-o",
            "../output/Spec.olean",
            "{locked_spec}",
        ),
        input_layout={"locked_spec": "Spec.lean"},
        fixed_input_digests={
            "locked_spec": sha256_digest(
                _read(root, definition.lean_spec_path)
            )
        },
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
        stage_implementation_digest=sha256_digest(
            _read(root, audit_wrapper_path)
        ),
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="lean",
        executable_digest=lean_executable_digest,
        argv_template=("lean", "-j", "1", "{audit_wrapper}"),
        input_layout={
            "audit_wrapper": "Audit.lean",
            "compiled_spec": "Spec.olean",
        },
        fixed_input_digests={
            "audit_wrapper": sha256_digest(_read(root, audit_wrapper_path)),
        },
        dynamic_input_roles=(),
        required_upstream_bindings={
            "compiled_spec": ValidatorUpstreamBinding(
                stage="lean_build",
                channel=ValidatorUpstreamChannel.RESULT,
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
            _read(root, lean_artifact_validator_path)
        ),
        stage_toolchain_digest=python_toolchain_digest,
        executable_alias="python3",
        executable_digest=python_executable_digest,
        argv_template=(
            "python3",
            "{validator_program}",
            "{artifact_envelope}",
            "{artifact_payload}",
            "{locked_spec}",
            "{build_output}",
            "{validator_context}",
        ),
        input_layout={
            "validator_program": "lean_artifact_validator.py",
            "artifact_envelope": "artifact.json",
            "artifact_payload": "payload.bin",
            "locked_spec": "Spec.lean",
            "build_output": "build-output.bin",
            "validator_context": "context.json",
        },
        fixed_input_digests={
            "validator_program": sha256_digest(
                _read(root, lean_artifact_validator_path)
            ),
            "locked_spec": sha256_digest(
                _read(root, definition.lean_spec_path)
            ),
        },
        dynamic_input_roles=(
            "artifact_envelope",
            "artifact_payload",
            "validator_context",
        ),
        required_upstream_bindings={
            "build_output": ValidatorUpstreamBinding(
                stage="lean_audit",
                channel=ValidatorUpstreamChannel.RESULT,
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

    validators_and_locks = (
        _workflow_validator_entry(
            capability=SEMANTIC_CAPABILITY,
            command_specs=(semantic_command,),
            implementation_paths=semantic_implementation_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
        _workflow_validator_entry(
            capability=CANDIDATE_CAPABILITY,
            command_specs=(candidate_command,),
            implementation_paths=_path_union(
                (shared_artifact_validator_path, definition.checker_path),
                RECORD_MINTING_IMPLEMENTATION_PATHS,
            ),
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
        _workflow_validator_entry(
            capability=LEAN_CAPABILITY,
            command_specs=(
                lean_build_command,
                lean_audit_command,
                lean_binding_command,
            ),
            implementation_paths=_path_union(
                (lean_artifact_validator_path, audit_wrapper_path),
                lean_paths,
                RECORD_MINTING_IMPLEMENTATION_PATHS,
            ),
            toolchain_paths=lean_toolchain,
            toolchain_digest=lean_toolchain_digest,
            trust=TrustClassification.LEAN_KERNEL_VERIFIED,
        ),
        _validator_entry(
            root,
            capability=CLOSURE_CAPABILITY,
            implementation_paths=_path_union(
                CLOSURE_IMPLEMENTATION_PATHS,
                RECORD_MINTING_IMPLEMENTATION_PATHS,
            ),
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
        _validator_entry(
            root,
            capability=AUDIT_CAPABILITY,
            implementation_paths=_path_union(
                AUDIT_IMPLEMENTATION_PATHS,
                RECORD_MINTING_IMPLEMENTATION_PATHS,
            ),
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
    )
    validator_entries = tuple(item[0] for item in validators_and_locks)
    validator_locks = tuple(item[1] for item in validators_and_locks)
    workflow_specs = tuple(
        item[2] for item in validators_and_locks if len(item) == 3
    )
    command_specs = (
        semantic_command,
        candidate_command,
        lean_build_command,
        lean_audit_command,
        lean_binding_command,
    )

    result_command, build_command = _commands(root, definition)
    reproducers_and_locks = (
        _reproducer_entry(
            root,
            level=ReproductionLevel.RESULT_VERIFICATION,
            command=result_command,
            implementation_paths=(
                *_path_union(
                    REPRODUCER_IMPLEMENTATION_PATHS,
                    RECORD_MINTING_IMPLEMENTATION_PATHS,
                    (
                        definition.checker_path,
                        RESULT_REPLAY_IMPLEMENTATION_PATH,
                    ),
                ),
            ),
            toolchain_paths=lean_toolchain,
        ),
        _reproducer_entry(
            root,
            level=ReproductionLevel.BUILD_REPRODUCTION,
            command=build_command,
            implementation_paths=(
                *_path_union(
                    REPRODUCER_IMPLEMENTATION_PATHS,
                    RECORD_MINTING_IMPLEMENTATION_PATHS,
                    (verification_path,),
                ),
            ),
            toolchain_paths=lean_toolchain,
        ),
    )
    reproducer_entries = tuple(item[0] for item in reproducers_and_locks)
    reproducer_locks = tuple(item[1] for item in reproducers_and_locks)

    registry = ValidatorRegistry(
        validator_entries=validator_entries,
        reproducer_entries=reproducer_entries,
    ).with_digest()

    policy = AcceptancePolicy(
        version="synthetic-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind="core/FormalStatement@1",
                required_capabilities=(SEMANTIC_CAPABILITY, LEAN_CAPABILITY),
            ),
            ArtifactValidationRequirement(
                artifact_kind=definition.evidence_artifact_kind,
                required_capabilities=(CANDIDATE_CAPABILITY, LEAN_CAPABILITY),
            ),
        ),
        minimum_trust_classification=TrustClassification.LEAN_KERNEL_VERIFIED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="not-used",
        result_verification_required=True,
        build_reproduction_required=True,
        independent_second_check_required=True,
    ).with_digest()

    relative_executable = "executable_model.py"
    relative_lean_spec = definition.lean_spec_path.removeprefix(
        f"problems/{definition.directory}/"
    )
    parameters = {
        "conventions": {
            "natural_numbers_include_zero": True,
            "standard_natural_order_and_multiplication": True,
        },
        "target_region": {"n": {"maximum": 8, "minimum": 0}},
        "variables": ({"name": "n", "type": "Nat"},),
    }
    symmetries: tuple[Any, ...] = ()
    specification_hash = compute_semantic_fingerprint(
        source_snapshot_bytes=_read(root, statement_path),
        executable_model_bytes=_read(root, executable_path),
        lean_spec_bytes=_read(root, definition.lean_spec_path),
        parameters=parameters,
        formal_module=definition.formal_module,
        formal_theorem=definition.formal_theorem,
        executable_model_path=relative_executable,
        lean_model_path=relative_lean_spec,
        symmetries=symmetries,
        counterexample_schema_bytes=_read(root, counterexample_path),
        sanity_suite_bytes=_read(root, sanity_path),
    )
    manifest = ProblemManifest(
        id=definition.problem_id,
        version="1.0.0",
        source={
            "citation": definition.citation,
            "open_status_checked_at": "2026-08-11",
            "statement_snapshot": "statement.md",
        },
        parameters=parameters,
        formal_target={
            "module": definition.formal_module,
            "specification_hash": specification_hash,
            "theorem": definition.formal_theorem,
        },
        acceptance_policy_digest=policy.digest,
        models={
            "executable": relative_executable,
            "lean": relative_lean_spec,
        },
        symmetries=symmetries,
    )

    named_roles = {
        definition.checker_path: "external_checker",
        shared_artifact_validator_path: "artifact_validator",
        RESULT_REPLAY_IMPLEMENTATION_PATH: "result_replay_validator",
        executable_path: "executable_model",
        lean_artifact_validator_path: "lean_artifact_validator",
        definition.generator_path: "untrusted_generator",
        "src/proofgraph/audit.py": "core_audit",
        "src/proofgraph/bundle.py": "core_bundle",
        "src/proofgraph/closure.py": "core_closure",
        "tools/lock_synthetic_packages.py": "lock_generator",
        statement_path: "statement_snapshot",
        counterexample_path: "counterexample_schema",
        sanity_path: "sanity_suite",
        python_toolchain[0]: "package_toolchain_lock",
        "lakefile.toml": "lake_configuration",
        "lean-toolchain": "lean_toolchain",
        verification_path: "reproduction_lean",
        audit_wrapper_path: "lean_audit_wrapper",
    }
    for path in lean_paths:
        named_roles.setdefault(path, "lean_source")
    all_bound_paths = {
        *semantic_implementation_paths,
        *CLOSURE_IMPLEMENTATION_PATHS,
        *AUDIT_IMPLEMENTATION_PATHS,
        *REPRODUCER_IMPLEMENTATION_PATHS,
        *RECORD_MINTING_IMPLEMENTATION_PATHS,
        *lean_paths,
    }
    for path in all_bound_paths:
        named_roles.setdefault(path, "bound_implementation_dependency")
    component_roles = [(role, path) for path, role in named_roles.items()]
    validator_lock = _self_digest(
        {
            "command_specs": tuple(spec.to_dict() for spec in command_specs),
            "components": _file_inventory(root, component_roles),
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": definition.problem_id,
            "schema_version": 1,
            "type": VALIDATOR_LOCK_TYPE,
            "validator_entries": validator_locks,
            "workflow_specs": tuple(
                workflow.to_dict() for workflow in workflow_specs
            ),
        }
    )
    reproduction_lock = _self_digest(
        {
            "commands": (
                result_command.to_dict(),
                build_command.to_dict(),
            ),
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": definition.problem_id,
            "reproducer_entries": reproducer_locks,
            "schema_version": 1,
            "type": REPRODUCTION_LOCK_TYPE,
        }
    )

    values = {
        "problem.yaml": manifest.to_dict(),
        "acceptance_policy.yaml": policy.to_dict(),
        "validator_registry.yaml": registry.to_dict(),
        "validator_implementations.lock.json": validator_lock,
        "reproduction_commands.lock.json": reproduction_lock,
    }
    return {
        package_relative / name: canonical_json_bytes(values[name])
        for name in GENERATED_NAMES
    }


def build_outputs(root: Path = DEFAULT_ROOT) -> dict[Path, bytes]:
    """Return every generated repository-relative path and exact target bytes."""

    resolved = _root(root)
    outputs: dict[Path, bytes] = {}
    for definition in PACKAGE_DEFINITIONS:
        for relative, payload in _package_outputs(resolved, definition).items():
            if relative in outputs:
                raise LockError(f"duplicate generated output: {relative}")
            outputs[relative] = payload
    return dict(sorted(outputs.items(), key=lambda item: item[0].as_posix()))


def check_outputs(root: Path = DEFAULT_ROOT) -> tuple[str, ...]:
    """Return deterministic mismatch descriptions without changing the tree."""

    resolved = _root(root)
    failures: list[str] = []
    for relative, expected in build_outputs(resolved).items():
        target = resolved / relative
        try:
            actual = target.read_bytes()
        except OSError as exc:
            failures.append(f"{relative.as_posix()}: missing or unreadable ({exc})")
            continue
        if actual != expected:
            failures.append(f"{relative.as_posix()}: frozen bytes differ")
    return tuple(failures)


def _approval_paths(root: Path) -> tuple[Path, ...]:
    found: list[Path] = []
    for definition in PACKAGE_DEFINITIONS:
        package = root / "problems" / definition.directory
        for candidate in package.rglob("*"):
            if candidate.is_file() and "approval" in candidate.name.casefold():
                found.append(candidate.relative_to(root))
    return tuple(sorted(found, key=lambda path: path.as_posix()))


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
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
    """Atomically write locks, refusing any tree containing an approval record."""

    resolved = _root(root)
    approvals = _approval_paths(resolved)
    if approvals:
        names = ", ".join(path.as_posix() for path in approvals)
        raise LockError(
            "refusing --write because a possible approval record exists: " + names
        )
    outputs = build_outputs(resolved)
    for relative, payload in outputs.items():
        _atomic_write(resolved / relative, payload)
    return tuple(outputs)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--check",
        action="store_true",
        help="verify frozen files without changing them (the default)",
    )
    modes.add_argument(
        "--write",
        action="store_true",
        help="explicitly regenerate the frozen files",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help="repository root (primarily for isolated verification)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        if arguments.write:
            written = write_outputs(arguments.root)
            for path in written:
                print(f"wrote {path.as_posix()}")
            return 0
        failures = check_outputs(arguments.root)
        if failures:
            for failure in failures:
                print(failure, file=sys.stderr)
            return 1
        print("synthetic package locks are current")
        return 0
    except (LockError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"synthetic package lock error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
