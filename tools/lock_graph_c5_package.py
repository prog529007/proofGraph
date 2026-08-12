#!/usr/bin/env python3
"""Deterministically freeze the C5 graph calibration package.

The command is read-only unless ``--write`` is supplied.  It never creates,
selects, or modifies a semantic-lock approval.  A write is refused once any
approval binds this package, so approved semantics cannot be silently relocked.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any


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


PACKAGE_DIRECTORY = "graph_c5_calibration"
PACKAGE_ID = "proofgraph.graphs.calibration.c5-triangle-free-bipartite"
PACKAGE_RELATIVE = Path("problems") / PACKAGE_DIRECTORY
LOCK_INTERFACE_VERSION = "proofgraph.package-lock/2"
VALIDATOR_LOCK_TYPE = "proofgraph.validator-implementations.lock/1"
REPRODUCTION_LOCK_TYPE = "proofgraph.reproduction-commands.lock/1"

SEMANTIC_CAPABILITY = "proofgraph.graphs.c5.semantic_triangle.external"
PRIMARY_CAPABILITY = "proofgraph.graphs.c5.counterexample.primary"
INDEPENDENT_CAPABILITY = "proofgraph.graphs.c5.counterexample.independent"
LEAN_CAPABILITY = "proofgraph.graphs.c5.claim.lean_kernel"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"
CANDIDATE_KIND = "proofgraph.graphs/C5Counterexample@1"

RESULT_REPLAY_PATH = "tools/verify_graph_c5_result.py"
RUNNER_PATH = "tools/run_graph_c5_campaign.py"
RUNTIME_SUPPORT_PATH = "tools/campaign_runtime_support.py"
ARTIFACT_VALIDATOR_PATH = "tools/validate_graph_c5_artifact.py"
LOCKER_PATH = "tools/lock_graph_c5_package.py"
PACKAGE_PREFIX = f"problems/{PACKAGE_DIRECTORY}"
STATEMENT_PATH = f"{PACKAGE_PREFIX}/statement.md"
SOURCE_PATH = f"{PACKAGE_PREFIX}/problem.source.json"
EXECUTABLE_PATH = f"{PACKAGE_PREFIX}/executable_model.py"
DISCOVER_PATH = f"{PACKAGE_PREFIX}/discover.py"
PRIMARY_PATH = f"{PACKAGE_PREFIX}/verify_counterexample.py"
INDEPENDENT_PATH = f"{PACKAGE_PREFIX}/verify_counterexample_independent.py"
SCHEMA_PATH = f"{PACKAGE_PREFIX}/counterexample.schema.json"
SANITY_PATH = f"{PACKAGE_PREFIX}/sanity/examples.json"
LEAN_BINDER_PATH = f"{PACKAGE_PREFIX}/lean_artifact_validator.py"
VERIFICATION_PATH = f"{PACKAGE_PREFIX}/reproduction/Verification.lean"
AUDIT_WRAPPER_PATH = f"{PACKAGE_PREFIX}/reproduction/Audit.lean"
TOOLCHAIN_LOCK_PATH = f"{PACKAGE_PREFIX}/toolchain.lock.json"

FINITE_LEAN_PATH = "graph_pack/lean/ProofGraphGraphs/FiniteSimpleGraph.lean"
C5_LEAN_PATH = "graph_pack/lean/ProofGraphGraphs/C5Calibration.lean"
PACKAGE_SPEC_PATH = (
    f"{PACKAGE_PREFIX}/lean/ProofGraphC5Calibration/Spec.lean"
)
THEOREM_NAME = "ProofGraphC5Calibration.not_target"
THEOREM_TYPE = "¬ProofGraphC5Calibration.Target"

GENERATED_NAMES = (
    "problem.yaml",
    "acceptance_policy.yaml",
    "validator_registry.yaml",
    "validator_implementations.lock.json",
    "reproduction_commands.lock.json",
    "toolchain.lock.json",
    "reproduction/Verification.lean",
    "reproduction/Audit.lean",
)
TOOLCHAIN_LOCK = {
    "lake": "5.0.0",
    "lean": "4.32.2",
    "lean_toolchain": "leanprover/lean4:v4.32.2",
    "mathlib": "not-used",
    "python_minimum": "3.11",
    "schema_version": 1,
}

GRAPH_PYTHON_PATHS = (
    "src/proofgraph_graphs/__init__.py",
    "src/proofgraph_graphs/models.py",
    "src/proofgraph_graphs/artifacts.py",
    "src/proofgraph_graphs/c5.py",
    "src/proofgraph_graphs/canonicalize.py",
    "src/proofgraph_graphs/predicates.py",
    "src/proofgraph_graphs/verify.py",
    "src/proofgraph_graphs/c5_independent.py",
    "src/proofgraph_graphs/wire.py",
    "src/proofgraph_graphs/errors.py",
    "src/proofgraph_graphs/domain_pack.py",
    "src/proofgraph_graphs/scope.py",
)
GRAPH_LEAN_PATHS = (
    "graph_pack/lean/ProofGraphGraphs.lean",
    "graph_pack/lean/ProofGraphGraphs/Audit.lean",
    FINITE_LEAN_PATH,
    C5_LEAN_PATH,
    f"{PACKAGE_PREFIX}/lean/ProofGraphC5Calibration.lean",
    PACKAGE_SPEC_PATH,
    f"{PACKAGE_PREFIX}/lean/ProofGraphC5Calibration/Verification.lean",
    f"{PACKAGE_PREFIX}/lean/ProofGraphC5Calibration/Audit.lean",
    f"{PACKAGE_PREFIX}/lean/ProofGraphC5Calibration/Sanity.lean",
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
    """The C5 frozen package could not be derived or checked exactly."""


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
    try:
        return resolved.read_bytes()
    except OSError as exc:
        raise LockError(f"could not read lock input: {relative}") from exc


def _strict_object(
    payload: bytes, *, label: str, allow_final_newline: bool = False
) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    parsed = payload[:-1] if allow_final_newline and payload.endswith(b"\n") else payload
    if b"\n" in parsed or (allow_final_newline and payload.endswith(b"\n\n")):
        raise LockError(f"{label} has an invalid transport newline")
    try:
        value = json.loads(
            parsed.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite constant {value!r}")
            ),
        )
    except (UnicodeError, ValueError) as exc:
        raise LockError(f"{label} is not strict JSON: {exc}") from exc
    if type(value) is not dict or canonical_json_bytes(value) != parsed:
        raise LockError(f"{label} is not one exact canonical JSON object")
    return value


def _strip_import(payload: bytes, exact: bytes, *, label: str) -> bytes:
    if not payload.startswith(exact) or payload.count(exact) != 1:
        raise LockError(f"{label} does not have its one exact import boundary")
    result = payload[len(exact) :]
    if not result.startswith(b"\n"):
        raise LockError(f"{label} import is not followed by one module separator")
    return result


def flattened_verification_bytes(root: Path = DEFAULT_ROOT) -> bytes:
    """Derive the standalone Lean file from its three exact source modules."""

    resolved = _root(root)
    finite = _read(resolved, FINITE_LEAN_PATH)
    c5 = _strip_import(
        _read(resolved, C5_LEAN_PATH),
        b"import ProofGraphGraphs.FiniteSimpleGraph\n",
        label=C5_LEAN_PATH,
    )
    spec = _strip_import(
        _read(resolved, PACKAGE_SPEC_PATH),
        b"import ProofGraphGraphs.C5Calibration\n",
        label=PACKAGE_SPEC_PATH,
    )
    if not finite.startswith(b"import Std\n"):
        raise LockError("finite graph Lean source lacks the exact Std import")
    flattened = (
        finite
        + b"\n"
        + c5
        + b"\n"
        + spec
    )
    try:
        text = flattened.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise LockError("flattened Lean source is not UTF-8") from exc
    forbidden = re.compile(r"\b(?:sorry|admit|axiom|unsafe|native_decide)\b")
    if forbidden.search(text):
        raise LockError("flattened Lean source contains a forbidden proof escape")
    diagnostic = re.compile(
        r"(?m)^\s*(?:#(?:check|print|eval|reduce|synth)\b|run_cmd\b|"
        r"set_option\s+trace\.)"
    )
    if diagnostic.search(text):
        raise LockError("flattened Lean source contains an output-producing command")
    for marker in (
        "structure FiniteSimpleGraph where",
        "theorem not_every_finite_simple_triangle_free_graph_is_bipartite",
        "def canonicalC5Graph : ProofGraphGraphs.FiniteSimpleGraph",
        "def canonicalC5Certificate :",
        "theorem not_target : ¬ Target :=",
    ):
        if text.count(marker) != 1:
            raise LockError(f"flattened Lean source lacks exact marker: {marker}")
    return flattened


def flattened_audit_bytes() -> bytes:
    return (
        b"import Verification\n\n"
        b"#check ProofGraphC5Calibration.not_target\n"
        b"#print axioms ProofGraphC5Calibration.not_target\n"
    )


def _require_derived_sources(root: Path) -> None:
    expected = {
        VERIFICATION_PATH: flattened_verification_bytes(root),
        AUDIT_WRAPPER_PATH: flattened_audit_bytes(),
        TOOLCHAIN_LOCK_PATH: canonical_json_bytes(TOOLCHAIN_LOCK) + b"\n",
    }
    for path, payload in expected.items():
        if _read(root, path) != payload:
            raise LockError(f"derived package source differs from generator: {path}")


def _file_set_digest(root: Path, paths: Sequence[str], *, domain: str) -> str:
    if not paths or len(paths) != len(set(paths)):
        raise LockError(f"{domain} must name a nonempty unique file set")
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for path in sorted(paths):
        encoded = path.encode("utf-8")
        payload = _read(root, path)
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


def _inventory(
    root: Path, roles_and_paths: Iterable[tuple[str, str]]
) -> tuple[dict[str, Any], ...]:
    seen: set[tuple[str, str]] = set()
    entries: list[dict[str, Any]] = []
    for role, path in roles_and_paths:
        if (role, path) in seen:
            raise LockError(f"duplicate component role/path: {role} {path}")
        seen.add((role, path))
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
    try:
        path = Path(selected).resolve(strict=True)
    except OSError as exc:
        raise LockError(f"required executable cannot be resolved: {alias}") from exc
    if not path.is_file() or not os.access(path, os.X_OK):
        raise LockError(f"required executable is not executable: {alias}")
    return sha256_digest(path.read_bytes())


def _lean_executable_digest(root: Path) -> str:
    declaration = _read(root, "graph_pack/lean-toolchain")
    if declaration != b"leanprover/lean4:v4.32.2\n":
        raise LockError("graph-pack Lean toolchain is not exactly v4.32.2")
    identifier = declaration.decode("ascii").strip()
    encoded = identifier.replace("/", "--").replace(":", "---")
    elan_home = Path(os.environ.get("ELAN_HOME", str(Path.home() / ".elan")))
    try:
        candidate = (elan_home / "toolchains" / encoded / "bin" / "lean").resolve(
            strict=True
        )
    except OSError as exc:
        raise LockError("the pinned Lean executable is unavailable") from exc
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise LockError("the pinned Lean executable is not executable")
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
) -> tuple[ValidatorEntry, dict[str, Any], ValidatorWorkflowSpec]:
    implementation_closure_digest = _file_set_digest(
        root,
        implementation_paths,
        domain=f"validator implementation closure:{capability}",
    )
    validator_digest = _logical_validator_digest(
        capability,
        implementation_closure_digest,
        toolchain_digest,
        trust,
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
) -> tuple[ValidatorEntry, dict[str, Any]]:
    implementation_digest = _file_set_digest(
        root, implementation_paths, domain=f"validator implementation:{capability}"
    )
    toolchain_digest = _file_set_digest(
        root, toolchain_paths, domain=f"validator toolchain:{capability}"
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
) -> tuple[ReproducerEntry, dict[str, Any]]:
    implementation_digest = _file_set_digest(
        root, implementation_paths, domain=f"reproducer implementation:{level.value}"
    )
    toolchain_digest = _file_set_digest(
        root, toolchain_paths, domain=f"reproducer toolchain:{level.value}"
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
    source = _strict_object(
        _read(root, SOURCE_PATH), label="C5 problem source", allow_final_newline=True
    )
    expected = {
        "citation": "Standard C5 triangle-free/non-bipartite calibration",
        "evidence_artifact_kind": CANDIDATE_KIND,
        "executable_model_path": "executable_model.py",
        "formal_module": "ProofGraphC5Calibration",
        "formal_theorem": THEOREM_NAME,
        "id": PACKAGE_ID,
        "lean_model_path": "reproduction/Verification.lean",
        "open_status_checked_at": "2026-08-12",
        "parameters": {
            "conventions": {
                "adjacency": "symmetric Boolean relation",
                "bipartite": "proper Boolean vertex coloring",
                "finite_simple_undirected": True,
                "loops": False,
                "triangle_free": "no three vertices span a triangle",
            },
            "target_region": {
                "minimum_vertex_count": 0,
                "scope_type": "finite-simple-undirected-order-interval-v1",
            },
            "variables": [{"name": "G", "type": "FiniteSimpleGraph"}],
        },
        "schema_version": 1,
        "symmetries": ["vertex relabeling"],
        "version": "1.0.0",
    }
    if source != expected:
        raise LockError("problem.source.json differs from the exact C5 definition")
    return source


def _commands(root: Path) -> tuple[BundleCommand, BundleCommand]:
    return (
        BundleCommand.create(
            level=ReproductionLevel.RESULT_VERIFICATION,
            argv=("python3", "verify_result.py"),
            executable_digest=_executable_digest("python3"),
            cwd=".",
            expected_exit_code=0,
            timeout_seconds=10,
            memory_bytes=268_435_456,
            process_limit=1,
        ),
        BundleCommand.create(
            level=ReproductionLevel.BUILD_REPRODUCTION,
            argv=("lean", "-j", "1", "Verification.lean"),
            executable_digest=_lean_executable_digest(root),
            cwd=".",
            expected_exit_code=0,
            timeout_seconds=30,
            memory_bytes=8_589_934_592,
            process_limit=1,
        ),
    )


def _package_outputs(root: Path) -> dict[Path, bytes]:
    package_root = root / PACKAGE_RELATIVE
    if package_root.is_symlink() or not package_root.is_dir():
        raise LockError("C5 package root is missing or is a symlink")
    _require_derived_sources(root)
    source = _source_definition(root)

    python_toolchain = (TOOLCHAIN_LOCK_PATH,)
    lean_toolchain = (
        "graph_pack/lean-toolchain",
        "graph_pack/lakefile.toml",
        f"{PACKAGE_PREFIX}/lean-toolchain",
        TOOLCHAIN_LOCK_PATH,
    )
    python_toolchain_digest = _file_set_digest(
        root, python_toolchain, domain="C5 Python toolchain"
    )
    lean_toolchain_digest = _file_set_digest(
        root, lean_toolchain, domain="C5 Lean toolchain"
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
            "validator_program": sha256_digest(_read(root, ARTIFACT_VALIDATOR_PATH)),
            "statement_snapshot": sha256_digest(_read(root, STATEMENT_PATH)),
            "executable_model": sha256_digest(_read(root, EXECUTABLE_PATH)),
            "sanity_suite": sha256_digest(_read(root, SANITY_PATH)),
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

    def candidate_command(checker_path: str) -> ValidatorCommandSpec:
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
                "candidate",
                "{artifact_envelope}",
                "{artifact_payload}",
                "{candidate_checker}",
            ),
            input_layout={
                "validator_program": "artifact_validator.py",
                "artifact_envelope": "artifact.json",
                "artifact_payload": "payload.bin",
                "candidate_checker": Path(checker_path).name,
            },
            fixed_input_digests={
                "validator_program": sha256_digest(
                    _read(root, ARTIFACT_VALIDATOR_PATH)
                ),
                "candidate_checker": sha256_digest(_read(root, checker_path)),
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

    primary_command = candidate_command(PRIMARY_PATH)
    independent_command = candidate_command(INDEPENDENT_PATH)
    if primary_command.digest == independent_command.digest:
        raise LockError("primary and independent workflows have the same command identity")

    lean_build_command = ValidatorCommandSpec(
        stage="lean_build",
        stage_implementation_digest=sha256_digest(_read(root, VERIFICATION_PATH)),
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
        fixed_input_digests={
            "locked_spec": sha256_digest(_read(root, VERIFICATION_PATH))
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
            _read(root, AUDIT_WRAPPER_PATH)
        ),
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="lean",
        executable_digest=lean_executable_digest,
        argv_template=("lean", "-j", "1", "{audit_wrapper}"),
        input_layout={
            "audit_wrapper": "Audit.lean",
            "compiled_spec": "Verification.olean",
        },
        fixed_input_digests={
            "audit_wrapper": sha256_digest(_read(root, AUDIT_WRAPPER_PATH)),
        },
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
        stage_implementation_digest=sha256_digest(_read(root, LEAN_BINDER_PATH)),
        # This binder is the final stage of the Lean workflow, so its stage
        # authority is the workflow's composite Lean+Python toolchain closure
        # rather than the Python-only singleton closure used by standalone
        # external validators.
        stage_toolchain_digest=lean_toolchain_digest,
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
            "locked_spec": "Verification.lean",
            "build_output": "build-output.bin",
            "validator_context": "context.json",
        },
        fixed_input_digests={
            "validator_program": sha256_digest(_read(root, LEAN_BINDER_PATH)),
            "locked_spec": sha256_digest(_read(root, VERIFICATION_PATH)),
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
            STATEMENT_PATH,
            EXECUTABLE_PATH,
            SCHEMA_PATH,
            SANITY_PATH,
            VERIFICATION_PATH,
        ),
        GRAPH_PYTHON_PATHS,
        RECORD_MINTING_PATHS,
    )
    primary_paths = _path_union(
        (ARTIFACT_VALIDATOR_PATH, PRIMARY_PATH),
        GRAPH_PYTHON_PATHS,
        RECORD_MINTING_PATHS,
    )
    independent_paths = _path_union(
        (ARTIFACT_VALIDATOR_PATH, INDEPENDENT_PATH),
        GRAPH_PYTHON_PATHS,
        RECORD_MINTING_PATHS,
    )
    lean_paths = _path_union(
        (LEAN_BINDER_PATH, VERIFICATION_PATH, AUDIT_WRAPPER_PATH),
        GRAPH_LEAN_PATHS,
        GRAPH_PYTHON_PATHS,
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
        ),
        _workflow_entry(
            root,
            capability=PRIMARY_CAPABILITY,
            commands=(primary_command,),
            implementation_paths=primary_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
        _workflow_entry(
            root,
            capability=INDEPENDENT_CAPABILITY,
            commands=(independent_command,),
            implementation_paths=independent_paths,
            toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
        _workflow_entry(
            root,
            capability=LEAN_CAPABILITY,
            commands=(lean_build_command, lean_audit_command, lean_binding_command),
            implementation_paths=lean_paths,
            toolchain_paths=lean_toolchain,
            toolchain_digest=lean_toolchain_digest,
            trust=TrustClassification.LEAN_KERNEL_VERIFIED,
        ),
    )
    direct_items = (
        _direct_entry(
            root,
            capability=CLOSURE_CAPABILITY,
            implementation_paths=_path_union(CLOSURE_PATHS, RECORD_MINTING_PATHS),
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
        _direct_entry(
            root,
            capability=AUDIT_CAPABILITY,
            implementation_paths=_path_union(AUDIT_PATHS, RECORD_MINTING_PATHS),
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED,
        ),
    )
    validator_entries = tuple(item[0] for item in (*workflow_items, *direct_items))
    validator_locks = tuple(item[1] for item in (*workflow_items, *direct_items))
    workflows = tuple(item[2] for item in workflow_items)
    command_specs = (
        semantic_command,
        primary_command,
        independent_command,
        lean_build_command,
        lean_audit_command,
        lean_binding_command,
    )

    result_command, build_command = _commands(root)
    result_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        RECORD_MINTING_PATHS,
        GRAPH_PYTHON_PATHS,
        (
            RESULT_REPLAY_PATH,
            ARTIFACT_VALIDATOR_PATH,
            LEAN_BINDER_PATH,
            PRIMARY_PATH,
            INDEPENDENT_PATH,
            VERIFICATION_PATH,
        ),
    )
    build_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        RECORD_MINTING_PATHS,
        GRAPH_LEAN_PATHS,
        (VERIFICATION_PATH,),
    )
    reproducer_items = (
        _reproducer_entry(
            root,
            level=ReproductionLevel.RESULT_VERIFICATION,
            command=result_command,
            implementation_paths=result_paths,
            toolchain_paths=lean_toolchain,
        ),
        _reproducer_entry(
            root,
            level=ReproductionLevel.BUILD_REPRODUCTION,
            command=build_command,
            implementation_paths=build_paths,
            toolchain_paths=lean_toolchain,
        ),
    )
    reproducer_entries = tuple(item[0] for item in reproducer_items)
    reproducer_locks = tuple(item[1] for item in reproducer_items)

    registry = ValidatorRegistry(
        validator_entries=validator_entries,
        reproducer_entries=reproducer_entries,
    ).with_digest()
    policy = AcceptancePolicy(
        version="graph-c5-calibration-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind="core/FormalStatement@1",
                required_capabilities=(SEMANTIC_CAPABILITY, LEAN_CAPABILITY),
            ),
            ArtifactValidationRequirement(
                artifact_kind=CANDIDATE_KIND,
                required_capabilities=(
                    PRIMARY_CAPABILITY,
                    INDEPENDENT_CAPABILITY,
                    LEAN_CAPABILITY,
                ),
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

    parameters = source["parameters"]
    symmetries = tuple(source["symmetries"])
    fingerprint = compute_semantic_fingerprint(
        source_snapshot_bytes=_read(root, STATEMENT_PATH),
        executable_model_bytes=_read(root, EXECUTABLE_PATH),
        lean_spec_bytes=_read(root, VERIFICATION_PATH),
        parameters=parameters,
        formal_module=source["formal_module"],
        formal_theorem=source["formal_theorem"],
        executable_model_path=source["executable_model_path"],
        lean_model_path=source["lean_model_path"],
        symmetries=symmetries,
        counterexample_schema_bytes=_read(root, SCHEMA_PATH),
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
        parameters=parameters,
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
        symmetries=symmetries,
    )

    named_roles: dict[str, str] = {
        LOCKER_PATH: "lock_generator",
        RUNNER_PATH: "campaign_runner",
        RUNTIME_SUPPORT_PATH: "campaign_runtime_support",
        RESULT_REPLAY_PATH: "result_replay_validator",
        ARTIFACT_VALIDATOR_PATH: "artifact_validator",
        STATEMENT_PATH: "statement_snapshot",
        EXECUTABLE_PATH: "executable_model",
        DISCOVER_PATH: "untrusted_generator",
        PRIMARY_PATH: "primary_checker",
        INDEPENDENT_PATH: "independent_checker",
        SCHEMA_PATH: "counterexample_schema",
        SANITY_PATH: "sanity_suite",
        LEAN_BINDER_PATH: "lean_artifact_validator",
        VERIFICATION_PATH: "standalone_lean_verification",
        AUDIT_WRAPPER_PATH: "lean_audit_wrapper",
        TOOLCHAIN_LOCK_PATH: "package_toolchain_lock",
        "graph_pack/lean-toolchain": "graph_lean_toolchain",
        "graph_pack/lakefile.toml": "graph_lake_configuration",
        f"{PACKAGE_PREFIX}/lean-toolchain": "package_lean_toolchain",
    }
    for path in GRAPH_PYTHON_PATHS:
        named_roles.setdefault(path, "graph_python_source")
    for path in GRAPH_LEAN_PATHS:
        named_roles.setdefault(path, "graph_or_package_lean_source")
    all_bound = {
        *semantic_paths,
        *primary_paths,
        *independent_paths,
        *lean_paths,
        *CLOSURE_PATHS,
        *AUDIT_PATHS,
        *result_paths,
        *build_paths,
        *python_toolchain,
        *lean_toolchain,
    }
    for path in all_bound:
        named_roles.setdefault(path, "bound_implementation_dependency")
    components = _inventory(
        root, ((role, path) for path, role in named_roles.items())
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
            "reproducer_entries": reproducer_locks,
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
        "toolchain.lock.json": TOOLCHAIN_LOCK,
    }
    outputs = {
        PACKAGE_RELATIVE / name: canonical_json_bytes(values[name])
        for name in GENERATED_NAMES[:5]
    }
    outputs[PACKAGE_RELATIVE / "toolchain.lock.json"] = (
        canonical_json_bytes(TOOLCHAIN_LOCK) + b"\n"
    )
    outputs[PACKAGE_RELATIVE / "reproduction/Verification.lean"] = (
        flattened_verification_bytes(root)
    )
    outputs[PACKAGE_RELATIVE / "reproduction/Audit.lean"] = flattened_audit_bytes()
    return outputs


def build_outputs(root: Path = DEFAULT_ROOT) -> dict[Path, bytes]:
    """Return the exact generated bytes without modifying the repository."""

    resolved = _root(root)
    return dict(
        sorted(_package_outputs(resolved).items(), key=lambda item: item[0].as_posix())
    )


def check_outputs(root: Path = DEFAULT_ROOT) -> tuple[str, ...]:
    """Return deterministic lock/source mismatch descriptions."""

    resolved = _root(root)
    failures: list[str] = []
    for relative, expected in build_outputs(resolved).items():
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
    """Write the package lock set atomically, but never after an approval."""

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
    modes.add_argument("--check", action="store_true", help="check only (the default)")
    modes.add_argument("--write", action="store_true", help="write exact generated files")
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
        print("C5 graph package locks are current")
        return 0
    except (LockError, OSError, TypeError, ValueError) as exc:
        print(f"C5 graph package lock error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
