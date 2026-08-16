#!/usr/bin/env python3
"""Deterministically freeze the repository-withheld exact-S(2^6) package.

The command is read-only unless ``--write`` is supplied.  It derives every
manifest and package-lock record from reviewed source bytes and never creates
or updates a human approval, preflight receipt, or campaign activation.
"""

from __future__ import annotations

import argparse
import ast
from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from types import MappingProxyType
from typing import Any, Final


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
for _path in (DEFAULT_ROOT, DEFAULT_ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.bundle import BundleCommand  # noqa: E402
from proofgraph.campaign import (  # noqa: E402
    BoundedLocalCampaignExecutor,
    NodeCommandSpec,
    NodeOutputSpec,
)
from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest  # noqa: E402
from proofgraph.manifest import compute_semantic_fingerprint  # noqa: E402
from proofgraph.models import (  # noqa: E402
    AcceptancePolicy,
    ArtifactValidationRequirement,
    NativeDecidePolicy,
    NodeSpec,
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
from proofgraph.onboarding import (  # noqa: E402
    CampaignExecutionPolicy,
    ProblemProfile,
    ProfileInput,
    StrategyCommandBinding,
)
from proofgraph_spiders.discovery_domain import (  # noqa: E402
    DOMAIN_PACK_AND_VERSION,
    GRACEFUL_LABELING_ARTIFACT_KIND,
    spider_discovery_domain_registration,
)


PACKAGE_DIRECTORY: Final[str] = "spider_s2x6_discovery_calibration"
PACKAGE_ID: Final[str] = "proofgraph.spiders.discovery.calibration.s2x6"
PACKAGE_RELATIVE: Final[Path] = Path("problems") / PACKAGE_DIRECTORY
PACKAGE_PREFIX: Final[str] = f"problems/{PACKAGE_DIRECTORY}"
CANDIDATE_KIND: Final[str] = GRACEFUL_LABELING_ARTIFACT_KIND
STATEMENT_KIND: Final[str] = "core/FormalStatement@1"
LOCK_INTERFACE_VERSION: Final[str] = "proofgraph.package-lock/2"
VALIDATOR_LOCK_TYPE: Final[str] = "proofgraph.validator-implementations.lock/1"
REPRODUCTION_LOCK_TYPE: Final[str] = "proofgraph.reproduction-commands.lock/1"

SEMANTIC_CAPABILITY: Final[str] = "proofgraph.spiders.discovery.s2x6.semantic.external"
PRIMARY_CAPABILITY: Final[str] = "proofgraph.spiders.discovery.s2x6.certificate.primary"
INDEPENDENT_CAPABILITY: Final[str] = (
    "proofgraph.spiders.discovery.s2x6.certificate.independent"
)
LEAN_CAPABILITY: Final[str] = "proofgraph.spiders.discovery.s2x6.certificate.lean_kernel"
CLOSURE_CAPABILITY: Final[str] = "core.closure.validate"
AUDIT_CAPABILITY: Final[str] = "core.audit.dependency"

LOCKER_PATH = "tools/lock_spider_s2x6_package.py"
RUNNER_PATH = "tools/run_spider_s2x6_campaign.py"
RESULT_REPLAY_PATH = "tools/verify_spider_s2x6_result.py"
RUNTIME_SUPPORT_PATH = "tools/campaign_runtime_support.py"
ARTIFACT_VALIDATOR_PATH = "tools/validate_spider_s2x6_artifact.py"
SOURCE_PATH = f"{PACKAGE_PREFIX}/problem.source.json"
STATEMENT_PATH = f"{PACKAGE_PREFIX}/statement.md"
EXACT_NEGATION_PATH = f"{PACKAGE_PREFIX}/exact_negation.md"
LITERATURE_PATH = f"{PACKAGE_PREFIX}/literature.md"
README_PATH = f"{PACKAGE_PREFIX}/README.md"
EXECUTABLE_PATH = f"{PACKAGE_PREFIX}/executable_model.py"
DISCOVER_PATH = f"{PACKAGE_PREFIX}/discover.py"
PRIMARY_PATH = f"{PACKAGE_PREFIX}/verify_certificate.py"
INDEPENDENT_PATH = f"{PACKAGE_PREFIX}/verify_certificate_independent.py"
RENDERER_PATH = f"{PACKAGE_PREFIX}/render_candidate_lean.py"
LEAN_BINDER_PATH = f"{PACKAGE_PREFIX}/lean_artifact_validator.py"
SCHEMA_PATH = f"{PACKAGE_PREFIX}/counterexample.schema.json"
SANITY_PATH = f"{PACKAGE_PREFIX}/sanity/examples.json"
VERIFICATION_PATH = f"{PACKAGE_PREFIX}/reproduction/Verification.lean"
AUDIT_WRAPPER_PATH = f"{PACKAGE_PREFIX}/reproduction/Audit.lean"
LEAN_TOOLCHAIN_PATH = f"{PACKAGE_PREFIX}/lean-toolchain"
LAKEFILE_PATH = f"{PACKAGE_PREFIX}/lakefile.toml"
TOOLCHAIN_LOCK_PATH = f"{PACKAGE_PREFIX}/toolchain.lock.json"

GENERATED_NAMES = (
    "problem.yaml",
    "acceptance_policy.yaml",
    "validator_registry.yaml",
    "validator_implementations.lock.json",
    "reproduction_commands.lock.json",
    "toolchain.lock.json",
)
PROFILE_PACKAGE_PATHS = (
    "README.md",
    "acceptance_policy.yaml",
    "counterexample.schema.json",
    "discover.py",
    "exact_negation.md",
    "executable_model.py",
    "lakefile.toml",
    "lean-toolchain",
    "lean_artifact_validator.py",
    "literature.md",
    "problem.source.json",
    "problem.yaml",
    "render_candidate_lean.py",
    "reproduction/Audit.lean",
    "reproduction/Verification.lean",
    "reproduction_commands.lock.json",
    "sanity/examples.json",
    "statement.md",
    "toolchain.lock.json",
    "validator_implementations.lock.json",
    "validator_registry.yaml",
    "verify_certificate.py",
    "verify_certificate_independent.py",
)
TOOLCHAIN_LOCK = {
    "lake": "5.0.0",
    "lean": "4.32.2",
    "lean_toolchain": "leanprover/lean4:v4.32.2",
    "mathlib": "not-used",
    "python_minimum": "3.11",
    "schema_version": 1,
}
INSTANCE = {
    "arm_lengths": [2, 2, 2, 2, 2, 2],
    "schema_version": 1,
    "vertex_encoding": "hub-zero-arms-contiguous-outward-v1",
}

CORE_RECORD_PATHS = (
    LOCKER_PATH,
    RUNNER_PATH,
    RUNTIME_SUPPORT_PATH,
    "src/proofgraph/__init__.py",
    "src/proofgraph/campaign.py",
    "src/proofgraph/scheduler.py",
    "src/proofgraph/onboarding.py",
    "src/proofgraph/domain_registry.py",
    "src/proofgraph/observation.py",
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
    "src/proofgraph_spiders/__init__.py",
    "src/proofgraph_spiders/discovery_domain.py",
    "src/proofgraph_spiders/models.py",
    "src/proofgraph_graphs/__init__.py",
    "src/proofgraph_graphs/errors.py",
    "src/proofgraph_graphs/wire.py",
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
    """The exact S2x6 package could not be derived or checked."""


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
            parse_constant=lambda token: (_ for _ in ()).throw(
                ValueError(f"non-finite constant {token!r}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise LockError(f"{label} is not strict JSON: {exc}") from exc
    canonical = canonical_json_bytes(value)
    if type(value) is not dict or payload not in {canonical, canonical + b"\n"}:
        raise LockError(f"{label} is not one exact canonical JSON object")
    return value


def _path_union(*groups: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(path for group in groups for path in group))


def _local_module_index(root: Path) -> Mapping[str, str]:
    """Map every repository-local Python module to its exact source path."""

    modules: dict[str, str] = {}
    for source_root, prefix in (
        (root / "src", ""),
        (root / "tools", "tools"),
    ):
        if source_root.is_symlink() or not source_root.is_dir():
            raise LockError(f"local import root is unavailable: {source_root}")
        for path in sorted(source_root.rglob("*.py")):
            if path.is_symlink() or not path.is_file():
                raise LockError(f"local import source is unsafe: {path}")
            relative = path.relative_to(source_root)
            parts = list(relative.with_suffix("").parts)
            if parts[-1] == "__init__":
                parts.pop()
            module_parts = ([prefix] if prefix else []) + parts
            if not module_parts:
                continue
            module = ".".join(module_parts)
            repository_path = path.relative_to(root).as_posix()
            prior = modules.setdefault(module, repository_path)
            if prior != repository_path:
                raise LockError(f"local module identity collides: {module}")
    return MappingProxyType(modules)


def _module_for_path(path: str) -> tuple[str, bool]:
    selected = Path(path)
    parts = list(selected.with_suffix("").parts)
    if parts[:1] == ["src"]:
        parts = parts[1:]
    is_package = parts[-1:] == ["__init__"]
    if is_package:
        parts.pop()
    return ".".join(parts), is_package


def _imported_local_modules(
    payload: bytes,
    *,
    path: str,
    module_index: Mapping[str, str],
) -> frozenset[str]:
    try:
        tree = ast.parse(payload, filename=path)
    except (SyntaxError, ValueError) as exc:
        raise LockError(f"locked Python source cannot be parsed: {path}") from exc
    current, is_package = _module_for_path(path)
    package_parts = current.split(".") if is_package else current.split(".")[:-1]
    found: set[str] = set()

    def add(module: str) -> None:
        if module in module_index:
            found.add(module)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                add(alias.name)
            continue
        if isinstance(node, ast.ImportFrom):
            if node.level:
                keep = len(package_parts) - (node.level - 1)
                if keep < 0:
                    raise LockError(f"relative import escapes package: {path}")
                prefix = package_parts[:keep]
                target = ".".join((*prefix, *((node.module or "").split("."))))
            else:
                target = node.module or ""
            target = target.strip(".")
            add(target)
            for alias in node.names:
                if alias.name != "*":
                    add(f"{target}.{alias.name}" if target else alias.name)
            continue
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "import_module"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and type(node.args[0].value) is str
        ):
            add(node.args[0].value)
    return frozenset(found)


def _require_closed_local_imports(
    root: Path,
    paths: Sequence[str],
    *,
    label: str,
) -> None:
    """Reject an implementation closure with an unlocked local import."""

    allowed = set(paths)
    module_index = _local_module_index(root)
    pending = [path for path in paths if path.endswith(".py")]
    visited: set[str] = set()
    missing: dict[str, set[str]] = {}
    while pending:
        path = pending.pop()
        if path in visited:
            continue
        visited.add(path)
        for module in _imported_local_modules(
            _read(root, path), path=path, module_index=module_index
        ):
            dependency = module_index[module]
            if dependency not in allowed:
                missing.setdefault(dependency, set()).add(path)
                continue
            if dependency.endswith(".py") and dependency not in visited:
                pending.append(dependency)
    if missing:
        details = "; ".join(
            f"{dependency} imported by {','.join(sorted(importers))}"
            for dependency, importers in sorted(missing.items())
        )
        raise LockError(f"{label} has unlocked local imports: {details}")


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
    roles: Mapping[str, str],
    *,
    virtual: Mapping[str, bytes],
) -> tuple[dict[str, Any], ...]:
    entries = []
    for path, role in roles.items():
        payload = virtual[path] if path in virtual else _read(root, path)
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
        canonical_json_bytes({"descriptor_type": kind, "descriptor_version": 1, **fields})
    )


def _self_digest(value: Mapping[str, Any]) -> dict[str, Any]:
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


def _result_replay_executor_authority(root: Path) -> str:
    """Read the one reviewed production-authority binding from the verifier."""

    source = _read(root, RESULT_REPLAY_PATH)
    pattern = re.compile(
        rb'^EXECUTOR_AUTHORITY = "(sha256:[0-9a-f]{64})"$', re.MULTILINE
    )
    matches = pattern.findall(source)
    if len(matches) != 1:
        raise LockError(
            "offline result verifier must contain one exact executor authority"
        )
    return matches[0].decode("ascii")


def _lean_executable_digest(root: Path) -> str:
    declaration = _read(root, LEAN_TOOLCHAIN_PATH)
    if declaration != b"leanprover/lean4:v4.32.2\n":
        raise LockError("S2x6 Lean toolchain is not exactly v4.32.2")
    encoded = declaration.decode("ascii").strip().replace("/", "--").replace(":", "---")
    elan_home = Path(os.environ.get("ELAN_HOME", str(Path.home() / ".elan")))
    candidate = (elan_home / "toolchains" / encoded / "bin" / "lean").resolve(strict=True)
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise LockError("the pinned Lean executable is unavailable")
    return sha256_digest(candidate.read_bytes())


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
    closure = _file_set_digest(
        root,
        implementation_paths,
        domain=f"validator implementation closure:{capability}",
        virtual=virtual,
    )
    validator = _descriptor_digest(
        "proofgraph.validator/3",
        {
            "capability": capability,
            "implementation_closure_digest": closure,
            "supported_trust_classification": trust.value,
            "toolchain_digest": toolchain_digest,
        },
    )
    workflow = ValidatorWorkflowSpec(
        validator_digest=validator,
        toolchain_digest=toolchain_digest,
        command_spec_digests=tuple(command.digest for command in commands),
    ).with_digest()
    entry = ValidatorEntry(
        capability=capability,
        validator_digest=validator,
        implementation_digest=workflow.digest,
        toolchain_digest=toolchain_digest,
        supported_trust_classification=trust,
    )
    return entry, {
        **entry.to_dict(),
        "implementation_closure_digest": closure,
        "implementation_paths": list(implementation_paths),
        "toolchain_paths": list(toolchain_paths),
    }, workflow


def _direct_entry(
    root: Path,
    *,
    capability: str,
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    trust: TrustClassification,
    virtual: Mapping[str, bytes],
) -> tuple[ValidatorEntry, dict[str, Any]]:
    implementation = _file_set_digest(
        root,
        implementation_paths,
        domain=f"validator implementation:{capability}",
        virtual=virtual,
    )
    toolchain = _file_set_digest(
        root,
        toolchain_paths,
        domain=f"validator toolchain:{capability}",
        virtual=virtual,
    )
    validator = _descriptor_digest(
        "proofgraph.validator/1",
        {
            "capability": capability,
            "implementation_digest": implementation,
            "supported_trust_classification": trust.value,
            "toolchain_digest": toolchain,
        },
    )
    entry = ValidatorEntry(
        capability=capability,
        validator_digest=validator,
        implementation_digest=implementation,
        toolchain_digest=toolchain,
        supported_trust_classification=trust,
    )
    return entry, {
        **entry.to_dict(),
        "implementation_closure_digest": implementation,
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
    implementation = _file_set_digest(
        root,
        implementation_paths,
        domain=f"reproducer implementation:{level.value}",
        virtual=virtual,
    )
    toolchain = _file_set_digest(
        root,
        toolchain_paths,
        domain=f"reproducer toolchain:{level.value}",
        virtual=virtual,
    )
    runner = _descriptor_digest(
        "proofgraph.reproducer/1",
        {
            "implementation_digest": implementation,
            "level": level.value,
            "toolchain_digest": toolchain,
        },
    )
    entry = ReproducerEntry(
        level=level,
        runner_digest=runner,
        allowed_command_digests=(command.command_digest,),
        implementation_digest=implementation,
        toolchain_digest=toolchain,
    )
    return entry, {
        **entry.to_dict(),
        "implementation_paths": list(implementation_paths),
        "toolchain_paths": list(toolchain_paths),
    }


def _source_definition(root: Path) -> dict[str, Any]:
    source = _strict_object(_read(root, SOURCE_PATH), label="S2x6 problem source")
    expected = {
        "citation": "Standard graceful-labeling definition; controlled exact S(2^6) calibration",
        "evidence_artifact_kind": CANDIDATE_KIND,
        "executable_model_path": "executable_model.py",
        "formal_module": "ProofGraphSpiderS2X6DiscoveryCalibration",
        "formal_theorem": "ProofGraphSpiderS2X6DiscoveryCalibration.target",
        "id": PACKAGE_ID,
        "lean_model_path": "reproduction/Verification.lean",
        "open_status_checked_at": "2026-08-14",
        "parameters": {
            "authorization_ceiling": "exact-s2x6-existence-only",
            "target_region": {
                "arm_lengths": [2, 2, 2, 2, 2, 2],
                "cardinality": 1,
                "schema_version": 1,
                "scope_type": "exact-six-arm-spider-instance-v1",
                "vertex_encoding": "hub-zero-arms-contiguous-outward-v1",
            },
            "variables": [{"name": "labeling", "type": "bijection from vertices to 0..12"}],
        },
        "schema_version": 1,
        "symmetries": ["label complementation", "permutation of equal-length arms"],
        "version": "1.0.0",
    }
    if source != expected:
        raise LockError("problem.source.json differs from the exact S2x6 definition")
    return source


def _bundle_commands(root: Path) -> tuple[BundleCommand, BundleCommand]:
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
    package_root = root / PACKAGE_RELATIVE
    if package_root.is_symlink() or not package_root.is_dir():
        raise LockError("S2x6 package root is missing or is a symlink")
    source = _source_definition(root)
    verification = _read(root, VERIFICATION_PATH)
    audit_wrapper = _read(root, AUDIT_WRAPPER_PATH)
    discover = _read(root, DISCOVER_PATH)
    try:
        verification_text = verification.decode("utf-8", errors="strict")
        discover_text = discover.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise LockError("S2x6 executable sources must be UTF-8") from exc
    if re.search(r"\b(?:sorry|admit|axiom|unsafe|native_decide)\b", verification_text):
        raise LockError("static S2x6 Lean source contains a proof escape")
    if "theorem target : Target :=" not in verification_text:
        raise LockError("static S2x6 Lean source omits the existential target")
    # The producer is an embedded reviewed program.  Its source may name the
    # instance and graph identities but may not contain a discovered labeling.
    for forbidden in ("KNOWN_WITNESS", "EXPECTED_LABELS", "59f6b7dff26aa6a4"):
        if forbidden in discover_text:
            raise LockError("discovery source embeds a forbidden witness identity")

    toolchain_payload = canonical_json_bytes(TOOLCHAIN_LOCK) + b"\n"
    virtual = {TOOLCHAIN_LOCK_PATH: toolchain_payload}
    python_toolchain = (LEAN_TOOLCHAIN_PATH, TOOLCHAIN_LOCK_PATH)
    lean_toolchain = (LEAN_TOOLCHAIN_PATH, LAKEFILE_PATH, TOOLCHAIN_LOCK_PATH)
    python_toolchain_digest = _file_set_digest(
        root, python_toolchain, domain="S2x6 Python toolchain", virtual=virtual
    )
    lean_toolchain_digest = _file_set_digest(
        root, lean_toolchain, domain="S2x6 Lean toolchain", virtual=virtual
    )
    python_executable = _executable_digest("python3")
    lean_executable = _lean_executable_digest(root)
    python_limits = {"memory_bytes": 268_435_456, "process_limit": 1, "timeout_seconds": 10}
    lean_limits = {"memory_bytes": 8_589_934_592, "process_limit": 1, "timeout_seconds": 60}

    semantic_command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=sha256_digest(_read(root, ARTIFACT_VALIDATOR_PATH)),
        stage_toolchain_digest=python_toolchain_digest,
        executable_alias="python3",
        executable_digest=python_executable,
        argv_template=(
            "python3", "{validator_program}", "semantic", "{artifact_envelope}",
            "{artifact_payload}", "{statement_snapshot}", "{executable_model}",
            "{sanity_suite}",
        ),
        input_layout={
            "validator_program": "validator.py",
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

    def candidate_command(checker: str) -> ValidatorCommandSpec:
        return ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=sha256_digest(_read(root, ARTIFACT_VALIDATOR_PATH)),
            stage_toolchain_digest=python_toolchain_digest,
            executable_alias="python3",
            executable_digest=python_executable,
            argv_template=(
                "python3", "{validator_program}", "candidate", "{artifact_envelope}",
                "{artifact_payload}", "{certificate_checker}",
            ),
            input_layout={
                "validator_program": "validator.py",
                "artifact_envelope": "artifact.json",
                "artifact_payload": "payload.bin",
                "certificate_checker": Path(checker).name,
            },
            fixed_input_digests={
                "validator_program": sha256_digest(_read(root, ARTIFACT_VALIDATOR_PATH)),
                "certificate_checker": sha256_digest(_read(root, checker)),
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
        raise LockError("primary and independent candidate workflows collide")

    renderer_digest = sha256_digest(_read(root, RENDERER_PATH))
    binder_digest = sha256_digest(_read(root, LEAN_BINDER_PATH))
    render_command = ValidatorCommandSpec(
        stage="lean_render",
        stage_implementation_digest=renderer_digest,
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="python3",
        executable_digest=python_executable,
        argv_template=("python3", "{renderer_program}", "{artifact_payload}"),
        input_layout={
            "renderer_program": "render_candidate_lean.py",
            "artifact_payload": "payload.bin",
        },
        fixed_input_digests={"renderer_program": renderer_digest},
        dynamic_input_roles=("artifact_payload",),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.OUTPUT,
        result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
        expected_exit_code=0,
        environment={},
        resource_limits=python_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()
    build_command = ValidatorCommandSpec(
        stage="lean_build",
        stage_implementation_digest=renderer_digest,
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="lean",
        executable_digest=lean_executable,
        argv_template=(
            "lean", "-j", "1", "-o", "../output/Verification.olean", "{generated_spec}",
        ),
        input_layout={"generated_spec": "Verification.lean"},
        fixed_input_digests={},
        dynamic_input_roles=(),
        required_upstream_bindings={
            "generated_spec": ValidatorUpstreamBinding(
                stage="lean_render", channel=ValidatorUpstreamChannel.RESULT
            )
        },
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.OUTPUT,
        result_protocol=ValidatorResultProtocol.OPAQUE_SUCCESS,
        expected_exit_code=0,
        environment={"LEAN_NUM_THREADS": "1"},
        resource_limits=lean_limits,
        network_policy={"mode": "disabled"},
    ).with_digest()
    audit_command = ValidatorCommandSpec(
        stage="lean_audit",
        stage_implementation_digest=sha256_digest(audit_wrapper),
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="lean",
        executable_digest=lean_executable,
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
    binding_command = ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=binder_digest,
        stage_toolchain_digest=lean_toolchain_digest,
        executable_alias="python3",
        executable_digest=python_executable,
        argv_template=(
            "python3", "{validator_program}", "{artifact_envelope}",
            "{artifact_payload}", "{generated_spec}", "{lean_audit_output}",
            "{validator_context}", "{renderer_program}",
        ),
        input_layout={
            "validator_program": "lean_artifact_validator.py",
            "artifact_envelope": "artifact.json",
            "artifact_payload": "payload.bin",
            "generated_spec": "Verification.lean",
            "lean_audit_output": "build-output.bin",
            "validator_context": "context.json",
            "renderer_program": "render_candidate_lean.py",
        },
        fixed_input_digests={
            "validator_program": binder_digest,
            "renderer_program": renderer_digest,
        },
        dynamic_input_roles=("artifact_envelope", "artifact_payload", "validator_context"),
        required_upstream_bindings={
            "generated_spec": ValidatorUpstreamBinding(
                stage="lean_render", channel=ValidatorUpstreamChannel.RESULT
            ),
            "lean_audit_output": ValidatorUpstreamBinding(
                stage="lean_audit", channel=ValidatorUpstreamChannel.RESULT
            ),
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
        (LOCKER_PATH, ARTIFACT_VALIDATOR_PATH, SOURCE_PATH, STATEMENT_PATH,
         EXECUTABLE_PATH, SCHEMA_PATH, SANITY_PATH, VERIFICATION_PATH),
        CORE_RECORD_PATHS,
    )
    primary_paths = _path_union(
        (ARTIFACT_VALIDATOR_PATH, PRIMARY_PATH, SOURCE_PATH, STATEMENT_PATH),
        CORE_RECORD_PATHS,
    )
    independent_paths = _path_union(
        (ARTIFACT_VALIDATOR_PATH, INDEPENDENT_PATH, SOURCE_PATH, STATEMENT_PATH),
        CORE_RECORD_PATHS,
    )
    lean_paths = _path_union(
        (LEAN_BINDER_PATH, RENDERER_PATH, AUDIT_WRAPPER_PATH, SOURCE_PATH, STATEMENT_PATH),
        CORE_RECORD_PATHS,
    )
    closure_paths = _path_union(CLOSURE_PATHS, CORE_RECORD_PATHS)
    audit_paths = _path_union(AUDIT_PATHS, CORE_RECORD_PATHS)
    for label, paths in (
        ("semantic validator", semantic_paths),
        ("primary validator", primary_paths),
        ("independent validator", independent_paths),
        ("Lean validator", lean_paths),
        ("closure validator", closure_paths),
        ("audit validator", audit_paths),
    ):
        _require_closed_local_imports(
            root,
            paths,
            label=f"S2x6 {label}",
        )
    workflow_items = (
        _workflow_entry(
            root, capability=SEMANTIC_CAPABILITY, commands=(semantic_command,),
            implementation_paths=semantic_paths, toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED, virtual=virtual,
        ),
        _workflow_entry(
            root, capability=PRIMARY_CAPABILITY, commands=(primary_command,),
            implementation_paths=primary_paths, toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED, virtual=virtual,
        ),
        _workflow_entry(
            root, capability=INDEPENDENT_CAPABILITY, commands=(independent_command,),
            implementation_paths=independent_paths, toolchain_paths=python_toolchain,
            toolchain_digest=python_toolchain_digest,
            trust=TrustClassification.EXTERNAL_CHECKED, virtual=virtual,
        ),
        _workflow_entry(
            root, capability=LEAN_CAPABILITY,
            commands=(render_command, build_command, audit_command, binding_command),
            implementation_paths=lean_paths, toolchain_paths=lean_toolchain,
            toolchain_digest=lean_toolchain_digest,
            trust=TrustClassification.LEAN_KERNEL_VERIFIED, virtual=virtual,
        ),
    )
    direct_items = (
        _direct_entry(
            root, capability=CLOSURE_CAPABILITY,
            implementation_paths=closure_paths,
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED, virtual=virtual,
        ),
        _direct_entry(
            root, capability=AUDIT_CAPABILITY,
            implementation_paths=audit_paths,
            toolchain_paths=python_toolchain,
            trust=TrustClassification.EXTERNAL_CHECKED, virtual=virtual,
        ),
    )
    validator_entries = tuple(item[0] for item in (*workflow_items, *direct_items))
    validator_locks = tuple(item[1] for item in (*workflow_items, *direct_items))
    workflows = tuple(item[2] for item in workflow_items)
    commands = (
        semantic_command, primary_command, independent_command, render_command,
        build_command, audit_command, binding_command,
    )

    result_command, reproduction_build_command = _bundle_commands(root)
    result_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        CORE_RECORD_PATHS,
        (RESULT_REPLAY_PATH, ARTIFACT_VALIDATOR_PATH, LOCKER_PATH, PRIMARY_PATH,
         INDEPENDENT_PATH, RENDERER_PATH, LEAN_BINDER_PATH, AUDIT_WRAPPER_PATH),
    )
    reproduction_build_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        (RENDERER_PATH, LEAN_BINDER_PATH, AUDIT_WRAPPER_PATH, VERIFICATION_PATH),
    )
    _require_closed_local_imports(
        root,
        result_paths,
        label="S2x6 result reproducer",
    )
    _require_closed_local_imports(
        root,
        reproduction_build_paths,
        label="S2x6 build reproducer",
    )
    reproducer_items = (
        _reproducer_entry(
            root, level=ReproductionLevel.RESULT_VERIFICATION,
            command=result_command, implementation_paths=result_paths,
            toolchain_paths=lean_toolchain, virtual=virtual,
        ),
        _reproducer_entry(
            root, level=ReproductionLevel.BUILD_REPRODUCTION,
            command=reproduction_build_command,
            implementation_paths=reproduction_build_paths,
            toolchain_paths=lean_toolchain, virtual=virtual,
        ),
    )
    registry = ValidatorRegistry(
        validator_entries=validator_entries,
        reproducer_entries=tuple(item[0] for item in reproducer_items),
    ).with_digest()
    policy = AcceptancePolicy(
        version="spider-s2x6-discovery-calibration-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind=STATEMENT_KIND,
                required_capabilities=(SEMANTIC_CAPABILITY,),
            ),
            ArtifactValidationRequirement(
                artifact_kind=CANDIDATE_KIND,
                required_capabilities=tuple(sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY, LEAN_CAPABILITY))),
            ),
        ),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="4.32.2",
        mathlib_revision="not-used",
        result_verification_required=True,
        build_reproduction_required=True,
        # Independence is exact and kind-scoped below: the candidate requires
        # both distinct certificate checkers (plus Lean), while the frozen
        # statement has one semantic validator.  The global flag would demand
        # two validators for every Artifact and make that statement impossible.
        independent_second_check_required=False,
    ).with_digest()
    fingerprint = compute_semantic_fingerprint(
        source_snapshot_bytes=_read(root, STATEMENT_PATH),
        executable_model_bytes=_read(root, EXECUTABLE_PATH),
        lean_spec_bytes=verification,
        parameters=source["parameters"],
        formal_module=source["formal_module"],
        formal_theorem=source["formal_theorem"],
        executable_model_path=source["executable_model_path"],
        lean_model_path=source["lean_model_path"],
        symmetries=tuple(source["symmetries"]),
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
        parameters=source["parameters"],
        formal_target={
            "module": source["formal_module"],
            "specification_hash": fingerprint,
            "theorem": source["formal_theorem"],
        },
        acceptance_policy_digest=policy.digest,
        models={"executable": source["executable_model_path"], "lean": source["lean_model_path"]},
        symmetries=tuple(source["symmetries"]),
    )

    all_bound = _path_union(
        semantic_paths, primary_paths, independent_paths, lean_paths,
        CLOSURE_PATHS, AUDIT_PATHS, result_paths, reproduction_build_paths,
        python_toolchain, lean_toolchain, (DISCOVER_PATH, EXACT_NEGATION_PATH,
        LITERATURE_PATH, README_PATH, SCHEMA_PATH),
    )
    named_roles = {
        LOCKER_PATH: "lock_generator",
        RUNNER_PATH: "campaign_runner",
        RESULT_REPLAY_PATH: "result_replay_validator",
        RUNTIME_SUPPORT_PATH: "campaign_runtime_support",
        ARTIFACT_VALIDATOR_PATH: "artifact_validator",
        SOURCE_PATH: "semantic_source",
        STATEMENT_PATH: "statement_snapshot",
        EXACT_NEGATION_PATH: "exact_negation_snapshot",
        LITERATURE_PATH: "literature_snapshot",
        EXECUTABLE_PATH: "executable_model",
        DISCOVER_PATH: "witness_free_discovery_program",
        PRIMARY_PATH: "primary_certificate_checker",
        INDEPENDENT_PATH: "independent_certificate_checker",
        RENDERER_PATH: "candidate_lean_renderer",
        LEAN_BINDER_PATH: "candidate_lean_binder",
        VERIFICATION_PATH: "static_semantic_lean_verification",
        AUDIT_WRAPPER_PATH: "lean_audit_wrapper",
        TOOLCHAIN_LOCK_PATH: "package_toolchain_lock",
        LEAN_TOOLCHAIN_PATH: "package_lean_toolchain",
        LAKEFILE_PATH: "package_lake_configuration",
    }
    for path in all_bound:
        named_roles.setdefault(path, "bound_implementation_dependency")
    components = _inventory(root, named_roles, virtual=virtual)
    validator_lock = _self_digest(
        {
            "command_specs": tuple(item.to_dict() for item in commands),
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
            "commands": (result_command.to_dict(), reproduction_build_command.to_dict()),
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
    expected_authority = BoundedLocalCampaignExecutor.authority_digest()
    if _result_replay_executor_authority(resolved) != expected_authority:
        raise LockError(
            "offline result verifier production executor authority is stale"
        )
    return dict(sorted(_package_outputs(resolved).items(), key=lambda item: item[0].as_posix()))


def discovery_command_spec(root: Path = DEFAULT_ROOT) -> NodeCommandSpec:
    """Return the reviewed producer command with source embedded in argv."""

    resolved = _root(root)
    source = _read(resolved, DISCOVER_PATH)
    try:
        program = source.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise LockError("discover.py is not UTF-8") from exc
    toolchain_payload = canonical_json_bytes(TOOLCHAIN_LOCK) + b"\n"
    toolchain = _file_set_digest(
        resolved,
        (LEAN_TOOLCHAIN_PATH, TOOLCHAIN_LOCK_PATH),
        domain="S2x6 discovery toolchain",
        virtual={TOOLCHAIN_LOCK_PATH: toolchain_payload},
    )
    node = NodeSpec(
        id="spider-s2x6-dfs",
        version="1.0.0",
        implementation_digest=_file_set_digest(
            resolved, (DISCOVER_PATH,), domain="S2x6 discovery implementation"
        ),
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        input_types=(),
        output_types=(CANDIDATE_KIND,),
        deterministic=True,
        resource_limits={"wall_seconds": 10, "memory_bytes": 268_435_456, "process_limit": 1},
        network_policy={"mode": "disabled"},
        required_validation_capabilities=tuple(sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY, LEAN_CAPABILITY))),
        retry_policy={"max_attempts": 1},
        toolchain_digest=toolchain,
    )
    return NodeCommandSpec(
        strategy_id="spider.s2x6.dfs",
        node_spec=node,
        executable_digest=_executable_digest("python3"),
        argv=(
            "python3", "-c", program,
            "--instance-json", canonical_json_bytes(INSTANCE).decode("utf-8"),
            "--node-limit", "1000", "--output", "candidate.json",
        ),
        environment={},
        outputs=(
            NodeOutputSpec(
                role="graceful_labeling",
                artifact_kind=CANDIDATE_KIND,
                relative_path="candidate.json",
                media_type="application/vnd.proofgraph.graceful-labeling+json",
            ),
        ),
    ).with_digest()


def production_profile(root: Path = DEFAULT_ROOT) -> ProblemProfile:
    """Return the trusted exact-singleton package and executor profile."""

    resolved = _root(root)
    outputs = build_outputs(resolved)
    expected_generated = {
        relative.relative_to(PACKAGE_RELATIVE).as_posix() for relative in outputs
    }
    if expected_generated != set(GENERATED_NAMES):
        raise LockError("generated package path set differs from the closed profile")
    paths = set(PROFILE_PACKAGE_PATHS)
    media = {
        ".json": "application/json",
        ".yaml": "application/json",
        ".md": "text/markdown",
        ".py": "text/x-python",
        ".lean": "text/x-lean",
        ".toml": "application/toml",
    }
    command = discovery_command_spec(resolved)
    registration = spider_discovery_domain_registration()
    profile = ProblemProfile(
        profile_id="spiders.s2x6.discovery",
        profile_version="1",
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        domain_pack_registration_digest=registration.registration_digest,
        required_inputs=tuple(
            ProfileInput(
                path=path,
                role="package_input",
                media_type=(
                    "text/plain" if path == "lean-toolchain" else media.get(Path(path).suffix, "application/octet-stream")
                ),
            )
            for path in sorted(paths)
        ),
        accepted_artifact_kinds=tuple(sorted((STATEMENT_KIND, CANDIDATE_KIND))),
        required_validation_capabilities=tuple(sorted((
            SEMANTIC_CAPABILITY, PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY,
            LEAN_CAPABILITY, CLOSURE_CAPABILITY, AUDIT_CAPABILITY,
        ))),
        strategy_ids=("spider.s2x6.dfs",),
        strategy_command_bindings=(
            StrategyCommandBinding(
                strategy_id="spider.s2x6.dfs",
                command_spec_digest=command.digest,
                expected_edge_kind="verified_by",
            ),
        ),
        execution_policy=CampaignExecutionPolicy.production_local(
            max_stdout_bytes=4096,
            max_stderr_bytes=4096,
            max_output_file_bytes=4096,
            max_aggregate_output_bytes=4096,
            max_output_entries=1,
        ),
        root_claim_kind="existence",
        route_template="leaf-evidence-route-v1",
        implementation_lock_paths=("validator_implementations.lock.json",),
        reproduction_lock_paths=("reproduction_commands.lock.json",),
    ).with_digest()
    return profile


def check_outputs(root: Path = DEFAULT_ROOT) -> tuple[str, ...]:
    """Return deterministic source/lock mismatch descriptions."""

    resolved = _root(root)
    try:
        outputs = build_outputs(resolved)
        discovery_command_spec(resolved).require_valid_digest()
        production_profile(resolved).require_valid_digest()
    except (LockError, OSError, TypeError, ValueError) as exc:
        return (f"lock derivation failed: {exc}",)
    failures = []
    package_root = resolved / PACKAGE_RELATIVE
    for path in sorted(package_root.rglob("*")):
        relative = path.relative_to(package_root)
        if (
            ".lake" in relative.parts
            or "__pycache__" in relative.parts
            or path.name == "lake-manifest.json"
            or path.suffix == ".pyc"
        ):
            failures.append(f"{PACKAGE_PREFIX}/{relative.as_posix()}: generated residue is forbidden")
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
                value = _strict_object(candidate.read_bytes(), label=f"approval {candidate.name}")
            except LockError:
                continue
            if value.get("problem_id") == PACKAGE_ID:
                found.add(candidate.relative_to(root))
    return tuple(sorted(found, key=lambda path: path.as_posix()))


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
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
    """Write derived locks only while no approval binds this package."""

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


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--write", action="store_true")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    args = parser.parse_args(arguments)
    try:
        if args.write:
            for path in write_outputs(args.root):
                print(f"wrote {path.as_posix()}")
            return 0
        failures = check_outputs(args.root)
        if failures:
            for failure in failures:
                print(failure, file=sys.stderr)
            return 1
        print("S2x6 discovery package locks are current")
        return 0
    except (LockError, OSError, TypeError, ValueError) as exc:
        print(f"S2x6 discovery package lock error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
