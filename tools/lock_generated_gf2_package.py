#!/usr/bin/env python3
"""Deterministically freeze the two generated GF(2) campaign packages.

The command derives locks only from reviewed repository bytes.  ``--write``
never creates approvals, preflight receipts, activations, or runtime state.
"""

from __future__ import annotations

import argparse
import ast
from collections.abc import Mapping, Sequence
from functools import lru_cache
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
    DeclaredProblemInputSpec,
    NodeCommandSpecV2,
    NodeOutputSpec,
)
from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest  # noqa: E402
from proofgraph.manifest import compute_semantic_fingerprint  # noqa: E402
from proofgraph.models import (  # noqa: E402
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    NativeDecidePolicy,
    NodeSpec,
    ProblemManifest,
    ReproducerEntry,
    ReproductionLevel,
    ScopeRef,
    TrustClassification,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.onboarding import (  # noqa: E402
    CampaignExecutionPolicy,
    ProblemProfile,
    ProfileInput,
    StrategyCommandBinding,
)
from proofgraph_gf2.domain_pack import (  # noqa: E402
    DOMAIN_PACK_AND_VERSION,
    INCONSISTENCY_ARTIFACT_KIND,
    SOLUTION_ARTIFACT_KIND,
    canonical_instance_scope,
    gf2_domain_registration,
)
from proofgraph_gf2.models import GF2LinearSystem  # noqa: E402


PACKAGE_DIRECTORY: Final[str] = "generated_gf2_campaign_calibration"
PACKAGE_RELATIVE: Final[Path] = Path("problems") / PACKAGE_DIRECTORY
LOCK_INTERFACE_VERSION: Final[str] = "proofgraph.package-lock/2"
VALIDATOR_LOCK_TYPE: Final[str] = "proofgraph.validator-implementations.lock/1"
REPRODUCTION_LOCK_TYPE: Final[str] = "proofgraph.reproduction-commands.lock/1"
STATEMENT_KIND: Final[str] = "core/FormalStatement@1"

PRIMARY_CAPABILITY: Final[str] = "proofgraph.gf2.generated.certificate.primary"
INDEPENDENT_CAPABILITY: Final[str] = (
    "proofgraph.gf2.generated.certificate.independent"
)
CLOSURE_CAPABILITY: Final[str] = "core.closure.validate"
AUDIT_CAPABILITY: Final[str] = "core.audit.dependency"

LOCKER_PATH = "tools/lock_generated_gf2_package.py"
RUNNER_PATH = "tools/run_generated_gf2_campaign.py"
VALIDATOR_PATH = "tools/validate_generated_gf2_artifact.py"
RESULT_REPLAY_PATH = "tools/verify_generated_gf2_result.py"
RUNTIME_SUPPORT_PATH = "tools/campaign_runtime_support.py"

CASES: Final[Mapping[str, Mapping[str, str]]] = {
    "negative": {
        "candidate_kind": INCONSISTENCY_ARTIFACT_KIND,
        "edge_kind": "refutes",
        "formal_module": "GF2GeneratedNegative",
        "formal_theorem": "GF2GeneratedNegative.Target",
        "package_id": "proofgraph.gf2.generated.calibration.negative",
        "status": "disproved",
    },
    "positive": {
        "candidate_kind": SOLUTION_ARTIFACT_KIND,
        "edge_kind": "verified_by",
        "formal_module": "GF2GeneratedPositive",
        "formal_theorem": "GF2GeneratedPositive.Target",
        "package_id": "proofgraph.gf2.generated.calibration.positive",
        "status": "proved",
    },
}
EXPECTED_INPUT_DIGESTS: Final[Mapping[str, str]] = {
    "negative": "sha256:93438e6dd41248534d801a514bc7735b4637815c3e691ca36ada33f6d411c02e",
    "positive": "sha256:194ebaf2510c7d4917da0ad91b4f72935d48f35099e699bc4d7631b84fa2c6ec",
}
EXPECTED_PHASE1_SOURCE_DIGESTS: Final[Mapping[str, str]] = {
    "discover.py": "sha256:0cc80a1790c20791d7f8da55bf0f4015f9de59a079cbc8d0b5a787128b1e37e0",
    "verify_certificate.py": "sha256:8c40bf6ca8eaa7d0169102b446a5c7108bef7cda7a7dfc2bfa13cad300ad2012",
    "verify_certificate_independent.py": "sha256:bd278be81ea6ddf34f29497604d2a2b4369a26c76663e6977b683dbeab363c0c",
}

GENERATED_NAMES = (
    "acceptance_policy.yaml",
    "problem.yaml",
    "reproduction_commands.lock.json",
    "toolchain.lock.json",
    "validator_implementations.lock.json",
    "validator_registry.yaml",
)
PROFILE_PACKAGE_PATHS = (
    "README.md",
    "acceptance_policy.yaml",
    "counterexample.schema.json",
    "discover.py",
    "executable_model.py",
    "formal_spec.txt",
    "instance.json",
    "literature.md",
    "problem.source.json",
    "problem.yaml",
    "reproduction_commands.lock.json",
    "sanity/examples.json",
    "toolchain.lock.json",
    "validator_implementations.lock.json",
    "validator_registry.yaml",
    "verify_certificate.py",
    "verify_certificate_independent.py",
)

DOMAIN_REVIEW_PATHS = (
    "src/proofgraph_gf2/__init__.py",
    "src/proofgraph_gf2/domain_pack.py",
    "src/proofgraph_gf2/errors.py",
    "src/proofgraph_gf2/models.py",
    "src/proofgraph_gf2/wire.py",
)
CORE_RECORD_PATHS = (
    LOCKER_PATH,
    RUNNER_PATH,
    RUNTIME_SUPPORT_PATH,
    "src/proofgraph/__init__.py",
    "src/proofgraph/audit.py",
    "src/proofgraph/bundle.py",
    "src/proofgraph/campaign.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/closure.py",
    "src/proofgraph/coverage.py",
    "src/proofgraph/domain_registry.py",
    "src/proofgraph/errors.py",
    "src/proofgraph/executor.py",
    "src/proofgraph/graph.py",
    "src/proofgraph/interfaces.py",
    "src/proofgraph/ledger.py",
    "src/proofgraph/manifest.py",
    "src/proofgraph/models.py",
    "src/proofgraph/onboarding.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/reproduction.py",
    "src/proofgraph/result_identity.py",
    "src/proofgraph/runtime.py",
    "src/proofgraph/sandbox.py",
    "src/proofgraph/sandbox_worker.py",
    "src/proofgraph/scheduler.py",
    "src/proofgraph/storage.py",
    *DOMAIN_REVIEW_PATHS,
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
    """A generated GF(2) package could not be derived exactly."""


def _root(root: Path) -> Path:
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise LockError(f"repository root does not exist: {root}") from exc
    if not resolved.is_dir():
        raise LockError("repository root is not a directory")
    return resolved


def _case(case: str) -> Mapping[str, str]:
    try:
        return CASES[case]
    except KeyError as exc:
        raise LockError(f"unknown generated GF(2) case: {case!r}") from exc


def _prefix(case: str) -> str:
    _case(case)
    return f"problems/{PACKAGE_DIRECTORY}/{case}"


def _path(case: str, name: str) -> str:
    return f"{_prefix(case)}/{name}"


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


@lru_cache(maxsize=4)
def _local_module_index(root: Path) -> Mapping[str, str]:
    """Map every repo-local Python module relevant to this campaign to a path."""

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
    """Fail when a transitive repo-local import lies outside an exact closure."""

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


def _domain_review_digest(root: Path) -> str:
    transcript = bytearray(b"ProofGraph GF(2) reviewed domain closure\x00v1\x00")
    for path in DOMAIN_REVIEW_PATHS:
        encoded = path.encode("utf-8")
        payload = _read(root, path)
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


def domain_registration(root: Path = DEFAULT_ROOT):
    return gf2_domain_registration(
        reviewed_implementation_digest=_domain_review_digest(_root(root))
    )


def _inventory(
    root: Path,
    roles: Mapping[str, str],
    *,
    virtual: Mapping[str, bytes],
) -> tuple[dict[str, Any], ...]:
    items = []
    for path, role in roles.items():
        payload = virtual[path] if path in virtual else _read(root, path)
        items.append(
            {
                "byte_length": len(payload),
                "digest": sha256_digest(payload),
                "path": path,
                "role": role,
            }
        )
    return tuple(sorted(items, key=lambda item: (item["role"], item["path"])))


def _descriptor_digest(kind: str, fields: Mapping[str, Any]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {"descriptor_type": kind, "descriptor_version": 1, **fields}
        )
    )


def _self_digest(value: Mapping[str, Any]) -> dict[str, Any]:
    result = {**value, "digest": ""}
    result["digest"] = record_digest(result)
    return result


def _executable_digest(alias: str) -> str:
    located = shutil.which(alias)
    if located is None:
        raise LockError(f"required executable is unavailable: {alias}")
    selected = Path(located).resolve(strict=True)
    if not selected.is_file() or not os.access(selected, os.X_OK):
        raise LockError(f"required executable is not executable: {alias}")
    return sha256_digest(selected.read_bytes())


def _require_verifier_executor_authority(root: Path) -> None:
    source = _read(root, RESULT_REPLAY_PATH)
    matches = re.findall(
        rb'EXECUTOR_AUTHORITY\s*=\s*\(\s*"(sha256:[0-9a-f]{64})"\s*\)',
        source,
    )
    if matches != [BoundedLocalCampaignExecutor.authority_digest().encode("ascii")]:
        raise LockError("offline verifier executor authority is stale or ambiguous")


def _toolchain_payload() -> bytes:
    return canonical_json_bytes(
        {
            "python_executable_digest": _executable_digest("python3"),
            "python_minimum": "3.11",
            "schema_version": 1,
        }
    )


def _workflow_entry(
    root: Path,
    *,
    capability: str,
    command: ValidatorCommandSpec,
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    toolchain_digest: str,
    virtual: Mapping[str, bytes],
) -> tuple[ValidatorEntry, dict[str, Any], ValidatorWorkflowSpec]:
    closure = _file_set_digest(
        root,
        implementation_paths,
        domain=f"validator implementation closure:{capability}",
        virtual=virtual,
    )
    validator_digest = _descriptor_digest(
        "proofgraph.validator/3",
        {
            "capability": capability,
            "implementation_closure_digest": closure,
            "supported_trust_classification": TrustClassification.EXTERNAL_CHECKED.value,
            "toolchain_digest": toolchain_digest,
        },
    )
    workflow = ValidatorWorkflowSpec(
        validator_digest=validator_digest,
        toolchain_digest=toolchain_digest,
        command_spec_digests=(command.digest,),
    ).with_digest()
    entry = ValidatorEntry(
        capability=capability,
        validator_digest=validator_digest,
        implementation_digest=workflow.digest,
        toolchain_digest=toolchain_digest,
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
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
            "supported_trust_classification": TrustClassification.EXTERNAL_CHECKED.value,
            "toolchain_digest": toolchain,
        },
    )
    entry = ValidatorEntry(
        capability=capability,
        validator_digest=validator,
        implementation_digest=implementation,
        toolchain_digest=toolchain,
        supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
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


def _source_definition(root: Path, case: str) -> dict[str, Any]:
    config = _case(case)
    source = _strict_object(
        _read(root, _path(case, "problem.source.json")),
        label=f"generated GF(2) {case} problem source",
    )
    instance = _read(root, _path(case, "instance.json"))
    phase1_instance = _read(
        root, f"problems/generated_gf2_calibration/instances/{case}.json"
    )
    expected = {
        "case_id": case,
        "column_count": 16,
        "expected_edge_kind": config["edge_kind"],
        "expected_status": config["status"],
        "instance_payload_digest": EXPECTED_INPUT_DIGESTS[case],
        "row_count": 17,
        "schema_version": 1,
    }
    if (
        source != expected
        or len(instance) != 478
        or instance != phase1_instance
        or sha256_digest(instance) != EXPECTED_INPUT_DIGESTS[case]
    ):
        raise LockError(f"generated GF(2) {case} source or 478-byte input differs")
    GF2LinearSystem.from_bytes(instance)
    return source


def _bundle_commands() -> tuple[BundleCommand, BundleCommand]:
    executable = _executable_digest("python3")
    return tuple(
        BundleCommand.create(
            level=level,
            argv=("python3", "-I", "-S", "verify_result.py", mode),
            executable_digest=executable,
            cwd=".",
            expected_exit_code=0,
            timeout_seconds=20,
            memory_bytes=268_435_456,
            process_limit=1,
        )
        for level, mode in (
            (ReproductionLevel.RESULT_VERIFICATION, "result"),
            (ReproductionLevel.BUILD_REPRODUCTION, "build"),
        )
    )  # type: ignore[return-value]


def _package_outputs(root: Path, case: str) -> dict[Path, bytes]:
    config = _case(case)
    package_root = root / PACKAGE_RELATIVE / case
    if package_root.is_symlink() or not package_root.is_dir():
        raise LockError(f"generated GF(2) {case} package root is missing")
    source = _source_definition(root, case)
    for name, digest in EXPECTED_PHASE1_SOURCE_DIGESTS.items():
        phase2 = _read(root, _path(case, name))
        phase1 = _read(root, f"problems/generated_gf2_calibration/{name}")
        if phase2 != phase1 or sha256_digest(phase2) != digest:
            raise LockError(
                f"generated GF(2) {case} {name} is not byte-identical phase 1"
            )
    instance_path = _path(case, "instance.json")
    discover_path = _path(case, "discover.py")
    primary_path = _path(case, "verify_certificate.py")
    independent_path = _path(case, "verify_certificate_independent.py")
    executable_path = _path(case, "executable_model.py")
    formal_path = _path(case, "formal_spec.txt")
    schema_path = _path(case, "counterexample.schema.json")
    sanity_path = _path(case, "sanity/examples.json")
    toolchain_path = _path(case, "toolchain.lock.json")

    toolchain_payload = _toolchain_payload()
    virtual = {toolchain_path: toolchain_payload}
    toolchain_paths = (toolchain_path,)
    toolchain_digest = _file_set_digest(
        root,
        toolchain_paths,
        domain=f"generated GF(2) {case} Python toolchain",
        virtual=virtual,
    )
    python_digest = _executable_digest("python3")
    limits = {
        "memory_bytes": 268_435_456,
        "process_limit": 1,
        "timeout_seconds": 10,
    }

    def validator_command(checker: str) -> ValidatorCommandSpec:
        return ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=sha256_digest(_read(root, VALIDATOR_PATH)),
            stage_toolchain_digest=toolchain_digest,
            executable_alias="python3",
            executable_digest=python_digest,
            argv_template=(
                "python3",
                "-I",
                "-S",
                "{validator_program}",
                "{certificate_checker}",
                "{problem_input}",
                "{statement_envelope}",
                "{artifact_envelope}",
                "{artifact_payload}",
                config["candidate_kind"],
            ),
            input_layout={
                "artifact_envelope": "candidate-artifact.json",
                "artifact_payload": "candidate.json",
                "certificate_checker": Path(checker).name,
                "problem_input": "instance.json",
                "statement_envelope": "statement-artifact.json",
                "validator_program": "validator.py",
            },
            fixed_input_digests={
                "certificate_checker": sha256_digest(_read(root, checker)),
                "validator_program": sha256_digest(_read(root, VALIDATOR_PATH)),
            },
            dynamic_input_roles=(
                "artifact_envelope",
                "artifact_payload",
                "problem_input",
                "statement_envelope",
            ),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits=limits,
            network_policy={"mode": "disabled"},
        ).with_digest()

    primary_command = validator_command(primary_path)
    independent_command = validator_command(independent_path)
    if primary_command.digest == independent_command.digest:
        raise LockError("independent GF(2) validator commands collide")
    shared_paths = _path_union(
        (VALIDATOR_PATH, instance_path, executable_path, formal_path),
        CORE_RECORD_PATHS,
    )
    primary_paths = _path_union(shared_paths, (primary_path,))
    independent_paths = _path_union(shared_paths, (independent_path,))
    _require_closed_local_imports(
        root, primary_paths, label=f"generated GF(2) {case} primary validator"
    )
    _require_closed_local_imports(
        root,
        independent_paths,
        label=f"generated GF(2) {case} independent validator",
    )
    workflow_items = (
        _workflow_entry(
            root,
            capability=PRIMARY_CAPABILITY,
            command=primary_command,
            implementation_paths=primary_paths,
            toolchain_paths=toolchain_paths,
            toolchain_digest=toolchain_digest,
            virtual=virtual,
        ),
        _workflow_entry(
            root,
            capability=INDEPENDENT_CAPABILITY,
            command=independent_command,
            implementation_paths=independent_paths,
            toolchain_paths=toolchain_paths,
            toolchain_digest=toolchain_digest,
            virtual=virtual,
        ),
    )
    closure_direct_paths = _path_union(CLOSURE_PATHS, CORE_RECORD_PATHS)
    audit_direct_paths = _path_union(AUDIT_PATHS, CORE_RECORD_PATHS)
    _require_closed_local_imports(
        root, closure_direct_paths, label=f"generated GF(2) {case} closure validator"
    )
    _require_closed_local_imports(
        root, audit_direct_paths, label=f"generated GF(2) {case} audit validator"
    )
    direct_items = (
        _direct_entry(
            root,
            capability=CLOSURE_CAPABILITY,
            implementation_paths=closure_direct_paths,
            toolchain_paths=toolchain_paths,
            virtual=virtual,
        ),
        _direct_entry(
            root,
            capability=AUDIT_CAPABILITY,
            implementation_paths=audit_direct_paths,
            toolchain_paths=toolchain_paths,
            virtual=virtual,
        ),
    )
    entries = tuple(item[0] for item in (*workflow_items, *direct_items))
    entry_locks = tuple(item[1] for item in (*workflow_items, *direct_items))
    workflows = tuple(item[2] for item in workflow_items)

    result_command, build_command = _bundle_commands()
    result_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        CORE_RECORD_PATHS,
        (RESULT_REPLAY_PATH, VALIDATOR_PATH, primary_path, independent_path),
    )
    build_paths = _path_union(result_paths, (discover_path,))
    _require_closed_local_imports(
        root, result_paths, label=f"generated GF(2) {case} result reproducer"
    )
    _require_closed_local_imports(
        root, build_paths, label=f"generated GF(2) {case} build reproducer"
    )
    reproducer_items = (
        _reproducer_entry(
            root,
            level=ReproductionLevel.RESULT_VERIFICATION,
            command=result_command,
            implementation_paths=result_paths,
            toolchain_paths=toolchain_paths,
            virtual=virtual,
        ),
        _reproducer_entry(
            root,
            level=ReproductionLevel.BUILD_REPRODUCTION,
            command=build_command,
            implementation_paths=build_paths,
            toolchain_paths=toolchain_paths,
            virtual=virtual,
        ),
    )
    registry = ValidatorRegistry(
        validator_entries=entries,
        reproducer_entries=tuple(item[0] for item in reproducer_items),
    ).with_digest()
    policy = AcceptancePolicy(
        version=f"generated-gf2-{case}-campaign-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind=STATEMENT_KIND,
                required_capabilities=tuple(
                    sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
                ),
            ),
            ArtifactValidationRequirement(
                artifact_kind=config["candidate_kind"],
                required_capabilities=tuple(
                    sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
                ),
            ),
        ),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="not-used",
        mathlib_revision="not-used",
        result_verification_required=True,
        build_reproduction_required=True,
        independent_second_check_required=True,
    ).with_digest()
    parameters = {
        "target_region": {
            "column_count": source["column_count"],
            "instance_payload_digest": source["instance_payload_digest"],
            "row_count": source["row_count"],
            "scope_type": "exact-gf2-linear-system-v1",
        },
        "variables": [{"name": "x", "type": "GF(2)^16"}],
    }
    fingerprint = compute_semantic_fingerprint(
        source_snapshot_bytes=_read(root, instance_path),
        executable_model_bytes=_read(root, executable_path),
        lean_spec_bytes=_read(root, formal_path),
        parameters=parameters,
        formal_module=config["formal_module"],
        formal_theorem=config["formal_theorem"],
        executable_model_path="executable_model.py",
        lean_model_path="formal_spec.txt",
        symmetries=(),
        counterexample_schema_bytes=_read(root, schema_path),
        sanity_suite_bytes=_read(root, sanity_path),
    )
    manifest = ProblemManifest(
        id=config["package_id"],
        version="1.0.0",
        source={
            "citation": "Generated exact GF(2) campaign-flow calibration",
            "open_status_checked_at": "2026-08-16",
            "statement_snapshot": "instance.json",
        },
        parameters=parameters,
        formal_target={
            "module": config["formal_module"],
            "specification_hash": fingerprint,
            "theorem": config["formal_theorem"],
        },
        acceptance_policy_digest=policy.digest,
        models={"executable": "executable_model.py", "lean": "formal_spec.txt"},
        symmetries=(),
    )

    all_bound = _path_union(
        primary_paths,
        independent_paths,
        CLOSURE_PATHS,
        AUDIT_PATHS,
        result_paths,
        build_paths,
        toolchain_paths,
        (
            LOCKER_PATH,
            _path(case, "README.md"),
            _path(case, "literature.md"),
            _path(case, "problem.source.json"),
            schema_path,
            sanity_path,
        ),
    )
    roles = {path: "bound_implementation_dependency" for path in all_bound}
    roles.update(
        {
            LOCKER_PATH: "lock_generator",
            RUNNER_PATH: "campaign_runner",
            RUNTIME_SUPPORT_PATH: "campaign_runtime_support",
            RESULT_REPLAY_PATH: "result_replay_validator",
            VALIDATOR_PATH: "artifact_validator",
            discover_path: "generic_producer",
            instance_path: "exact_statement_input",
            primary_path: "primary_certificate_checker",
            independent_path: "independent_certificate_checker",
            toolchain_path: "package_toolchain_lock",
        }
    )
    validator_lock = _self_digest(
        {
            "command_specs": (
                primary_command.to_dict(),
                independent_command.to_dict(),
            ),
            "components": _inventory(root, roles, virtual=virtual),
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": config["package_id"],
            "schema_version": 1,
            "type": VALIDATOR_LOCK_TYPE,
            "validator_entries": entry_locks,
            "workflow_specs": tuple(item.to_dict() for item in workflows),
        }
    )
    reproduction_lock = _self_digest(
        {
            "commands": (result_command.to_dict(), build_command.to_dict()),
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": config["package_id"],
            "reproducer_entries": tuple(item[1] for item in reproducer_items),
            "schema_version": 1,
            "type": REPRODUCTION_LOCK_TYPE,
        }
    )
    values: Mapping[str, Any] = {
        "acceptance_policy.yaml": policy.to_dict(),
        "problem.yaml": manifest.to_dict(),
        "reproduction_commands.lock.json": reproduction_lock,
        "validator_implementations.lock.json": validator_lock,
        "validator_registry.yaml": registry.to_dict(),
    }
    outputs = {
        PACKAGE_RELATIVE / case / name: canonical_json_bytes(values[name])
        for name in GENERATED_NAMES
        if name != "toolchain.lock.json"
    }
    outputs[PACKAGE_RELATIVE / case / "toolchain.lock.json"] = toolchain_payload
    return outputs


def build_outputs(root: Path = DEFAULT_ROOT) -> dict[Path, bytes]:
    resolved = _root(root)
    _require_verifier_executor_authority(resolved)
    outputs: dict[Path, bytes] = {}
    for case in sorted(CASES):
        outputs.update(_package_outputs(resolved, case))
    return dict(sorted(outputs.items(), key=lambda item: item[0].as_posix()))


def statement_artifact(root: Path, case: str) -> Artifact:
    resolved = _root(root)
    outputs = _package_outputs(resolved, case)
    package = PACKAGE_RELATIVE / case
    manifest = ProblemManifest.from_dict(
        json.loads(outputs[package / "problem.yaml"].decode("utf-8"))
    )
    policy = AcceptancePolicy.from_dict(
        json.loads(outputs[package / "acceptance_policy.yaml"].decode("utf-8"))
    )
    payload = _read(resolved, _path(case, "instance.json"))
    instance = GF2LinearSystem.from_bytes(payload)
    scope = ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=sha256_digest(payload),
        scope_payload=canonical_instance_scope(instance),
    )
    return Artifact(
        payload_digest=sha256_digest(payload),
        kind=STATEMENT_KIND,
        problem_version=manifest.version,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt="semantic-lock",
        parent_artifact_digests=(),
        declared_trust_requirements={
            "acceptance_policy_digest": policy.digest,
            "semantic_fingerprint": manifest.formal_target["specification_hash"],
        },
        provenance={
            "package_id": manifest.id,
            "semantic_fingerprint": manifest.formal_target["specification_hash"],
            "semantic_role": "root_statement",
        },
        media_type="application/json",
    ).with_digest()


def discovery_command_spec(
    root: Path, case: str, statement: Artifact | None = None
) -> NodeCommandSpecV2:
    resolved = _root(root)
    config = _case(case)
    exact_statement = statement_artifact(resolved, case) if statement is None else statement
    exact_statement.require_valid_digest()
    if exact_statement != statement_artifact(resolved, case):
        raise LockError("producer statement Artifact differs from the locked package")
    source = _read(resolved, _path(case, "discover.py"))
    launcher = (
        "import os,sys;source="
        + repr(source)
        + ";problem=sys.argv[1];sys.argv=['discover.py','--instance',problem,"
        "'--operation-limit','1000','--output',os.path.join("
        "os.environ['PROOFGRAPH_OUTPUT_DIR'],'candidate.json')];"
        "exec(compile(source,'discover.py','exec'))"
    )
    toolchain_path = _path(case, "toolchain.lock.json")
    toolchain = _file_set_digest(
        resolved,
        (toolchain_path,),
        domain=f"generated GF(2) {case} discovery toolchain",
        virtual={toolchain_path: _toolchain_payload()},
    )
    node = NodeSpec(
        id="generated-gf2-gaussian-elimination",
        version="2",
        implementation_digest=_file_set_digest(
            resolved,
            (_path(case, "discover.py"),),
            domain=f"generated GF(2) {case} producer",
        ),
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        input_types=(STATEMENT_KIND,),
        output_types=(config["candidate_kind"],),
        deterministic=True,
        resource_limits={
            "wall_seconds": 5,
            "memory_bytes": 268_435_456,
            "process_limit": 1,
        },
        network_policy={"mode": "disabled"},
        required_validation_capabilities=tuple(
            sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
        ),
        retry_policy={"max_attempts": 1},
        toolchain_digest=toolchain,
    )
    return NodeCommandSpecV2(
        strategy_id="generated.gf2.gaussian_elimination",
        node_spec=node,
        executable_alias="sealed-python",
        executable_source="sealed_external",
        executable_digest=sha256_digest(Path(sys.executable).resolve(strict=True).read_bytes()),
        argv_template=("sealed-python", "-I", "-S", "-c", launcher, "{instance}"),
        environment={},
        declared_problem_inputs=(
            DeclaredProblemInputSpec(
                role="instance",
                artifact_kind=exact_statement.kind,
                artifact_digest=exact_statement.artifact_digest,
                relative_path=(
                    f"../inputs/0000-{exact_statement.payload_digest[7:]}.bin"
                ),
            ),
        ),
        outputs=(
            NodeOutputSpec(
                role="candidate",
                artifact_kind=config["candidate_kind"],
                relative_path="candidate.json",
                media_type="application/json",
            ),
        ),
        expected_exit_code=0,
    ).with_digest()


def production_profile(
    root: Path, case: str, statement: Artifact | None = None
) -> ProblemProfile:
    resolved = _root(root)
    config = _case(case)
    command = discovery_command_spec(resolved, case, statement)
    profile = ProblemProfile(
        profile_id=f"gf2.generated.{case}",
        profile_version="1",
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        domain_pack_registration_digest=domain_registration(resolved).registration_digest,
        required_inputs=tuple(
            ProfileInput(
                path=path,
                role="package_input",
                media_type=(
                    "application/json"
                    if Path(path).suffix in {".json", ".yaml"}
                    else "text/x-python"
                    if Path(path).suffix == ".py"
                    else "text/plain"
                ),
            )
            for path in PROFILE_PACKAGE_PATHS
        ),
        accepted_artifact_kinds=tuple(
            sorted((STATEMENT_KIND, config["candidate_kind"]))
        ),
        required_validation_capabilities=tuple(
            sorted(
                (
                    PRIMARY_CAPABILITY,
                    INDEPENDENT_CAPABILITY,
                    CLOSURE_CAPABILITY,
                    AUDIT_CAPABILITY,
                )
            )
        ),
        strategy_ids=("generated.gf2.gaussian_elimination",),
        strategy_command_bindings=(
            StrategyCommandBinding(
                strategy_id="generated.gf2.gaussian_elimination",
                command_spec_digest=command.digest,
                expected_edge_kind=config["edge_kind"],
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
    resolved = _root(root)
    failures: list[str] = []
    try:
        outputs = build_outputs(resolved)
        for case in sorted(CASES):
            statement_artifact(resolved, case).require_valid_digest()
            discovery_command_spec(resolved, case).require_valid_digest()
            production_profile(resolved, case).require_valid_digest()
    except (LockError, OSError, TypeError, ValueError) as exc:
        return (f"lock derivation failed: {exc}",)
    for case in sorted(CASES):
        package = resolved / PACKAGE_RELATIVE / case
        for path in sorted(package.rglob("*")):
            relative = path.relative_to(package)
            if "__pycache__" in relative.parts or path.suffix == ".pyc":
                failures.append(f"{_prefix(case)}/{relative.as_posix()}: cache residue is forbidden")
            if path.is_file() and any(
                token in path.name.casefold()
                for token in ("approval", "activation", "preflight", "receipt")
            ):
                failures.append(f"{_prefix(case)}/{relative.as_posix()}: authority file is forbidden")
    for relative, expected in outputs.items():
        try:
            actual = _read(resolved, relative.as_posix())
        except LockError as exc:
            failures.append(f"{relative.as_posix()}: missing ({exc})")
            continue
        if actual != expected:
            failures.append(f"{relative.as_posix()}: frozen bytes differ")
    return tuple(failures)


def _approval_paths(root: Path) -> tuple[Path, ...]:
    ids = {config["package_id"] for config in CASES.values()}
    found: set[Path] = set()
    for case in CASES:
        package = root / PACKAGE_RELATIVE / case
        for path in package.rglob("*"):
            if path.is_file() and any(
                token in path.name.casefold()
                for token in ("approval", "activation", "preflight")
            ):
                found.add(path.relative_to(root))
    approvals = root / "approvals"
    if approvals.is_dir() and not approvals.is_symlink():
        for path in approvals.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                value = _strict_object(path.read_bytes(), label=f"approval {path.name}")
            except LockError:
                continue
            if value.get("problem_id") in ids:
                found.add(path.relative_to(root))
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
    resolved = _root(root)
    approvals = _approval_paths(resolved)
    if approvals:
        raise LockError(
            "refusing --write because authority binds a package: "
            + ", ".join(path.as_posix() for path in approvals)
        )
    outputs = build_outputs(resolved)
    for relative, payload in outputs.items():
        _atomic_write(resolved / relative, payload)
    return tuple(outputs)


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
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
        print("generated GF(2) campaign package locks are current")
        return 0
    except (LockError, OSError, TypeError, ValueError) as exc:
        print(f"generated GF(2) package lock error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
