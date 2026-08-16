#!/usr/bin/env python3
"""Deterministically freeze the PHP(5,4) repository-withheld campaign.

The lock generator never creates approval, activation, receipt, runtime, solver,
or proof material.  Its only generated outputs are package authority metadata.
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
from proofgraph_sat_php54.domain_pack import (  # noqa: E402
    DOMAIN_PACK_AND_VERSION,
    RAW_LRAT_REFUTATION_KIND,
    php54_domain_registration,
)
from proofgraph_sat_php54.models import (  # noqa: E402
    PHP54_FORMULA_PAYLOAD_DIGEST,
    PHP54Scope,
    RawLRATRefutation,
)


PACKAGE_DIRECTORY: Final[str] = "php54_sat_lrat_campaign_calibration"
PACKAGE_RELATIVE: Final[Path] = Path("problems") / PACKAGE_DIRECTORY
PACKAGE_ID: Final[str] = "proofgraph.sat.php54.repository-withheld"
PACKAGE_VERSION: Final[str] = "1.0.0"
LOCK_INTERFACE_VERSION: Final[str] = "proofgraph.package-lock/2"
VALIDATOR_LOCK_TYPE: Final[str] = "proofgraph.validator-implementations.lock/1"
REPRODUCTION_LOCK_TYPE: Final[str] = "proofgraph.reproduction-commands.lock/1"
STATEMENT_KIND: Final[str] = "core/FormalStatement@1"
FORMULA_BYTES: Final[int] = 437
FORMULA_DIGEST: Final[str] = PHP54_FORMULA_PAYLOAD_DIGEST
CADICAL_EXECUTABLE_DIGEST: Final[str] = (
    "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb"
)
CADICAL_EXECUTABLE_SIZE: Final[int] = 2_747_456
PRIMARY_CAPABILITY: Final[str] = "proofgraph.sat.php54.lrat.primary"
INDEPENDENT_CAPABILITY: Final[str] = "proofgraph.sat.php54.lrat.independent"
CLOSURE_CAPABILITY: Final[str] = "core.closure.validate"
AUDIT_CAPABILITY: Final[str] = "core.audit.dependency"
STRATEGY_ID: Final[str] = "php54.cadical.raw_lrat"
RAW_MEDIA_TYPE: Final[str] = "text/x-lrat;charset=us-ascii"

LOCKER_PATH = "tools/lock_php54_sat_lrat_package.py"
RUNNER_PATH = "tools/run_php54_sat_lrat_campaign.py"
VALIDATOR_PATH = "tools/validate_php54_lrat_artifact.py"
RESULT_REPLAY_PATH = "tools/verify_php54_sat_lrat_result.py"
RUNTIME_SUPPORT_PATH = "tools/campaign_runtime_support.py"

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
    "exact_negation.md",
    "executable_model.py",
    "formal_spec.txt",
    "instance.cnf",
    "literature.md",
    "problem.source.json",
    "problem.yaml",
    "reproduction_commands.lock.json",
    "sanity/examples.json",
    "statement.md",
    "toolchain.lock.json",
    "validator_implementations.lock.json",
    "validator_registry.yaml",
)
DOMAIN_REVIEW_PATHS = (
    "src/proofgraph_sat_php54/__init__.py",
    "src/proofgraph_sat_php54/domain_pack.py",
    "src/proofgraph_sat_php54/errors.py",
    "src/proofgraph_sat_php54/models.py",
)
PRIMARY_SAT_PATHS = (
    "src/proofgraph_sat/__init__.py",
    "src/proofgraph_sat/cadical.py",
    "src/proofgraph_sat/dimacs.py",
    "src/proofgraph_sat/errors.py",
    "src/proofgraph_sat/independent.py",
    "src/proofgraph_sat/lrat.py",
    "src/proofgraph_sat/lrat_models.py",
    "src/proofgraph_sat/models.py",
    "src/proofgraph_sat/sat.py",
    "src/proofgraph_sat/wire.py",
)
INDEPENDENT_SAT_PATHS = (
    "src/proofgraph_sat/__init__.py",
    "src/proofgraph_sat/cadical_independent.py",
    "src/proofgraph_sat/errors.py",
    "src/proofgraph_sat/lrat_independent.py",
    "src/proofgraph_sat/lrat_models.py",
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
    "src/proofgraph/observation.py",
    "src/proofgraph/onboarding.py",
    "src/proofgraph/policy.py",
    "src/proofgraph/reproduction.py",
    "src/proofgraph/reproduction_v2.py",
    "src/proofgraph/report.py",
    "src/proofgraph/result_identity.py",
    "src/proofgraph/runtime.py",
    "src/proofgraph/sandbox.py",
    "src/proofgraph/sandbox_worker.py",
    "src/proofgraph/scheduler.py",
    "src/proofgraph/storage.py",
    *DOMAIN_REVIEW_PATHS,
)
CLOSURE_PATHS = (
    "src/proofgraph/audit.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/closure.py",
    "src/proofgraph/coverage.py",
    "src/proofgraph/errors.py",
    "src/proofgraph/graph.py",
    "src/proofgraph/models.py",
    "src/proofgraph/policy.py",
)
AUDIT_PATHS = (
    "src/proofgraph/audit.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
    "src/proofgraph/models.py",
    "src/proofgraph/policy.py",
)
REPRODUCER_CORE_PATHS = (
    "src/proofgraph/bundle.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
    "src/proofgraph/executor.py",
    "src/proofgraph/interfaces.py",
    "src/proofgraph/models.py",
    "src/proofgraph/reproduction.py",
    "src/proofgraph/sandbox.py",
    "src/proofgraph/sandbox_worker.py",
)


class LockError(RuntimeError):
    """The PHP(5,4) package cannot be frozen exactly."""


def _root(root: Path) -> Path:
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise LockError(f"repository root does not exist: {root}") from exc
    if not resolved.is_dir():
        raise LockError("repository root is not a directory")
    return resolved


def _path(name: str) -> str:
    return f"problems/{PACKAGE_DIRECTORY}/{name}"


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
    modules: dict[str, str] = {}
    for source_root, prefix in ((root / "src", ""), (root / "tools", "tools")):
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
        elif isinstance(node, ast.ImportFrom):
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
        elif (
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
    root: Path, paths: Sequence[str], *, label: str
) -> None:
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
            elif dependency.endswith(".py") and dependency not in visited:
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
    return _file_set_digest(
        root, DOMAIN_REVIEW_PATHS, domain="reviewed PHP54 domain closure"
    )


def domain_registration(root: Path = DEFAULT_ROOT):
    return php54_domain_registration(
        reviewed_implementation_digest=_domain_review_digest(_root(root))
    )


def _inventory(
    root: Path, roles: Mapping[str, str], *, virtual: Mapping[str, bytes]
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


def _python_digest() -> str:
    located = shutil.which("python3")
    if located is None:
        raise LockError("python3 is unavailable")
    selected = Path(located).resolve(strict=True)
    if not selected.is_file() or not os.access(selected, os.X_OK):
        raise LockError("python3 is not an executable regular file")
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
            "cadical": {
                "binary_byte_length": CADICAL_EXECUTABLE_SIZE,
                "binary_digest": CADICAL_EXECUTABLE_DIGEST,
                "native_lrat_profile": "cadical-3.0.1-native-text-lrat-v1",
                "source_commit": "c60730422e758ef1cebe7aeddf2dda31c996bf04",
                "source_tree": "git-tree-sha1:9630ba7aaccee77f6fec916e5babd6d1ccedd404",
                "version": "3.0.1",
            },
            "python_executable_digest": _python_digest(),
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
    command: BundleCommand,
    implementation_paths: tuple[str, ...],
    toolchain_paths: tuple[str, ...],
    virtual: Mapping[str, bytes],
) -> tuple[ReproducerEntry, dict[str, Any]]:
    implementation = _file_set_digest(
        root,
        implementation_paths,
        domain="PHP54 result reproducer implementation",
        virtual=virtual,
    )
    toolchain = _file_set_digest(
        root,
        toolchain_paths,
        domain="PHP54 result reproducer toolchain",
        virtual=virtual,
    )
    runner = _descriptor_digest(
        "proofgraph.reproducer/1",
        {
            "implementation_digest": implementation,
            "level": ReproductionLevel.RESULT_VERIFICATION.value,
            "toolchain_digest": toolchain,
        },
    )
    entry = ReproducerEntry(
        level=ReproductionLevel.RESULT_VERIFICATION,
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
    source = _strict_object(
        _read(root, _path("problem.source.json")), label="PHP54 problem source"
    )
    expected_scope = PHP54Scope().to_dict()
    expected_parameters = {
        "clause_count": 45,
        "clause_order": "hole-pair-clauses-then-pigeon-at-least-one-v1",
        "formula_payload_digest": FORMULA_DIGEST,
        "logical_scope": expected_scope,
        "variable_count": 20,
        "variable_mapping": "x(p,h)=4*p+h+1",
    }
    required = {
        "citation",
        "evidence_artifact_kind",
        "executable_model_path",
        "expected_edge_kind",
        "expected_status",
        "formal_target",
        "id",
        "open_status_checked_at",
        "parameters",
        "schema_version",
        "symmetries",
        "version",
    }
    if (
        set(source) != required
        or type(source.get("schema_version")) is not int
        or source.get("schema_version") != 1
        or source["id"] != PACKAGE_ID
        or source["version"] != PACKAGE_VERSION
        or source["citation"]
        != "Finite pigeonhole principle PHP(5,4) repository-withheld calibration"
        or source["open_status_checked_at"] != "2026-08-16"
        or source["evidence_artifact_kind"] != RAW_LRAT_REFUTATION_KIND
        or source["executable_model_path"] != "executable_model.py"
        or source["expected_edge_kind"] != "refutes"
        or source["expected_status"] != "disproved"
        or source["formal_target"]
        != "there exists a satisfying assignment for the exact canonical PHP(5,4) CNF"
        or canonical_json_bytes(source["parameters"])
        != canonical_json_bytes(expected_parameters)
        or source["symmetries"] != []
    ):
        raise LockError("PHP54 source definition or polarity differs")
    formula = _read(root, _path("instance.cnf"))
    if len(formula) != FORMULA_BYTES or sha256_digest(formula) != FORMULA_DIGEST:
        raise LockError("PHP54 package input is not the exact public 437-byte formula")
    sanity = _strict_object(
        _read(root, _path("sanity/examples.json")), label="PHP54 sanity suite"
    )
    expected_sanity = {
        "negative": [
            {
                "expected_accepted": False,
                "id": "supports-is-the-wrong-polarity",
                "proposed_edge_kind": "verified_by",
                "schema_version": 1,
            }
        ],
        "positive": [
            {
                "expected_edge_kind": "refutes",
                "expected_root_claim_holds": False,
                "expected_status": "disproved",
                "formula_payload_digest": FORMULA_DIGEST,
                "id": "canonical-php54-formula-and-polarity",
                "schema_version": 1,
            }
        ],
        "schema_version": 1,
    }
    if (
        type(sanity.get("schema_version")) is not int
        or canonical_json_bytes(sanity) != canonical_json_bytes(expected_sanity)
    ):
        raise LockError("PHP54 witness-free sanity polarity differs")
    return source


def _validator_command(root: Path, route: str, toolchain_digest: str) -> ValidatorCommandSpec:
    if route not in {"primary", "independent"}:
        raise LockError("unknown PHP54 validator route")
    route_paths = PRIMARY_SAT_PATHS if route == "primary" else INDEPENDENT_SAT_PATHS
    layout: dict[str, str] = {
        "artifact_envelope": "candidate-artifact.json",
        "artifact_payload": "candidate.lrat",
        "problem_input": "instance.cnf",
        "statement_envelope": "statement-artifact.json",
        "validator_program": "validator.py",
    }
    fixed: dict[str, str] = {
        "validator_program": sha256_digest(_read(root, VALIDATOR_PATH))
    }
    passive: list[str] = []
    for index, path in enumerate(route_paths):
        role = f"semantic_module_{index:02d}"
        relative = Path(path).relative_to("src").as_posix()
        layout[role] = relative
        fixed[role] = sha256_digest(_read(root, path))
        passive.append(role)
    return ValidatorCommandSpec(
        stage="artifact_binding",
        stage_implementation_digest=sha256_digest(_read(root, VALIDATOR_PATH)),
        stage_toolchain_digest=toolchain_digest,
        executable_alias="python3",
        executable_digest=_python_digest(),
        argv_template=(
            "python3",
            "-I",
            "-S",
            "{validator_program}",
            route,
            ".",
            "{problem_input}",
            "{statement_envelope}",
            "{artifact_envelope}",
            "{artifact_payload}",
        ),
        input_layout=layout,
        fixed_input_digests=fixed,
        dynamic_input_roles=tuple(
            sorted(
                (
                    "artifact_envelope",
                    "artifact_payload",
                    "problem_input",
                    "statement_envelope",
                )
            )
        ),
        required_upstream_bindings={},
        passive_input_roles=tuple(sorted(passive)),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
        expected_exit_code=0,
        environment={},
        resource_limits={
            "memory_bytes": 536_870_912,
            "process_limit": 1,
            "timeout_seconds": 20,
        },
        network_policy={"mode": "disabled"},
    ).with_digest()


def _bundle_command() -> BundleCommand:
    return BundleCommand.create(
        level=ReproductionLevel.RESULT_VERIFICATION,
        argv=("python3", "-I", "-S", "verify_result.py", "result"),
        executable_digest=_python_digest(),
        cwd=".",
        expected_exit_code=0,
        timeout_seconds=30,
        memory_bytes=536_870_912,
        process_limit=1,
    )


def _package_outputs(root: Path) -> dict[Path, bytes]:
    package_root = root / PACKAGE_RELATIVE
    if package_root.is_symlink() or not package_root.is_dir():
        raise LockError("PHP54 package root is missing")
    source = _source_definition(root)
    _require_verifier_executor_authority(root)
    toolchain_path = _path("toolchain.lock.json")
    toolchain_payload = _toolchain_payload()
    virtual = {toolchain_path: toolchain_payload}
    toolchain_paths = (toolchain_path,)
    toolchain_digest = _file_set_digest(
        root,
        toolchain_paths,
        domain="PHP54 Python/CaDiCaL toolchain",
        virtual=virtual,
    )
    primary_command = _validator_command(root, "primary", toolchain_digest)
    independent_command = _validator_command(root, "independent", toolchain_digest)
    if primary_command.digest == independent_command.digest:
        raise LockError("PHP54 semantic validator commands collide")

    shared = _path_union(CORE_RECORD_PATHS, (VALIDATOR_PATH,))
    primary_paths = _path_union(shared, PRIMARY_SAT_PATHS, INDEPENDENT_SAT_PATHS)
    independent_paths = _path_union(shared, INDEPENDENT_SAT_PATHS, PRIMARY_SAT_PATHS)
    _require_closed_local_imports(root, primary_paths, label="PHP54 primary validator")
    _require_closed_local_imports(
        root, independent_paths, label="PHP54 independent validator"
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
    closure_paths = _path_union(CLOSURE_PATHS, CORE_RECORD_PATHS)
    audit_paths = _path_union(AUDIT_PATHS, CORE_RECORD_PATHS)
    _require_closed_local_imports(root, closure_paths, label="PHP54 closure validator")
    _require_closed_local_imports(root, audit_paths, label="PHP54 audit validator")
    direct_items = (
        _direct_entry(
            root,
            capability=CLOSURE_CAPABILITY,
            implementation_paths=closure_paths,
            toolchain_paths=toolchain_paths,
            virtual=virtual,
        ),
        _direct_entry(
            root,
            capability=AUDIT_CAPABILITY,
            implementation_paths=audit_paths,
            toolchain_paths=toolchain_paths,
            virtual=virtual,
        ),
    )
    validator_entries = tuple(item[0] for item in (*workflow_items, *direct_items))
    entry_locks = tuple(item[1] for item in (*workflow_items, *direct_items))
    workflows = tuple(item[2] for item in workflow_items)

    result_command = _bundle_command()
    result_paths = _path_union(
        REPRODUCER_CORE_PATHS,
        CORE_RECORD_PATHS,
        (RESULT_REPLAY_PATH, VALIDATOR_PATH),
        PRIMARY_SAT_PATHS,
        INDEPENDENT_SAT_PATHS,
    )
    _require_closed_local_imports(root, result_paths, label="PHP54 result reproducer")
    reproducer, reproducer_lock = _reproducer_entry(
        root,
        command=result_command,
        implementation_paths=result_paths,
        toolchain_paths=toolchain_paths,
        virtual=virtual,
    )
    registry = ValidatorRegistry(
        validator_entries=validator_entries,
        reproducer_entries=(reproducer,),
    ).with_digest()
    required_routes = tuple(sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY)))
    policy = AcceptancePolicy(
        version="php54-repository-withheld-policy-v1",
        validator_registry_digest=registry.digest,
        required_validation_capabilities=(),
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind=STATEMENT_KIND,
                required_capabilities=required_routes,
            ),
            ArtifactValidationRequirement(
                artifact_kind=RAW_LRAT_REFUTATION_KIND,
                required_capabilities=required_routes,
            ),
        ),
        minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
        allowed_axioms=(),
        native_decide=NativeDecidePolicy.FORBIDDEN,
        lean_version="not-used",
        mathlib_revision="not-used",
        result_verification_required=True,
        build_reproduction_required=False,
        independent_second_check_required=True,
    ).with_digest()
    parameters = {
        "target_region": {
            "clause_count": 45,
            "formula_payload_digest": FORMULA_DIGEST,
            "hole_count": 4,
            "pigeon_count": 5,
            "scope_type": "exact-php-5-pigeons-4-holes-cnf-v1",
            "variable_count": 20,
        },
        "variables": [{"name": "assignment", "type": "Fin 20 -> Bool"}],
    }
    fingerprint = compute_semantic_fingerprint(
        source_snapshot_bytes=_read(root, _path("instance.cnf")),
        executable_model_bytes=_read(root, _path("executable_model.py")),
        lean_spec_bytes=_read(root, _path("formal_spec.txt")),
        parameters=parameters,
        formal_module="PHP54SATCalibration",
        formal_theorem="PHP54SATCalibration.ExistsSatisfyingAssignment",
        executable_model_path="executable_model.py",
        lean_model_path="formal_spec.txt",
        symmetries=(),
        counterexample_schema_bytes=_read(root, _path("counterexample.schema.json")),
        sanity_suite_bytes=_read(root, _path("sanity/examples.json")),
    )
    manifest = ProblemManifest(
        id=PACKAGE_ID,
        version=PACKAGE_VERSION,
        source={
            "citation": source["citation"],
            "open_status_checked_at": source["open_status_checked_at"],
            "statement_snapshot": "instance.cnf",
        },
        parameters=parameters,
        formal_target={
            "module": "PHP54SATCalibration",
            "specification_hash": fingerprint,
            "theorem": "PHP54SATCalibration.ExistsSatisfyingAssignment",
        },
        acceptance_policy_digest=policy.digest,
        models={"executable": "executable_model.py", "lean": "formal_spec.txt"},
        symmetries=(),
    )

    bound_sources = tuple(_path(name) for name in PROFILE_PACKAGE_PATHS if name not in GENERATED_NAMES)
    all_bound = _path_union(
        primary_paths,
        independent_paths,
        closure_paths,
        audit_paths,
        result_paths,
        toolchain_paths,
        bound_sources,
    )
    roles = {path: "bound_implementation_dependency" for path in all_bound}
    roles.update(
        {
            LOCKER_PATH: "lock_generator",
            RUNNER_PATH: "campaign_runner",
            RUNTIME_SUPPORT_PATH: "campaign_runtime_support",
            RESULT_REPLAY_PATH: "result_replay_validator",
            VALIDATOR_PATH: "artifact_validator",
            _path("instance.cnf"): "exact_statement_input",
            toolchain_path: "package_toolchain_lock",
        }
    )
    validator_lock = _self_digest(
        {
            "command_specs": (primary_command.to_dict(), independent_command.to_dict()),
            "components": _inventory(root, roles, virtual=virtual),
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": PACKAGE_ID,
            "schema_version": 1,
            "type": VALIDATOR_LOCK_TYPE,
            "validator_entries": entry_locks,
            "workflow_specs": tuple(item.to_dict() for item in workflows),
        }
    )
    reproduction_lock = _self_digest(
        {
            "commands": (result_command.to_dict(),),
            "interface_version": LOCK_INTERFACE_VERSION,
            "package_id": PACKAGE_ID,
            "reproducer_entries": (reproducer_lock,),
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
        PACKAGE_RELATIVE / name: canonical_json_bytes(values[name])
        for name in GENERATED_NAMES
        if name != "toolchain.lock.json"
    }
    outputs[PACKAGE_RELATIVE / "toolchain.lock.json"] = toolchain_payload
    return outputs


def build_outputs(root: Path = DEFAULT_ROOT) -> dict[Path, bytes]:
    resolved = _root(root)
    outputs = _package_outputs(resolved)
    return dict(sorted(outputs.items(), key=lambda item: item[0].as_posix()))


def statement_artifact(root: Path = DEFAULT_ROOT) -> Artifact:
    resolved = _root(root)
    outputs = _package_outputs(resolved)
    manifest = ProblemManifest.from_dict(
        json.loads(outputs[PACKAGE_RELATIVE / "problem.yaml"].decode("utf-8"))
    )
    policy = AcceptancePolicy.from_dict(
        json.loads(outputs[PACKAGE_RELATIVE / "acceptance_policy.yaml"].decode("utf-8"))
    )
    formula = _read(resolved, _path("instance.cnf"))
    scope_value = PHP54Scope()
    scope = ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=sha256_digest(scope_value.to_bytes()),
        scope_payload=scope_value.to_dict(),
    )
    return Artifact(
        payload_digest=sha256_digest(formula),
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
        media_type="text/x-dimacs",
    ).with_digest()


def discovery_command_spec(
    root: Path = DEFAULT_ROOT, statement: Artifact | None = None
) -> NodeCommandSpecV2:
    resolved = _root(root)
    exact = statement_artifact(resolved) if statement is None else statement
    exact.require_valid_digest()
    if exact != statement_artifact(resolved):
        raise LockError("producer statement Artifact differs from the locked package")
    outputs = _package_outputs(resolved)
    toolchain = _file_set_digest(
        resolved,
        (_path("toolchain.lock.json"),),
        domain="PHP54 producer toolchain",
        virtual={
            _path("toolchain.lock.json"): outputs[PACKAGE_RELATIVE / "toolchain.lock.json"]
        },
    )
    node = NodeSpec(
        id="php54-cadical-native-lrat",
        version="2",
        implementation_digest=CADICAL_EXECUTABLE_DIGEST,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        input_types=(STATEMENT_KIND,),
        output_types=(RAW_LRAT_REFUTATION_KIND,),
        deterministic=True,
        resource_limits={
            "memory_bytes": 536_870_912,
            "process_limit": 1,
            "wall_seconds": 30,
        },
        network_policy={"mode": "disabled"},
        required_validation_capabilities=tuple(
            sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
        ),
        retry_policy={"max_attempts": 1},
        toolchain_digest=toolchain,
    )
    return NodeCommandSpecV2(
        strategy_id=STRATEGY_ID,
        node_spec=node,
        executable_alias="sealed-cadical",
        executable_source="sealed_external",
        executable_digest=CADICAL_EXECUTABLE_DIGEST,
        argv_template=(
            "sealed-cadical",
            "--strict",
            "--lrat",
            "--no-binary",
            "--factor=false",
            "--seed=0",
            "{formula}",
            "../output/candidate.lrat",
        ),
        environment={},
        declared_problem_inputs=(
            DeclaredProblemInputSpec(
                role="formula",
                artifact_kind=exact.kind,
                artifact_digest=exact.artifact_digest,
                relative_path=f"../inputs/0000-{exact.payload_digest[7:]}.bin",
            ),
        ),
        outputs=(
            NodeOutputSpec(
                role="candidate",
                artifact_kind=RAW_LRAT_REFUTATION_KIND,
                relative_path="candidate.lrat",
                media_type=RAW_MEDIA_TYPE,
            ),
        ),
        expected_exit_code=20,
    ).with_digest()


def production_profile(
    root: Path = DEFAULT_ROOT, statement: Artifact | None = None
) -> ProblemProfile:
    resolved = _root(root)
    command = discovery_command_spec(resolved, statement)
    profile = ProblemProfile(
        profile_id="sat.php54.repository-withheld",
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
                    else "text/x-dimacs"
                    if Path(path).suffix == ".cnf"
                    else "text/plain"
                ),
            )
            for path in PROFILE_PACKAGE_PATHS
        ),
        accepted_artifact_kinds=tuple(sorted((STATEMENT_KIND, RAW_LRAT_REFUTATION_KIND))),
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
        strategy_ids=(STRATEGY_ID,),
        strategy_command_bindings=(
            StrategyCommandBinding(
                strategy_id=STRATEGY_ID,
                command_spec_digest=command.digest,
                expected_edge_kind="refutes",
            ),
        ),
        execution_policy=CampaignExecutionPolicy.production_local(
            max_stdout_bytes=1024,
            max_stderr_bytes=4096,
            max_output_file_bytes=1_048_576,
            max_aggregate_output_bytes=1_048_576,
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
        statement_artifact(resolved).require_valid_digest()
        discovery_command_spec(resolved).require_valid_digest()
        production_profile(resolved).require_valid_digest()
    except (LockError, OSError, TypeError, ValueError) as exc:
        return (f"lock derivation failed: {exc}",)
    package = resolved / PACKAGE_RELATIVE
    for path in sorted(package.rglob("*")):
        relative = path.relative_to(package)
        if "__pycache__" in relative.parts or path.suffix == ".pyc":
            failures.append(f"{PACKAGE_RELATIVE}/{relative}: cache residue is forbidden")
        if path.is_file() and any(
            token in path.name.casefold()
            for token in ("approval", "activation", "preflight", "receipt")
        ):
            failures.append(f"{PACKAGE_RELATIVE}/{relative}: authority file is forbidden")
        if path.is_file() and any(
            token in path.name.casefold()
            for token in ("raw.lrat", "normalized.lrat", "candidate.lrat", "cadical")
        ):
            failures.append(f"{PACKAGE_RELATIVE}/{relative}: proof or binary residue is forbidden")
    forbidden_payloads = (
        b"48af7ef8461ac63263c9d99a561b40428349890f6bd7dd3f21e8d061faa8aa72",
        b"38cf4cfafe7e4e93970566711bb60154c95bbec746903c47f1eac5d7452df534",
    )
    for path in sorted(package.rglob("*")):
        if path.is_file() and not path.is_symlink():
            payload = path.read_bytes()
            if any(token in payload for token in forbidden_payloads):
                failures.append(f"{path.relative_to(resolved)}: proof oracle digest is forbidden")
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
    found: set[Path] = set()
    package = root / PACKAGE_RELATIVE
    for path in package.rglob("*"):
        if path.is_file() and any(
            token in path.name.casefold()
            for token in ("approval", "activation", "preflight", "receipt")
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
            if value.get("problem_id") == PACKAGE_ID:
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
            "refusing --write because authority binds the PHP54 package: "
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
        print("PHP54 SAT/LRAT campaign package locks are current")
        return 0
    except (LockError, OSError, TypeError, ValueError) as exc:
        print(f"PHP54 package lock error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
